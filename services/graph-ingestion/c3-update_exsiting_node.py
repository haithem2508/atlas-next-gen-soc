"""
c3 — Node Lifecycle Manager
Consumes from node_lifecycle queue. Handles:

  UPDATE events (2, 4, 13, 25):
    → find existing node, merge new properties, forward to link_queue

  TERMINATE / DELETE events (5, 14, 23):
    5  (ProcessTerminate) → DETACH DELETE the PROCESS node by process_guid
    14 (RegistryDelete)   → DETACH DELETE the REGISTRY_KEY node by key_path
    23 (FileDelete)       → DETACH DELETE the FILE node by path
    After deletion → publish to snapshot_queue (no relationships to create)
"""

import os

import pika
import json
import time
from neo4j_utils.neo4j_search import (
    merge_node, update_node_by_id,
    delete_node, find_node_by_guid, find_node_by_key,
)
from neo4j_utils.constructors.sysmon_parser import parse_event
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')


def create_connection():
    max_retries = 5
    for attempt in range(max_retries):
        try:
            return pika.BlockingConnection(
                pika.ConnectionParameters(
                    host=os.getenv("RABBITMQ_HOST", "localhost"), port=int(os.getenv("RABBITMQ_PORT", "5672")),
                    credentials=pika.PlainCredentials(os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASSWORD", "guest")),
                    connection_attempts=3, retry_delay=2, heartbeat=600,
                )
            )
        except Exception as e:
            print(f"❌ Connection attempt {attempt + 1}/{max_retries} failed: {e}")
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)
    raise Exception("Failed to connect to RabbitMQ after max retries")


connection = create_connection()
channel    = connection.channel()

channel.exchange_declare(exchange='node_operations', exchange_type='direct', durable=True)
for q, rk in [
    ('node_lifecycle', 'lifecycle'),
    ('link_queue',     'link'),
    ('snapshot_queue', 'snapshot'),
]:
    channel.queue_declare(queue=q, durable=True)
    channel.queue_bind(queue=q, exchange='node_operations', routing_key=rk)


def _publish_link(log_dict, event_id, node_ids):
    channel.basic_publish(
        exchange='node_operations',
        routing_key='link',
        body=json.dumps({"raw_log": log_dict, "event_id": event_id, "node_ids": node_ids}),
        properties=pika.BasicProperties(delivery_mode=2),
    )
    print(f"   📤 → link_queue | nodes: {list(node_ids.keys())}")


def _publish_snapshot(trigger_ts, note):
    channel.basic_publish(
        exchange='node_operations',
        routing_key='snapshot',
        body=json.dumps({
            "trigger_timestamp": trigger_ts,
            "note": note,
            "node_ids": {},
            "links_created": 0,
        }),
        properties=pika.BasicProperties(delivery_mode=2),
    )
    print(f"   📤 → snapshot_queue ({note})")


# ── UPDATE handlers ────────────────────────────────────────────────────────

def _handle_update(evt, log_dict):
    """Events 2, 4, 13, 25 — update properties on existing nodes."""
    event_id = evt["event_id"]
    node_ids = {}

    # Always upsert DEVICE / USER
    if evt["device"] and evt["device"].agent_id:
        nid = merge_node(evt["device"], "DEVICE", ["agent_id"])
        if nid: node_ids["device_id"] = nid

    if evt["user"] and evt["user"].username:
        nid = merge_node(evt["user"], "USER", ["username"])
        if nid: node_ids["user_id"] = nid

    if event_id == "13":  # RegistrySetValue
        rk = evt["registry_key"]
        if rk and rk.key_path:
            nid = merge_node(rk, "REGISTRY_KEY", ["key_path"])
            if nid:
                node_ids["registry_id"] = nid
                print(f"   ✅ REGISTRY_KEY updated: {nid}")
        p = evt["process"]
        if p and p.process_name:
            mk = ["process_guid"] if p.process_guid else ["process_name", "process_pid"]
            nid = merge_node(p, "PROCESS", mk)
            if nid: node_ids["process_id"] = nid

    elif event_id == "2":  # FileCreationTimeChanged
        f = evt["file"]
        if f and f.path:
            nid = merge_node(f, "FILE", ["path"])
            if nid: node_ids["file_id"] = nid
        p = evt["process"]
        if p and p.process_name:
            mk = ["process_guid"] if p.process_guid else ["process_name", "process_pid"]
            nid = merge_node(p, "PROCESS", mk)
            if nid: node_ids["process_id"] = nid

    elif event_id == "25":  # ProcessTampering
        p = evt["process"]
        if p and p.process_name:
            mk = ["process_guid"] if p.process_guid else ["process_name", "process_pid"]
            nid = merge_node(p, "PROCESS", mk)
            if nid:
                node_ids["process_id"] = nid
                # Mark the process as tampered
                update_node_by_id(nid, {
                    "tampered": True,
                    "tamper_type": evt["extra"].get("tamper_type"),
                    "tampered_at": evt["timestamp"],
                })
                print(f"   ⚠️  PROCESS marked tampered: {nid}")

    if node_ids:
        _publish_link(log_dict, event_id, node_ids)


# ── TERMINATE / DELETE handlers ────────────────────────────────────────────

def _handle_terminate(evt, log_dict):
    """Events 5, 14, 23 — remove nodes from graph."""
    event_id  = evt["event_id"]
    timestamp = evt["timestamp"]
    deleted   = False

    if event_id == "5":  # ProcessTerminate
        guid = evt.get("terminate_guid")
        if guid:
            node_id = find_node_by_guid(guid)
            if node_id:
                delete_node(node_id)
                print(f"   🗑  PROCESS terminated (guid={guid})")
                deleted = True
            else:
                print(f"   ⚠️  Process not in graph (guid={guid}) — already removed or never created")
        else:
            # No GUID — try name+pid as fallback
            proc = evt.get("terminate_name")  # parse_event stores Process obj here
            if proc and hasattr(proc, "process_name") and proc.process_name:
                from neo4j_utils.neo4j_search import is_node_found
                node_id = is_node_found(proc, "PROCESS", ["process_name", "process_pid"])
                if node_id:
                    delete_node(node_id)
                    print(f"   🗑  PROCESS terminated (name={proc.process_name})")
                    deleted = True

    elif event_id == "14":  # RegistryDelete
        rk = evt.get("terminate_name")  # parse_event stores RegistryKey here
        if rk and hasattr(rk, "key_path") and rk.key_path:
            node_id = find_node_by_key("REGISTRY_KEY", "key_path", rk.key_path)
            if node_id:
                delete_node(node_id)
                print(f"   🗑  REGISTRY_KEY deleted: {rk.key_path}")
                deleted = True

    elif event_id == "23":  # FileDelete
        f = evt.get("terminate_name")  # parse_event stores File here
        if f and hasattr(f, "path") and f.path:
            node_id = find_node_by_key("FILE", "path", f.path)
            if node_id:
                delete_node(node_id)
                print(f"   🗑  FILE deleted: {f.path}")
                deleted = True

    # After any deletion, push a snapshot so c5 can record the "after" state
    if deleted:
        _publish_snapshot(timestamp, f"node_deleted_event_{event_id}")


# ── Callback ───────────────────────────────────────────────────────────────

def callback(ch, method, properties, body):
    try:
        log_dict = json.loads(body.decode())
        evt      = parse_event(log_dict)
        op       = evt["operation"]
        event_id = evt["event_id"]

        print(f"🔄 [c3] event_id={event_id or 'n/a'} | op={op}")

        if op == "update":
            _handle_update(evt, log_dict)
        elif op == "terminate":
            _handle_terminate(evt, log_dict)
        else:
            print(f"   ⚠️  Unexpected operation '{op}' in c3 — skipping")

        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c3 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


channel.basic_qos(prefetch_count=1)
channel.basic_consume(queue='node_lifecycle', on_message_callback=callback)

print("🎯 [c3-lifecycle] Waiting for node_lifecycle messages... (Ctrl+C to stop)")
try:
    channel.start_consuming()
except KeyboardInterrupt:
    print("\n⏹️ Shutting down c3...")
    channel.stop_consuming()
    connection.close()
except Exception as e:
    print(f"❌ Consumer error: {e}")
    connection.close()
