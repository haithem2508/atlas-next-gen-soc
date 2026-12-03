"""
c2 — Node Creator
Consumes from node_create queue. Detects Windows vs Linux origin via _os flag
injected by c1, then dispatches to the correct parser and merges Neo4j nodes.

Windows (Sysmon) dispatch by event_id:
    1  → PROCESS
    3  → NETWORK_CONNECTION
    6  → FILE (driver)
    7  → FILE (dll)
    11 → FILE
    12 → REGISTRY_KEY
    15 → FILE (ads)
    17 → PIPE
    19,20,21 → WMI_SUBSCRIPTION
    22 → DNS_QUERY

Linux (Wazuh) dispatch by linux_category:
    exec    → PROCESS + FILE (the executed binary/script)
    auth    → USER + NETWORK_CONNECTION (ssh src ip)
    network → NETWORK_CONNECTION + PROCESS
    file    → FILE + PROCESS
    audit   → PROCESS + NETWORK_CONNECTION + FILE
    ossec   → FILE (rotated log path)
    generic → all available fields

All Linux nodes carry os="linux" property for graph colouring.
"""

import os

import pika
import json
import time
from neo4j_utils.neo4j_search import merge_node
from neo4j_utils.constructors.sysmon_parser import parse_event
from neo4j_utils.constructors.linux_parser import parse_linux_event, is_linux_log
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
    ('node_create', 'create'),
    ('link_queue',  'link'),
]:
    channel.queue_declare(queue=q, durable=True)
    channel.queue_bind(queue=q, exchange='node_operations', routing_key=rk)


# ── Merge helpers ──────────────────────────────────────────────────────────

def _merge_device(evt, node_ids):
    d = evt["device"]
    if d and d.agent_id:
        nid = merge_node(d, "DEVICE", ["agent_id"])
        if nid:
            node_ids["device_id"] = nid
            print(f"   ✅ DEVICE: {nid}")

def _merge_user(evt, node_ids):
    u = evt["user"]
    if u and u.username:
        d = evt["device"]
        u.agent_id = d.agent_id if d else None  # needed for USER-[USES]->DEVICE
        nid = merge_node(u, "USER", ["username"])
        if nid:
            node_ids["user_id"] = nid
            print(f"   ✅ USER: {nid}")

def _merge_process(evt, node_ids):
    p = evt["process"]
    if not p or not p.process_name:
        return
    d = evt["device"]
    p.agent_id = d.agent_id if d else None  # needed for DEVICE-[SPAWNS]->PROCESS
    # Prefer GUID as sole merge key (unique per OS instance);
    # fall back to agent_id+name+pid so same process on different devices stays separate
    if p.process_guid:
        merge_keys = ["process_guid"]
    else:
        merge_keys = ["agent_id", "process_name", "process_pid"]
    nid = merge_node(p, "PROCESS", merge_keys)
    if nid:
        node_ids["process_id"] = nid
        print(f"   ✅ PROCESS: {nid}")

def _merge_network(evt, node_ids):
    nc = evt["network_conn"]
    if nc and nc.source_ip and nc.destination_ip:
        d = evt["device"]
        nc.agent_id = d.agent_id if d else None  # needed for DEVICE-[CONNECT]->NC
        nid = merge_node(nc, "NETWORK_CONNECTION",
                         ["source_ip", "destination_ip", "source_port", "destination_port"])
        if nid:
            node_ids["network_id"] = nid
            print(f"   ✅ NETWORK_CONNECTION: {nid}")

def _merge_file(evt, node_ids):
    f = evt["file"]
    if f and f.path:
        nid = merge_node(f, "FILE", ["path"])
        if nid:
            node_ids["file_id"] = nid
            print(f"   ✅ FILE ({f.file_type}): {nid}")

def _merge_registry(evt, node_ids):
    rk = evt["registry_key"]
    if rk and rk.key_path:
        nid = merge_node(rk, "REGISTRY_KEY", ["key_path"])
        if nid:
            node_ids["registry_id"] = nid
            print(f"   ✅ REGISTRY_KEY: {nid}")

def _merge_dns(evt, node_ids):
    dq = evt["dns_query"]
    if dq and dq.query_name:
        nid = merge_node(dq, "DNS_QUERY", ["query_name"])
        if nid:
            node_ids["dns_id"] = nid
            print(f"   ✅ DNS_QUERY: {nid}")

def _merge_pipe(evt, node_ids):
    p = evt["pipe"]
    if p and p.pipe_name:
        nid = merge_node(p, "PIPE", ["pipe_name"])
        if nid:
            node_ids["pipe_id"] = nid
            print(f"   ✅ PIPE: {nid}")

def _merge_wmi(evt, node_ids):
    w = evt["wmi_subscription"]
    if w and w.subscription_name:
        nid = merge_node(w, "WMI_SUBSCRIPTION", ["subscription_name"])
        if nid:
            node_ids["wmi_id"] = nid
            print(f"   ✅ WMI_SUBSCRIPTION: {nid}")


# ── Callback ───────────────────────────────────────────────────────────────

def _dispatch_linux(evt: dict, node_ids: dict):
    """Merge Linux nodes based on the event category detected by linux_parser."""
    category = evt.get("linux_category", "generic")
    # DEVICE is always merged by the caller; USER is merged here for auth events
    # where the user is the primary artifact.
    if category == "exec":
        _merge_process(evt, node_ids)
        _merge_file(evt, node_ids)      # FILE node for the executed binary/script

    elif category == "auth":
        _merge_user(evt, node_ids)    # re-merge in case parser found a better username
        _merge_network(evt, node_ids) # SSH source IP
        _merge_process(evt, node_ids) # sudo / executed command (may be None — helper skips)

    elif category == "network":
        _merge_network(evt, node_ids)
        _merge_process(evt, node_ids)

    elif category == "file":
        _merge_file(evt, node_ids)
        _merge_process(evt, node_ids)

    elif category in ("audit", "generic"):
        _merge_process(evt, node_ids)
        _merge_network(evt, node_ids)
        _merge_file(evt, node_ids)

    elif category == "ossec":
        _merge_file(evt, node_ids)   # rotated log file path, if extracted


def callback(ch, method, properties, body):
    try:
        log_dict  = json.loads(body.decode())
        node_ids  = {}

        # Detect origin OS — c1 injects _os; fall back to field detection
        is_linux = log_dict.get("_os") == "linux" or is_linux_log(log_dict)

        if is_linux:
            evt      = parse_linux_event(log_dict)
            event_id = evt["linux_category"]
            print(f"📝 [c2] linux category={event_id} | rule={log_dict.get('rule.id', 'n/a')}")
        else:
            evt      = parse_event(log_dict)
            event_id = evt["event_id"]
            print(f"📝 [c2] event_id={event_id or 'wazuh'}")

        # Always ensure DEVICE exists
        _merge_device(evt, node_ids)

        if is_linux:
            # Always merge user from Linux event (may be None — helper handles it)
            _merge_user(evt, node_ids)
            _dispatch_linux(evt, node_ids)
        else:
            # Windows / Sysmon path
            _merge_user(evt, node_ids)

            if event_id == "1":           # ProcessCreate
                _merge_process(evt, node_ids)

            elif event_id == "3":         # NetworkConnect
                _merge_process(evt, node_ids)
                _merge_network(evt, node_ids)

            elif event_id in ("6", "7"):  # DriverLoad / ImageLoad
                _merge_file(evt, node_ids)
                _merge_process(evt, node_ids)

            elif event_id in ("11", "15"):# FileCreate / ADS
                _merge_file(evt, node_ids)
                _merge_process(evt, node_ids)

            elif event_id == "12":        # RegistryCreate
                _merge_registry(evt, node_ids)
                _merge_process(evt, node_ids)

            elif event_id == "17":        # PipeCreate
                _merge_pipe(evt, node_ids)
                _merge_process(evt, node_ids)

            elif event_id in ("19", "20", "21"):  # WMI
                _merge_wmi(evt, node_ids)
                _merge_process(evt, node_ids)

            elif event_id == "22":        # DNSQuery
                _merge_dns(evt, node_ids)
                _merge_process(evt, node_ids)

            else:                         # Non-Sysmon Wazuh fallback
                _merge_process(evt, node_ids)
                _merge_network(evt, node_ids)

        # Forward to link_queue for relationship creation
        if node_ids:
            payload = {
                "raw_log":  log_dict,
                "event_id": event_id,
                "node_ids": node_ids,
            }
            channel.basic_publish(
                exchange='node_operations',
                routing_key='link',
                body=json.dumps(payload),
                properties=pika.BasicProperties(delivery_mode=2),
            )
            print(f"   📤 → link_queue | nodes: {list(node_ids.keys())}")

        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c2 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


channel.basic_qos(prefetch_count=1)
channel.basic_consume(queue='node_create', on_message_callback=callback)

print("🎯 [c2-create] Waiting for node_create messages... (Ctrl+C to stop)")
try:
    channel.start_consuming()
except KeyboardInterrupt:
    print("\n⏹️ Shutting down c2...")
    channel.stop_consuming()
    connection.close()
except Exception as e:
    print(f"❌ Consumer error: {e}")
    connection.close()
