"""
c5 — Diff-Aware Graph Snapshot
Consumes from snapshot_queue (triggered by c4 after link creation, or c3 after
node deletion). Saves a full Neo4j graph snapshot to snapshots/ as a timestamped
JSON file.

DIFF CHECK: if neither the node count nor relationship count changed since the
last snapshot, the message is acknowledged and NO file is written. This prevents
thousands of identical snapshots when the same log pattern repeats.

Each snapshot file records:
  - full node + relationship lists
  - snapshot_time, trigger_event_timestamp, trigger_event_id
  - duration_since_last_seconds (how long the previous state "lived")
  - delta_nodes, delta_relationships (change vs previous snapshot)
"""

import pika
import json
import os
import time
from datetime import datetime, timezone
from neo4j_utils.neo4j_search import get_graph_snapshot
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

SNAPSHOTS_DIR      = os.path.join(os.path.dirname(os.path.abspath(__file__)), "snapshots")
LAST_SNAPSHOT_FILE = os.path.join(SNAPSHOTS_DIR, ".last_snapshot.json")

os.makedirs(SNAPSHOTS_DIR, exist_ok=True)


def _load_last_meta() -> dict:
    if os.path.exists(LAST_SNAPSHOT_FILE):
        try:
            with open(LAST_SNAPSHOT_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _save_last_meta(meta: dict):
    with open(LAST_SNAPSHOT_FILE, 'w') as f:
        json.dump(meta, f, indent=2, default=str)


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
channel.queue_declare(queue='snapshot_queue', durable=True)
channel.queue_bind(queue='snapshot_queue', exchange='node_operations', routing_key='snapshot')


def callback(ch, method, properties, body):
    try:
        trigger   = json.loads(body.decode())
        now       = datetime.now(timezone.utc)
        now_iso   = now.isoformat()
        last_meta = _load_last_meta()

        # ── Fetch current graph state ──────────────────────────────────────
        snapshot = get_graph_snapshot(limit=10000)
        if snapshot is None:
            print("❌ get_graph_snapshot returned None — requeueing")
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
            return

        cur_nodes = snapshot["metadata"]["total_nodes"]
        cur_rels  = snapshot["metadata"]["total_relationships"]
        lst_nodes = last_meta.get("total_nodes", -1)
        lst_rels  = last_meta.get("total_relationships", -1)

        # ── Diff check ────────────────────────────────────────────────────
        if cur_nodes == lst_nodes and cur_rels == lst_rels:
            print(f"📊 No graph change (nodes={cur_nodes}, rels={cur_rels}) — snapshot skipped")
            ch.basic_ack(delivery_tag=method.delivery_tag)
            return

        # ── Compute duration and deltas ───────────────────────────────────
        duration_sec  = None
        last_ts_str   = last_meta.get("snapshot_time")
        if last_ts_str:
            try:
                last_ts      = datetime.fromisoformat(last_ts_str)
                duration_sec = (now - last_ts).total_seconds()
            except Exception:
                pass

        delta_nodes = cur_nodes - lst_nodes if lst_nodes >= 0 else None
        delta_rels  = cur_rels  - lst_rels  if lst_rels  >= 0 else None

        # ── Annotate metadata ─────────────────────────────────────────────
        snapshot["metadata"].update({
            "snapshot_time":               now_iso,
            "trigger_event_timestamp":     trigger.get("trigger_timestamp"),
            "trigger_event_id":            trigger.get("event_id"),
            "trigger_note":                trigger.get("note"),
            "duration_since_last_seconds": duration_sec,
            "delta_nodes":                 delta_nodes,
            "delta_relationships":         delta_rels,
            "trigger_node_ids":            trigger.get("node_ids", {}),
            "trigger_links_created":       trigger.get("links_created", 0),
        })

        # ── Save to file ──────────────────────────────────────────────────
        safe_ts  = now_iso.replace(":", "-").replace("+", "Z").replace(".", "-")
        filename = os.path.join(SNAPSHOTS_DIR, f"snapshot_{safe_ts}.json")

        with open(filename, "w") as f:
            json.dump(snapshot, f, indent=2, default=str)

        dur_str   = f"{duration_sec:.1f}s" if duration_sec is not None else "first"
        dn_str    = f"{delta_nodes:+d}" if delta_nodes is not None else "n/a"
        dr_str    = f"{delta_rels:+d}"  if delta_rels  is not None else "n/a"

        print(f"✅ Snapshot saved: {os.path.basename(filename)}")
        print(f"   nodes={cur_nodes} ({dn_str})  rels={cur_rels} ({dr_str})  lived={dur_str}")

        _save_last_meta({
            "snapshot_time":       now_iso,
            "filename":            filename,
            "total_nodes":         cur_nodes,
            "total_relationships": cur_rels,
        })

        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c5 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


channel.basic_qos(prefetch_count=1)
channel.basic_consume(queue='snapshot_queue', on_message_callback=callback)

print("🎯 [c5-snapshot] Waiting for snapshot_queue messages... (Ctrl+C to stop)")
print(f"   Snapshots directory: {SNAPSHOTS_DIR}")
try:
    channel.start_consuming()
except KeyboardInterrupt:
    print("\n⏹️ Shutting down c5...")
    channel.stop_consuming()
    connection.close()
except Exception as e:
    print(f"❌ Consumer error: {e}")
    connection.close()
