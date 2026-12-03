"""
Suricata Graph Consumer
=======================
Consumes EVE alert events from RabbitMQ (suricata queue published by Logstash)
and builds a Neo4j property graph.

Graph built per alert:

  (IP_Address:src)-[:GENERATED   {src_port}]->(Alert)
  (IP_Address:dst)-[:TARGETED_BY {dst_port}]->(Alert)
  (Alert)         -[:OVER]       ->(Protocol:transport)
  (Alert)         -[:OVER]       ->(Protocol:app)        [if present]
  (Alert)         -[:CONTAINS]   ->(Flow)
  (Alert)         -[:TRIGGERED_ON]->(Host)               [if agent_id present]

IOC / Campaign links are created when the source IP matches a known IOC in Neo4j
(populated externally from a TI feed — see add_ioc_match() below).

Configuration (env vars):
  RABBITMQ_HOST            default: localhost
  RABBITMQ_PORT            default: 5672
  RABBITMQ_USER            default: guest
  RABBITMQ_PASSWORD        default: guest
  RABBITMQ_VHOST           default: /
  RABBITMQ_EXCHANGE        default: siem.events
  RABBITMQ_QUEUE_SURICATA  default: siem.suricata
"""

import os
import pika
import json
import time
import logging

from .parser import parse_suricata_event
from .neo4j_ops import (
    merge_ip, merge_host, merge_protocol, merge_flow, merge_alert,
    link_ip_generated, link_ip_targeted_by,
    link_alert_over, link_alert_contains, link_alert_host,
)

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

# ── Config from environment ────────────────────────────────────────────────

RABBITMQ_HOST     = os.getenv("RABBITMQ_HOST",           "localhost")
RABBITMQ_PORT     = int(os.getenv("RABBITMQ_PORT",       "5672"))
RABBITMQ_USER     = os.getenv("RABBITMQ_USER",           "guest")
RABBITMQ_PASSWORD = os.getenv("RABBITMQ_PASSWORD",       "guest")
RABBITMQ_VHOST    = os.getenv("RABBITMQ_VHOST",          "/")
RABBITMQ_EXCHANGE = os.getenv("RABBITMQ_EXCHANGE",       "siem.events")
SURICATA_QUEUE    = os.getenv("RABBITMQ_QUEUE_SURICATA", "siem.suricata")


# ── RabbitMQ connection ────────────────────────────────────────────────────

def create_connection():
    max_retries = 5
    for attempt in range(max_retries):
        try:
            conn = pika.BlockingConnection(
                pika.ConnectionParameters(
                    host=RABBITMQ_HOST,
                    port=RABBITMQ_PORT,
                    virtual_host=RABBITMQ_VHOST,
                    credentials=pika.PlainCredentials(RABBITMQ_USER, RABBITMQ_PASSWORD),
                    connection_attempts=3,
                    retry_delay=2,
                    heartbeat=600,
                )
            )
            return conn
        except Exception as e:
            print(f"❌ RabbitMQ connect attempt {attempt + 1}/{max_retries}: {e}")
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)
    raise RuntimeError("Failed to connect to RabbitMQ after max retries")


# ── IOC match helper (TI integration hook) ────────────────────────────────

def check_ioc_match(ip_address: str, alert_node_id: str, timestamp: str = None):
    """
    If an IOC node with value=ip_address already exists in Neo4j,
    create (Alert)-[:MATCHES {score}]->(IOC).
    This is a passive lookup — no external calls.  Populate IOC nodes
    separately from your TI feed (e.g. MISP, OpenCTI export).
    """
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from neo4j_utils.neo4j_search import get_driver
    from .neo4j_ops import link_alert_ioc

    query = """
    MATCH (ioc:IOC {value: $val})
    RETURN elementId(ioc) AS ioc_id, ioc.feed_name AS feed
    LIMIT 1
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, val=ip_address)
            if result.records:
                ioc_id = result.records[0]["ioc_id"]
                feed   = result.records[0]["feed"] or "unknown"
                score  = 1.0 if feed != "unknown" else 0.5
                if link_alert_ioc(alert_node_id, ioc_id, score=score):
                    print(f"   🔴 IOC MATCH: {ip_address} ({feed}) → Alert")
        except Exception as e:
            print(f"⚠️  IOC check failed for {ip_address}: {e}")


# ── Main callback ──────────────────────────────────────────────────────────

def callback(ch, method, properties, body):
    try:
        raw = body.decode("utf-8", errors="replace")

        # Logstash rabbitmq codec sends a plain JSON string
        try:
            log = json.loads(raw)
        except json.JSONDecodeError:
            # Try double-decode (codec may have serialized a string)
            log = json.loads(json.loads(raw))

        evt = parse_suricata_event(log)
        if evt is None:
            # Not an alert event — ack and skip silently
            ch.basic_ack(delivery_tag=method.delivery_tag)
            return

        alert     = evt["alert"]
        src_ip    = evt["src_ip"]
        dst_ip    = evt["dst_ip"]
        ts        = evt["timestamp"]

        print(f"⚡ [suricata] {alert.signature} | "
              f"{src_ip.address}:{evt['src_port']} → "
              f"{dst_ip.address}:{evt['dst_port']} | sev={alert.severity}")

        # ── Merge nodes ──────────────────────────────────────────────────
        src_id   = merge_ip(src_ip,   timestamp=ts)
        dst_id   = merge_ip(dst_ip,   timestamp=ts)
        alert_id = merge_alert(alert)
        flow_id  = merge_flow(evt["flow"])
        tp_id    = merge_protocol(evt["transport_proto"])
        ap_id    = merge_protocol(evt["app_proto"]) if evt["app_proto"] else None
        host_id  = merge_host(evt["host"])           if evt["host"]     else None

        if not alert_id:
            print(f"❌ Failed to merge Alert node — skipping")
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
            return

        # ── Relationships ────────────────────────────────────────────────
        link_ip_generated( src_id,  alert_id, src_port=evt["src_port"], timestamp=ts)
        link_ip_targeted_by(dst_id, alert_id, dst_port=evt["dst_port"], timestamp=ts)

        if flow_id:
            link_alert_contains(alert_id, flow_id)
        if tp_id:
            link_alert_over(alert_id, tp_id)
        if ap_id:
            link_alert_over(alert_id, ap_id)
        if host_id:
            link_alert_host(alert_id, host_id)

        # ── IOC match check ──────────────────────────────────────────────
        # Only check external (non-private) source IPs
        if not src_ip.is_private:
            check_ioc_match(src_ip.address, alert_id, ts)

        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ Suricata consumer error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


# ── Entry point ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    connection = create_connection()
    channel    = connection.channel()

    # Declare exchange + queue (idempotent — safe to run on every start)
    channel.exchange_declare(
        exchange=RABBITMQ_EXCHANGE,
        exchange_type="direct",
        durable=True,
    )
    channel.queue_declare(queue=SURICATA_QUEUE, durable=True)
    channel.queue_bind(
        queue=SURICATA_QUEUE,
        exchange=RABBITMQ_EXCHANGE,
        routing_key=SURICATA_QUEUE,
    )

    channel.basic_qos(prefetch_count=1)
    channel.basic_consume(queue=SURICATA_QUEUE, on_message_callback=callback)

    print(f"🦈 [suricata-consumer] Listening on queue '{SURICATA_QUEUE}'")
    print(f"   Exchange: {RABBITMQ_EXCHANGE} | {RABBITMQ_HOST}:{RABBITMQ_PORT}")
    print(f"   Only processing event_type=alert events")

    try:
        channel.start_consuming()
    except KeyboardInterrupt:
        print("\n⏹️ Shutting down Suricata consumer...")
        channel.stop_consuming()
        connection.close()
    except Exception as e:
        print(f"❌ Consumer fatal error: {e}")
        connection.close()
