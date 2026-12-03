"""
c1 — Event Router
Reads every log from new_logs, inspects the Sysmon event ID (Windows) or
Wazuh rule fields (Linux) and routes to the correct downstream queue:

    node_create    → events that create a new node
    node_lifecycle → events that update or delete an existing node
    link_queue     → edge-only events; no new nodes, only a relationship

Linux Wazuh logs are detected by absence of data.win.* + presence of rule.id.
They always route to node_create; _os="linux" is injected so c2 dispatches correctly.
"""

import os

import pika
import json
import time
from neo4j_utils.constructors.sysmon_parser import (
    get_event_id, get_operation,
    CREATE_IDS, LIFECYCLE_IDS, EDGE_ONLY_IDS,
)
from neo4j_utils.constructors.linux_parser import is_linux_log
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

# ── Exchange & queue declarations ──────────────────────────────────────────
channel.exchange_declare(exchange='new_logs_from_siem', exchange_type='direct', durable=True)
channel.exchange_declare(exchange='node_operations',    exchange_type='direct', durable=True)

for q, rk in [
    ('new_logs',      'new_logs'),
    ('node_create',   'create'),
    ('node_lifecycle','lifecycle'),
    ('link_queue',    'link'),
]:
    channel.queue_declare(queue=q, durable=True)

channel.queue_bind(queue='new_logs',       exchange='new_logs_from_siem', routing_key='new_logs')
channel.queue_bind(queue='node_create',    exchange='node_operations',    routing_key='create')
channel.queue_bind(queue='node_lifecycle', exchange='node_operations',    routing_key='lifecycle')
channel.queue_bind(queue='link_queue',     exchange='node_operations',    routing_key='link')


def callback(ch, method, properties, body):
    try:
        log_dict = json.loads(body.decode())

        if is_linux_log(log_dict):
            # Linux Wazuh alert — always create, c2 will dispatch by category
            log_dict['_event_id']  = None
            log_dict['_operation'] = 'create'
            log_dict['_os']        = 'linux'
            routing_key = 'create'
            queue_name  = 'node_create'
            # rule.id may be nested or flat depending on the log shipper
            rule_id = (log_dict.get("rule") or {}).get("id") or log_dict.get("rule.id", "n/a")
            print(f"→ {queue_name:15s} | event_id=linux | op=create | rule={rule_id}", flush=True)
        else:
            event_id  = get_event_id(log_dict)
            operation = get_operation(event_id)

            log_dict['_event_id']  = event_id
            log_dict['_operation'] = operation
            log_dict['_os']        = 'windows'

            if event_id in EDGE_ONLY_IDS:
                routing_key = 'link'
                queue_name  = 'link_queue'
            elif event_id in LIFECYCLE_IDS:
                routing_key = 'lifecycle'
                queue_name  = 'node_lifecycle'
            else:
                routing_key = 'create'
                queue_name  = 'node_create'

            print(f"→ {queue_name:15s} | event_id={event_id or 'n/a':>3} | op={operation}", flush=True)

        # c4 consumes an envelope; c2 and c3 consume the annotated event itself.
        message = log_dict
        if routing_key == 'link':
            message = {"raw_log": log_dict, "event_id": log_dict['_event_id'], "node_ids": {}}

        channel.basic_publish(
            exchange='node_operations',
            routing_key=routing_key,
            body=json.dumps(message),
            properties=pika.BasicProperties(delivery_mode=2),
        )
        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c1 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


channel.basic_qos(prefetch_count=1)
channel.basic_consume(queue='new_logs', on_message_callback=callback)

print("🎯 [c1-router] Waiting for new_logs messages... (Ctrl+C to stop)")
try:
    channel.start_consuming()
except KeyboardInterrupt:
    print("\n⏹️ Shutting down c1...")
    channel.stop_consuming()
    connection.close()
except Exception as e:
    print(f"❌ Consumer error: {e}")
    connection.close()
