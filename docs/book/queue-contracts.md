# RabbitMQ topology and contracts

## Topology

| Exchange (direct, durable) | Routing key | Queue | Producer → consumer |
| --- | --- | --- | --- |
| `new_logs_from_siem` | `new_logs` | `new_logs` | SIEM → c1 |
| `node_operations` | `create` | `node_create` | c1 → c2 |
| `node_operations` | `lifecycle` | `node_lifecycle` | c1 → c3 |
| `node_operations` | `link` | `link_queue` | c1, c2, c3 → c4 |
| `node_operations` | `snapshot` | `snapshot_queue` | c3, c4 → c5 |
| `siem.events` (configurable) | `siem.suricata` | `siem.suricata` | Logstash → Suricata consumer |

Workers declare what they need at startup. Declarations are idempotent, so start order is forgiving once the broker is up.

## Resilient connection

Every worker retries with exponential backoff while RabbitMQ is starting.

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c1-routing_to_update_or_create.py#L29-L44"><code>c1-routing_to_update_or_create.py</code> · lines 29–44</a></div>

## Acknowledgement discipline

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c1-routing_to_update_or_create.py#L107-L125"><code>c1-routing_to_update_or_create.py</code> · lines 107–125</a></div>

| Setting | Effect |
| --- | --- |
| `delivery_mode=2` | Messages are persisted by the broker |
| `basic_ack` after publish | The input is removed only once the next message has been handed off |
| `basic_nack(requeue=True)` | A failed message is retried |
| `prefetch_count=1` | Each worker holds one unacknowledged message at a time |

## Message shapes

**c1 → c2 / c3:** the original event plus three annotations. (c1 → c4 uses the envelope below.)

```json
{ "agent.id": "101", "data.win.system.eventID": "3", "...": "...",
  "_event_id": "3", "_operation": "create", "_os": "windows" }
```

**c1 / c2 / c3 → c4:** an envelope that carries resolved node IDs. c1 sends it with an empty `node_ids`.

```json
{ "raw_log": { "...": "annotated event" },
  "event_id": "3",
  "node_ids": { "device_id": "...", "user_id": "...",
                "process_id": "...", "network_id": "..." } }
```

**c4 → c5:** a snapshot trigger.

```json
{ "trigger_timestamp": null, "event_id": "3",
  "node_ids": { "...": "..." }, "links_created": 1 }
```

## Edge-only events

Sysmon 8, 10 and 18 relate things that usually exist already, so c1 sends them straight to c4. Because every message on `link_queue` must have the same shape, c1 wraps them in the envelope:

```python
# c4 consumes an envelope; c2 and c3 consume the annotated event itself.
message = log_dict
if routing_key == 'link':
    message = {"raw_log": log_dict, "event_id": log_dict['_event_id'], "node_ids": {}}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c1-routing_to_update_or_create.py#L102-L105"><code>c1-routing_to_update_or_create.py</code> · lines 102–105</a></div>

c4 then resolves or merges the two ends itself, and attaches them to their device.

> **Verified** against a live Neo4j: events 8, 10 and 18 create `INJECTED_INTO`, `ACCESSED_PROCESS` and `CONNECTED_PIPE`, including for a device the graph had not seen before.

## Delivery guarantees

Database writes, follow-up publishes and acknowledgements are three separate operations, which gives **at-least-once** behaviour. `MERGE` keeps replays from duplicating entities. Publisher confirms and a dead-letter policy are not configured, so a permanently bad message is redelivered indefinitely.

One caveat: the Neo4j helper functions mostly catch their own exceptions and return `None` or `False`. A database failure inside them does not reach the worker's `except`, so the message can be acknowledged although the write did not happen.
