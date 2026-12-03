# Suricata alert pipeline

Network alerts have a different shape from endpoint events, so they have their own consumer, parser, models and graph operations under `services/graph-ingestion/suricata/`.

## Alert graph

```mermaid
flowchart LR
  S["IP_Address<br/>source"] -- "GENERATED {src_port}" --> A["Alert"]
  D["IP_Address<br/>destination"] -- "TARGETED_BY {dst_port}" --> A
  A -- OVER --> P["Protocol"]
  A -- CONTAINS --> F["Flow"]
  A -- TRIGGERED_ON --> H["Host"]
  A -- "MATCHES {score}" --> I["IOC"]
```

Both address edges point **toward** the alert.

## Consume, parse, write

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/consumer.py#L115-L181"><code>consumer.py</code> · lines 115–181</a></div>

The decoder tolerates a double-encoded JSON string. Records that are not alerts are acknowledged and dropped.

## Format-agnostic field lookup

```python
def _get(d: dict, *keys, default=None):
    """
    Try multiple key paths, return first non-None value.
    Handles both:
    - Flat dot-notation keys (Logstash output): {"source.ip": "1.2.3.4"}
    - Nested dicts: {"source": {"ip": "1.2.3.4"}}
    """
    for key in keys:
        # Try flat key first (Logstash flattens everything)
        val = d.get(key)
        if val is not None:
            return val
        # Try nested traversal
        parts = key.split(".")
        if len(parts) > 1:
            val = d
            for p in parts:
                if not isinstance(val, dict):
                    val = None
                    break
                val = val.get(p)
            if val is not None:
                return val
    return default
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/parser.py#L15-L38"><code>parser.py</code> · lines 15–38</a></div>

## Stable alert identity

```python
flow_id_raw  = _get(log,
                    "suricata.eve.flow_id",
                    "data.suricata.flow_id",
                    "flow.id")
flow_id      = str(flow_id_raw) if flow_id_raw else f"{src_ip_str}:{src_port}-{dst_ip_str}:{dst_port}"
alert_id     = f"{flow_id}:{signature_id}" if signature_id else f"{flow_id}:{signature[:40]}"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/parser.py#L123-L128"><code>parser.py</code> · lines 123–128</a></div>

**Verified** for flow `7001` and signature `9000001`: `alert_id` is `7001:9000001`.

## Addresses become hot-spot indicators

```python
def merge_ip(ip_obj, timestamp: str = None) -> str:
    """
    MERGE IP_Address node.
    ON MATCH: increments alert_count, updates last_seen.
    ON CREATE: sets all static properties.
    Returns elementId.
    """
    ts = timestamp or _now()
    static = {k: v for k, v in vars(ip_obj).items() if v is not None}

    query = """
    MERGE (ip:IP_Address {address: $address})
    ON CREATE SET ip += $static, ip.alert_count = 1,  ip.last_seen = $ts
    ON MATCH  SET ip.alert_count = ip.alert_count + 1, ip.last_seen = $ts
    RETURN elementId(ip)
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, address=ip_obj.address,
                                          static=static, ts=ts)
            for rec in result:
                return rec[0]
        except Exception as e:
            print(f"❌ merge_ip({ip_obj.address}): {e}")
            return None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/neo4j_ops.py#L94-L118"><code>neo4j_ops.py</code> · lines 94–118</a></div>

`alert_count` increments on every match, so a replayed alert increments it again even though the `Alert` node is merged.

## Passive IOC matching

External source addresses are compared with `IOC` nodes already in the graph. No external call is made.

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/consumer.py#L83-L110"><code>consumer.py</code> · lines 83–110</a></div>

The score reflects whether the feed is named (1.0) or unknown (0.5). It is independent of signature severity. Nothing in this repository loads `IOC` nodes; a threat-intelligence import is expected to provide them. `Port` and `Campaign` models and their merge helpers exist but the consumer does not write them.

Python's `is_private` also classifies documentation ranges such as `192.0.2.0/24` as private, so use a different test address to exercise IOC matching.

## Diagnose one alert

```cypher
MATCH (a:Alert {alert_id: $alert_id})
OPTIONAL MATCH (src:IP_Address)-[s:GENERATED]->(a)
OPTIONAL MATCH (dst:IP_Address)-[d:TARGETED_BY]->(a)
RETURN a.signature, a.severity, src.address, s.src_port, dst.address, d.dst_port
```

A network alert records what a sensor saw. Attributing it to a process needs endpoint evidence for the same host, endpoints and time window.
