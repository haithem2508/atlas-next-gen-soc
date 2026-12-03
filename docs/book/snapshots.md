# Diff-aware snapshots

c5 records how the graph evolves without writing a file for every event.

```mermaid
flowchart LR
  T["snapshot trigger"] --> F["read up to 10,000 nodes<br/>and the edges between them"]
  F --> D{"node or edge count<br/>changed?"}
  D -- no --> A["ack, write nothing"]
  D -- yes --> W["write snapshot JSON<br/>+ deltas and trigger"] --> M["update .last_snapshot.json"] --> A2["ack"]
```

## The change check

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c5-save-fingerprint.py#L94-L111"><code>c5-save-fingerprint.py</code> · lines 94–111</a></div>

## What a snapshot records

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c5-save-fingerprint.py#L113-L124"><code>c5-save-fingerprint.py</code> · lines 113–124</a></div>

`duration_since_last_seconds` states how long the previous graph shape lasted, which is useful for spotting bursts.

## Reading the graph

```python
# Fetch nodes efficiently with limit
node_query = f"""
MATCH (n)
RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS properties
LIMIT {limit}
"""

nodes_result = driver.execute_query(node_query)
nodes_list = []
node_ids = set()

for record in nodes_result.records:
    node_id = record["id"]
    node_ids.add(node_id)
    node_data = {
        "id": node_id,
        "labels": record["labels"],
        "properties": record["properties"]
    }
    nodes_list.append(node_data)

# Fetch relationships between the nodes
rel_query = """
MATCH (from_n)-[r]->(to_n)
WHERE elementId(from_n) IN $node_ids AND elementId(to_n) IN $node_ids
RETURN elementId(r) AS id, type(r) AS type, 
       elementId(from_n) AS from_id, elementId(to_n) AS to_id,
       properties(r) AS properties
"""

rel_result = driver.execute_query(rel_query, node_ids=list(node_ids))
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L231-L261"><code>neo4j_search.py</code> · lines 231–261</a></div>

## Limits

- Counts are the fingerprint. A property change, or one deletion plus one creation, leaves them equal and no file is written.
- Past 10,000 nodes the returned count stops growing, and the sample has no ordering guarantee.
- Snapshots contain raw telemetry. They are excluded from Git; keep it that way.

A content hash over sorted node and edge properties would close the first gap.
