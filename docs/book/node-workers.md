# Node workers: merge and lifecycle

## c2: create or refresh entities

c2 chooses a parser from the `_os` annotation, always merges the device, then dispatches.

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c2-create_new_node.py#L212-L271"><code>c2-create_new_node.py</code> · lines 212–271</a></div>

Each `_merge_*` helper records the resulting element ID in `node_ids`; those IDs are the handoff to c4.

## Identity rules

The merge key decides what "the same thing" means.

| Label | Merge key | Consequence |
| --- | --- | --- |
| `DEVICE` | `agent_id` | One node per Wazuh agent |
| `USER` | `username` | The same name on two hosts or domains shares a node |
| `PROCESS` | `process_guid`, else `agent_id` + name + PID | GUIDs resist PID reuse |
| `NETWORK_CONNECTION` | source IP, destination IP, source port, destination port | Repeats collapse into one node |
| `FILE` | `path` | The same path on two machines is one node |
| `REGISTRY_KEY` | `key_path` | |
| `DNS_QUERY` | `query_name` | |
| `PIPE` | `pipe_name` | |
| `WMI_SUBSCRIPTION` | `subscription_name` | |

## The merge primitive

```python
def merge_node(obj, label: str, merge_keys: list) -> str:
    """
    MERGE a Neo4j node — create if not exists, update in place if found.
    merge_keys: attributes used to identify the node uniquely (must not be None).
    All other non-None attributes are written via SET n += props.
    Returns element ID on success, None on failure.
    """
    properties = vars(obj)

    merge_props = {k: properties[k] for k in merge_keys
                   if k in properties and properties[k] is not None}

    if len(merge_props) < len(merge_keys):
        print(f"⚠️  merge_node: one or more merge keys are None for {label} — skipping")
        return None

    # All non-None properties (including merge keys) for the SET clause
    set_props = {k: v for k, v in properties.items() if v is not None}

    merge_pattern = ", ".join(f"{k}: ${k}" for k in merge_props)
    query = (
        f"MERGE (n:{label} {{{merge_pattern}}}) "
        f"ON CREATE SET n += $set_props, n.created_at = datetime() "
        f"ON MATCH SET n += $set_props "
        f"RETURN elementId(n)"
    )

    params = {**merge_props, "set_props": set_props}

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            if result.records:
                return result.records[0][0]
        except Exception as e:
            print(f"❌ Failed to merge {label} node: {e}")
            return None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L322-L358"><code>neo4j_search.py</code> · lines 322–358</a></div>

- Values are passed as **query parameters**. Labels and key names come from code.
- `ON CREATE` stamps `created_at`; later observations update properties and keep the original creation time.
- A missing merge key skips the write, which prevents a "catch-all" node.

The connection helper opens and verifies a new driver for each operation. This is simple and robust, and is the first thing to change for throughput.

```python
@contextmanager
def get_driver():
    """Context manager to open a Neo4j driver and close it automatically."""
    driver = GraphDatabase.driver(URI, auth=AUTH)
    try:
        driver.verify_connectivity()
        yield driver
    finally:
        driver.close()
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L11-L19"><code>neo4j_search.py</code> · lines 11–19</a></div>

## c3: updates, tampering and removal

| Event | Action |
| --- | --- |
| 2 | Merge file and process |
| 4 | Merge device and user |
| 13 | Merge registry key and process |
| 25 | Merge process, set `tampered`, `tamper_type`, `tampered_at` |
| 5 | `DETACH DELETE` the process, found by GUID, else name and PID |
| 14 | `DETACH DELETE` the registry key |
| 23 | `DETACH DELETE` the file |

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c3-update_exsiting_node.py#L147-L194"><code>c3-update_exsiting_node.py</code> · lines 147–194</a></div>

> **Design trade-off.** Deleting on termination keeps the graph a picture of *current* state, but removes evidence an investigator may want later. Marking nodes as terminated would preserve history. Snapshots are the only record in the current design, and only for states that c5 saw.
