# Relationship worker

c4 turns resolved entities into the edges that make the graph useful.

## Two linking strategies

```python
def _link(a, b, rel, props, counter):
    """elementId-based MERGE for relationships where attribute-based lookup doesn't apply."""
    if a and b:
        if merge_link_nodes(a, b, rel, props):
            print(f"   🔗 {rel}")
            counter[0] += 1
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c4-snapshot_finerprint.py#L135-L140"><code>c4-snapshot_finerprint.py</code> · lines 135–140</a></div>

```python
def merge_link_nodes(from_node_id: str, to_node_id: str,
                     relationship: str, rel_properties: dict = None) -> bool:
    """
    MERGE a relationship between two nodes (avoids duplicates).
    rel_properties are set only on CREATE (preserves original timestamps on re-encounter).
    Returns True if relationship exists/was created, False on failure.
    """
    if not from_node_id or not to_node_id or not relationship:
        print("merge_link_nodes: missing from_node_id, to_node_id, or relationship")
        return False

    rel_properties = rel_properties or {}

    on_create_clause = ""
    if rel_properties:
        set_parts = ", ".join(f"r.{k} = ${k}" for k in rel_properties)
        on_create_clause = f" ON CREATE SET {set_parts}"

    query = (
        f"MATCH (a) WHERE elementId(a) = $from_node_id "
        f"MATCH (b) WHERE elementId(b) = $to_node_id "
        f"MERGE (a)-[r:{relationship}]->(b)"
        f"{on_create_clause} "
        f"RETURN elementId(r)"
    )

    with get_driver() as driver:
        try:
            params = {"from_node_id": from_node_id, "to_node_id": to_node_id,
                      **rel_properties}
            result = driver.execute_query(query, **params)
            return bool(result.records)
        except Exception as e:
            print(f"❌ Failed to merge {relationship} relationship: {e}")
            return False
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L361-L395"><code>neo4j_search.py</code> · lines 361–395</a></div>

| Strategy | Used for | Why |
| --- | --- | --- |
| By element ID | Entities resolved from the same event | Exact: no ambiguity |
| By attributes | User ↔ device, device ↔ process, parent ↔ child, reversed connection pairs | Joins entities that arrived in different events |

`ON CREATE SET` preserves the first-seen time on a relationship across replays.

## Relationships created per event

This table follows the **code**. The docstring at the top of the file uses some older names. In addition, every Windows event that resolves a process creates `DEVICE-SPAWNS->PROCESS`.

| Event | Relationships |
| --- | --- |
| 1 | `USER-USES->DEVICE`, `DEVICE-SPAWNS->PROCESS`, `PROCESS-SPAWNS->PROCESS` (parent to child) |
| 3 | `USES`, `DEVICE-CONNECT->NETWORK_CONNECTION`, `PROCESS-CONNECT->NETWORK_CONNECTION`, `CONN_TIED` between mirrored connections |
| 6 | `USES`, `SPAWNS`, `DEVICE-LOADED_DRIVER->FILE` |
| 7 | `USES`, `PROCESS-LOADED_DLL->FILE` |
| 8, 10 | `USES`, `INJECTED_INTO` or `ACCESSED_PROCESS`, `SPAWNS` to both processes |
| 11, 15 | `USES`, `PROCESS-CREATED_FILE->FILE` |
| 12 | `USES`, `CREATED_REGISTRY`, `DEVICE-HAS_REGISTRY->REGISTRY_KEY` |
| 13 | `PROCESS-MODIFIED_REGISTRY->REGISTRY_KEY` |
| 17 | `USES`, `PROCESS-CREATED_PIPE->PIPE` |
| 18 | `USES`, `CONNECTED_PIPE`, `SPAWNS` |
| 19–21 | `USES`, `REGISTERED_WMI`, `DEVICE-HAS_WMI->WMI_SUBSCRIPTION` |
| 22 | `USES`, `QUERIED_DNS`, `DEVICE-HAS_DNS->DNS_QUERY` |
| Linux | `USES`, `SPAWNS`, `HAS_CONNECTION`, `PROCESS-INITIATES->NETWORK_CONNECTION`, `EXECUTED` or `CREATED_FILE`, `HAS_FILE` when there is no process |

Two things to note when writing queries:

- Process-to-connection is `CONNECT` on Windows and `INITIATES` on Linux. Match both with `-[:CONNECT|INITIATES]->`.
- `DEVICE-SPAWNS->PROCESS` means "this process was observed on this device", whichever event revealed it.

## Every process hangs off its device

```python
# Every process observed on a device hangs off that device, whichever
# event revealed it. The analyst queries rely on this edge.
_link(node_ids.get("device_id"), process_id, "SPAWNS", rp, links)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c4-snapshot_finerprint.py#L236-L238"><code>c4-snapshot_finerprint.py</code> · lines 236–238</a></div>

## Event 3 in code

```python
# ── Event 3: NetworkConnect ───────────────────────────────────────
elif event_id == "3":
    # Attribute-based: USER-[USES]->DEVICE, DEVICE-[CONNECT]->NC, CONN_TIED
    _attr_links(link_user_device, links, agent_id, timestamp)
    if network and network.source_ip and network.destination_ip:
        _attr_links(link_device_network, links, agent_id,
                    source_ip=network.source_ip,
                    destination_ip=network.destination_ip,
                    source_port=network.source_port,
                    destination_port=network.destination_port,
                    timestamp=timestamp)
        _attr_links(link_tied_networks, links,
                    network.source_ip, network.destination_ip,
                    network.source_port, network.destination_port,
                    timestamp)
    # PROCESS-[CONNECT]->NC uses elementIds (process+nc from same event)
    network_id = node_ids.get("network_id")
    _link(process_id, network_id, "CONNECT", rp, links)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c4-snapshot_finerprint.py#L257-L274"><code>c4-snapshot_finerprint.py</code> · lines 257–274</a></div>

## Parent → child

```python
def link_parent_child_process(agent_id: str, parent_name: str, child_name: str,
                               child_pid=None, timestamp=None) -> int:
    """
    MERGE PROCESS(parent)-[SPAWNS]->PROCESS(child) within the same device tree.
    parent_name must match a PROCESS node with same agent_id.
    child must also have parent_name attribute set to parent_name.
    Returns count of relationships created/matched.
    """
    if not agent_id or not parent_name or not child_name:
        return 0
    ts = timestamp or str(datetime.now())
    if child_pid is not None:
        query = """
        MATCH (parent:PROCESS {agent_id: $agent_id, process_name: $parent_name})
        MATCH (child:PROCESS {agent_id: $agent_id, process_name: $child_name,
                              process_pid: $child_pid})
        WHERE elementId(parent) <> elementId(child)
        MERGE (parent)-[r:SPAWNS]->(child)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, parent_name=parent_name,
                      child_name=child_name, child_pid=child_pid, ts=ts)
    else:
        query = """
        MATCH (parent:PROCESS {agent_id: $agent_id, process_name: $parent_name})
        MATCH (child:PROCESS {agent_id: $agent_id, process_name: $child_name})
        WHERE child.parent_name = $parent_name
          AND elementId(parent) <> elementId(child)
        MERGE (parent)-[r:SPAWNS]->(child)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, parent_name=parent_name,
                      child_name=child_name, ts=ts)
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ PROCESS-[SPAWNS]->PROCESS ({parent_name}->{child_name}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_parent_child_process: {e}")
            return 0
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L588-L632"><code>neo4j_search.py</code> · lines 588–632</a></div>

The parent is matched by name within one device, so several instances of the same parent image all receive the edge. Matching on `parent_guid`, which the parser already extracts, would make it exact.

## Mirrored connections

```python
def link_tied_networks(source_ip: str, destination_ip: str,
                       source_port: int, destination_port: int,
                       timestamp=None) -> int:
    """
    MERGE CONN_TIED between two NETWORK_CONNECTION nodes whose src/dst IPs and ports
    are the reverse of each other (bidirectional connection pair).
    Returns count of relationships created/matched.
    """
    if not source_ip or not destination_ip:
        return 0
    ts = timestamp or str(datetime.now())
    query = """
    MATCH (nc1:NETWORK_CONNECTION {source_ip: $src, destination_ip: $dst,
                                   source_port: $sp, destination_port: $dp})
    MATCH (nc2:NETWORK_CONNECTION {source_ip: $dst, destination_ip: $src,
                                   source_port: $dp, destination_port: $sp})
    WHERE elementId(nc1) <> elementId(nc2)
    MERGE (nc1)-[r1:CONN_TIED]->(nc2)
    MERGE (nc2)-[r2:CONN_TIED]->(nc1)
    ON CREATE SET r1.since = $ts, r2.since = $ts
    RETURN count(r1) + count(r2) AS cnt
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(
                query, src=source_ip, dst=destination_ip,
                sp=source_port, dp=destination_port, ts=ts)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ NC-[CONN_TIED]->NC "
                      f"({source_ip}:{source_port} <-> {destination_ip}:{destination_port}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_tied_networks: {e}")
            return 0
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/neo4j_search.py#L669-L703"><code>neo4j_search.py</code> · lines 669–703</a></div>

## Startup backfill

On boot, c4 runs an idempotent pass that wires up Linux nodes created before the Linux-aware dispatch existed.

```python
def _backfill_linux_rels():
    """
    Idempotent MERGE pass: create relationships for Linux nodes that were
    created before c4 had the Linux-aware dispatch (safe to re-run).
    """
    queries = [
        ("USER-USES-DEVICE",
         "MATCH (u:USER {os:'linux'}) MATCH (d:DEVICE {os:'linux'}) "
         "WHERE u.agent_id = d.agent_id MERGE (u)-[:USES]->(d) RETURN count(*) AS n"),
        ("DEVICE-SPAWNS-PROCESS",
         "MATCH (d:DEVICE {os:'linux'}) MATCH (p:PROCESS {os:'linux'}) "
         "WHERE p.agent_id = d.agent_id MERGE (d)-[:SPAWNS]->(p) RETURN count(*) AS n"),
        ("DEVICE-HAS_CONNECTION-NC",
         "MATCH (d:DEVICE {os:'linux'}) MATCH (n:NETWORK_CONNECTION {os:'linux'}) "
         "WHERE n.agent_id = d.agent_id MERGE (d)-[:HAS_CONNECTION]->(n) RETURN count(*) AS n"),
    ]
    try:
        with get_driver() as driver:
            for label, q in queries:
                result = driver.execute_query(q)
                n = result.records[0]["n"] if result.records else 0
                print(f"   🔗 backfill {label}: {n} rel(s) merged", flush=True)
    except Exception as e:
        print(f"⚠️  backfill_linux_rels error: {e}", flush=True)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c4-snapshot_finerprint.py#L79-L102"><code>c4-snapshot_finerprint.py</code> · lines 79–102</a></div>
