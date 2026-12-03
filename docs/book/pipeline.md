# Pipeline overview

`services/graph-ingestion` turns raw security events into graph entities. Five numbered workers form the endpoint pipeline, and a sixth consumer handles network alerts.

![Wazuh and Sysmon events pass through RabbitMQ and graph workers into Neo4j, while Suricata and knowledge documents follow separate paths](diagrams/telemetry-pipeline.svg)

```mermaid
flowchart LR
  IN(["new_logs"]) --> C1{"c1<br/>classify"}
  C1 -- create --> C2["c2<br/>merge nodes"]
  C1 -- "update / delete" --> C3["c3<br/>lifecycle"]
  C1 -- "edge only" --> C4["c4<br/>relationships"]
  C2 -- "node IDs" --> C4
  C3 -- "updated nodes" --> C4
  C3 -- "after delete" --> C5["c5<br/>snapshot"]
  C4 --> C5
  SUR(["siem.suricata"]) --> SC["Suricata consumer"]
```

| Worker | File | Consumes | Produces | Job |
| --- | --- | --- | --- | --- |
| c1 | `c1-routing_to_update_or_create.py` | `new_logs` | create, lifecycle, link | Classify and annotate |
| c2 | `c2-create_new_node.py` | `node_create` | link | Parse and merge entities |
| c3 | `c3-update_exsiting_node.py` | `node_lifecycle` | link, snapshot | Update, flag, delete |
| c4 | `c4-snapshot_finerprint.py` | `link_queue` | snapshot | Create relationships |
| c5 | `c5-save-fingerprint.py` | `snapshot_queue` | JSON files | Save changed graph states |
| Suricata | `suricata/consumer.py` | `siem.suricata` | Neo4j writes | Build alert graph |

> **Naming note.** The c4 file is named `snapshot_finerprint` but creates relationships; c5 does the snapshots.

## Shared code

| Module | Contents |
| --- | --- |
| `neo4j_utils/constructors/raw_log.py` | Entity classes: `Device`, `User`, `Process`, `NetworkConnection`, `File`, `RegistryKey`, `DnsQuery`, `Pipe`, `WmiSubscription` |
| `neo4j_utils/constructors/sysmon_parser.py` | Windows event classification and parsing |
| `neo4j_utils/constructors/linux_parser.py` | Linux alert categorization and parsing |
| `neo4j_utils/neo4j_search.py` | Connection handling, merge, link, find, delete and snapshot queries |

## Entities are plain objects

A node's properties are simply the object's attributes (`vars(obj)`), so adding a field to a class adds it to the graph.

```python
class Process:
    def __init__(self, process_name: str, process_pid: int,
                 process_guid: Optional[str]  = None,
                 command_line: Optional[str]  = None,
                 image:        Optional[str]  = None,
                 parent_guid:  Optional[str]  = None,
                 parent_pid:   Optional[int]  = None,
                 parent_name:  Optional[str]  = None,
                 agent_id:     Optional[str]  = None):
        self.process_name = process_name
        self.process_pid  = process_pid
        self.process_guid = process_guid   # Sysmon GUID — preferred lookup key
        self.command_line = command_line
        self.image        = image
        self.parent_guid  = parent_guid
        self.parent_pid   = parent_pid
        self.parent_name  = parent_name
        self.agent_id     = agent_id  # stamped at creation for DEVICE-[SPAWNS]->PROCESS linking
        self.name         = process_name  # Neo4j Browser / Bloom display caption

    def __repr__(self):
        return f"Process(name={self.process_name}, pid={self.process_pid}, guid={self.process_guid})"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/raw_log.py#L33-L54"><code>raw_log.py</code> · lines 33–54</a></div>

`global-settings.py` and `neo4j_utils/constructors/network_connection.py` are early scaffolding that no worker imports.
