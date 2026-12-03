# Telemetry pipeline

RabbitMQ is the asynchronous boundary between the telemetry producers and Neo4j. The direct exchange `new_logs_from_siem` delivers Wazuh/Sysmon events with routing key `new_logs`. The c1 router classifies each event and publishes to the `node_operations` exchange.

| Worker | Queue or routing key | Role |
| --- | --- | --- |
| c1 | Queue `new_logs` | Classify Windows Sysmon or Linux Wazuh events |
| c2 | Queue `node_create`, key `create` | Normalize entities, merge nodes, and request relationship processing |
| c3 | Queue `node_lifecycle`, key `lifecycle` | Update the lifecycle of existing entities and publish follow-up messages |
| c4 | Queue `link_queue`, key `link` | Derive relationships and request a snapshot |
| c5 | Queue `snapshot_queue`, key `snapshot` | Fetch graph state and save selected snapshots |

The separate Suricata consumer uses `siem.suricata` by default for its queue and routing key. It parses supported Suricata alerts and writes their graph representation directly.

For delayed results, check the input queue, the downstream queue, and the corresponding worker logs in that order. A broker accepting an event shows that the message was received. The Neo4j query confirms whether the workers materialized it.

![Deployment diagram showing telemetry collection, SIEM, alerting, SOAR, and analysis](screenshots/atlas-architecture.png)

*Architecture of an existing deployment.*

## Data flow from collection to investigation

![Wazuh and Sysmon events pass through RabbitMQ and graph workers into Neo4j, while Suricata and knowledge documents follow separate paths](diagrams/telemetry-pipeline.svg)

1. **Classify the event.** The c1 callback parses the JSON body. Sysmon events are classified by event ID. Linux Wazuh alerts are identified and forwarded with an operating-system hint so c2 selects the corresponding parser.
2. **Resolve entities.** The constructors turn fields from telemetry into device, user, process, file, or connection records. c2 merges nodes and forwards their identifiers to the relationship worker. A Sysmon process GUID gives the worker a more useful correlation key than a process name alone.
3. **Apply lifecycle and relationship work.** c3 handles selected updates and deletions. c4 interprets event-specific relationships using the nodes supplied by earlier stages, or finds existing nodes for edge-only events.
4. **Record selected graph states.** c5 retrieves a bounded snapshot, compares node and relationship counts with the last saved snapshot, and stores a new JSON artifact when those counts differ. Property changes can leave both counts stable, so the snapshot stream cannot serve as a complete change log.
5. **Investigate through the API.** An analyst query reads graph evidence from Neo4j. If the question also needs policy or document context, the knowledge tool uses Qdrant as a separate source.

### Delivery and failure behavior

The workers acknowledge a message after their processing path succeeds and requeue selected failures. The publish and database operations cross service boundaries, so a retry can repeat work after a partial success. Read the merge keys and relationship handling before changing how a parser identifies an entity.

An accepted RabbitMQ publish proves delivery to the broker, not that c4 created the expected edge. For the worked investigation, verify the queue drains and then query Neo4j for the process and connection. If the node exists without the edge, focus on the c4 routing, the event classification, and the forwarded identifiers.
