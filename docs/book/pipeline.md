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
