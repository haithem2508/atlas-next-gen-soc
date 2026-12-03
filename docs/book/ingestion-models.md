# How three telemetry sources become graph data

The graph preserves different kinds of evidence from endpoint and network telemetry. Start with the source of a record, then choose the parser and graph model that apply to it.

## Windows Sysmon

1. c1 uses the Sysmon event ID to classify create, lifecycle and edge-only events.
2. The Sysmon parser constructs the subset of entities present in that event. Event 1 yields process information. Event 3 can yield a process and a network connection. Event 22 supplies a DNS query. Missing fields can leave a particular entity absent.
3. c2 merges the entities selected by the event branch, and c4 attaches relationships. Lifecycle events go through c3, which handles updates or termination. Edge-only events can reach c4 without a new-node step.

| c2 entity | Merge key used by its helper | Interpretation |
| --- | --- | --- |
| Process with GUID | Process GUID | Records carrying the same GUID can refer back to one process |
| Process without GUID | Agent ID, process name, PID | PID reuse can complicate interpretation over long time windows |
| Network connection | Source IP, destination IP, source port, destination port | Host identity and transport are outside this helper's merge key |
| User | Username | Review domain and device context when names recur |
| File | Path | The same path string can appear on multiple machines |
| DNS query | Query name | Repeated observations can contribute to one graph entity |

These keys determine what a graph count means. For example, a connection node can represent several observations with the same four endpoint fields. To estimate event frequency, use an event source with the required timestamps and counting semantics. [Node merge helpers](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c2-create_new_node.py)

## Linux Wazuh

c1 marks recognized Linux alerts and routes them to creation. c2 calls the Linux parser and dispatches on the resulting category. For an execution event it attempts to merge a process and a file for the executed image or script. For an authentication event it attempts to merge a user and a network connection when the event supplies endpoint information.

A device can therefore exist even when a specific process, file, or connection is missing. When investigating Linux authentication data, check the decoded username and source fields before assuming that every alert produces an identical set of nodes. [Linux parsing and event classification](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py)

## Suricata

Suricata has a dedicated RabbitMQ consumer. It calls `parse_suricata_event` and acknowledges records the parser skips. For a supported alert it resolves the source and destination IPs and the alert itself. Available flow, protocol and host data contribute additional relationships. The callback also checks an external source IP against existing indicators when the address passes its privacy check.

An endpoint question such as “which executable opened this connection?” starts with the process-to-connection graph. A network question such as “what signature fired for this endpoint?” starts with the Suricata alert. An address shared by the two observations can suggest a follow-up investigation. Confirm the direction, timestamp and host before attributing both records to the same activity. [Suricata consumer](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/suricata/consumer.py)
