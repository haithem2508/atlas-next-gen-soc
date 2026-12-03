# Lab 1 — Trace a connection from event to answer

A workstation has contacted `198.51.100.24`. Your task is to identify the initiating process, verify its destination port, and explain how Atlas found that association. The exercise uses one synthetic Sysmon event. You can follow the code with the stack stopped. The commands under each checkpoint are for a configured local deployment.

## 1. Inspect the event

Open the fixture from the repository root.

```sh
python -m json.tool examples/sysmon-network-connect.json
```

| Input field | Fixture value | Why it matters |
| --- | --- | --- |
| `agent.id` | `101` | Identifies the device during ingestion |
| `data.win.system.eventID` | `3` | Selects the Windows NetworkConnect branch |
| `data.win.eventdata.image` | `C:\Demo\sync.exe` | Supplies the process image and basename |
| `data.win.eventdata.processId` | `4120` | Numeric process identifier on this host |
| `data.win.eventdata.processGuid` | A synthetic GUID | Preferred merge key for this process |
| `data.win.eventdata.destinationPort` | `"443"` | Parsed as an integer on the connection |

Notice that the fixture uses literal dotted keys. The Sysmon parser checks names such as `data.win.eventdata.image` directly. Rewriting the same values into a nested JSON object changes what this parser can read. [Fixture source](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/examples/sysmon-network-connect.json)

## 2. Deliver the fixture

Start the local stack and open RabbitMQ management at `http://localhost:15672`. In **Exchanges**, select **new_logs_from_siem** and expand **Publish message**. Set the routing key to `new_logs`, paste the entire fixture into the payload field, and publish once. The worker declares the exchange and queues during startup. If the exchange is missing, inspect the c1 startup log first.

The c1 router decodes the body, determines the event ID and operation, and publishes onto the `node_operations` exchange. For this event the next routing key is `create`. The queue may drain before you open the management page. Worker logs or the resulting graph are stronger evidence of processing than a single queue-depth observation. [Router implementation](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c1-routing_to_update_or_create.py)

## 3. Follow the two writes that create the association

The c2 worker ensures a device exists, attempts the user merge, and enters the event-3 branch. It calls `_merge_process` and `_merge_network`. Those helpers return database identifiers in the worker's `node_ids` dictionary. For this fixture, the relevant pair is `process_id` and `network_id`. Here `process_id` holds the identifier of the graph node. The operating-system PID is the node property `process_pid`.

c2 publishes a link message with three fields: the annotated raw log, the event ID, and the resolved node IDs. c4 reads that message. In its event-3 branch, it uses the two IDs to create the directed `CONNECT` relationship. This handoff explains how a process with a common name can be associated with the specific connection observed in the same event. [Node worker](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c2-create_new_node.py) · [Relationship worker](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c4-snapshot_finerprint.py)

![The two database identifiers from c2 become the endpoints of a CONNECT relationship in c4.](diagrams/network-event.svg)

## 4. Inspect the evidence before asking the model

Run the following read-only query in Neo4j Browser at `http://localhost:7474`.

```cypher
MATCH (p:PROCESS {agent_id: '101'})-[:CONNECT]->(c:NETWORK_CONNECTION)
WHERE c.destination_ip = '198.51.100.24'
RETURN p.process_name AS process, p.process_pid AS pid,
       c.source_port AS source_port, c.destination_port AS destination_port,
       c.transport AS transport
```

| Expected process | PID | Source port | Destination port | Transport |
| --- | ---: | ---: | ---: | --- |
| sync.exe | 4120 | 51000 | 443 | tcp |

If the query returns zero rows, query the process and connection individually. Two existing nodes with a missing edge narrow the investigation to link processing. A missing connection points further upstream to the parsed endpoint fields and the c2 merge.

## 5. Compare the analyst answer

```sh
curl -N http://localhost:5500/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"session_id":"connection-lab","stream":true,"prompt":"Which process on demo-workstation connected to 198.51.100.24? Give the destination port and transport, and identify the graph evidence."}'
```

Read the tool call and result events before reading the final answer. Compare each factual claim against the Cypher row. The fixture supports a process identity and a TCP connection. A claim about the reputation of the remote host would need a second source. Record the query result, prompt, model and answer together if you use this exercise in an evaluation.

## 6. Interpret a repeat

A second publish can reuse the same process GUID and connection tuple. The resulting graph describes the entities that were merged. Counting those entities cannot tell you how many times the fixture was submitted. c5 also compares graph counts when deciding whether to save a snapshot. Those choices matter when using Atlas to investigate repeated observations of the same connection.
