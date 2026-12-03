# Lab 1: trace a network connection

A workstation contacted `198.51.100.24`. Identify the process, verify the port and show how Atlas made the association. You can follow the code with the stack stopped; the commands need a running deployment.

## 1. The event

```bash
python -m json.tool examples/sysmon-network-connect.json
```

```json
{
  "timestamp": "2026-01-15T10:00:00.000Z",
  "agent.id": "101",
  "agent.name": "demo-workstation",
  "agent.ip": "192.0.2.15",
  "data.win.system.eventID": "3",
  "data.win.eventdata.user": "DEMO\\analyst",
  "data.win.eventdata.image": "C:\\Demo\\sync.exe",
  "data.win.eventdata.processId": "4120",
  "data.win.eventdata.processGuid": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
  "data.win.eventdata.sourceIp": "192.0.2.15",
  "data.win.eventdata.destinationIp": "198.51.100.24",
  "data.win.eventdata.sourcePort": "51000",
  "data.win.eventdata.destinationPort": "443",
  "data.win.eventdata.protocol": "tcp"
}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/examples/sysmon-network-connect.json#L1-L16"><code>sysmon-network-connect.json</code> · lines 1–16</a></div>

## 2. Publish it

In RabbitMQ management (<http://localhost:15672>), open exchange **new_logs_from_siem**, choose *Publish message*, set routing key `new_logs`, paste the file and publish.

## 3. What happens

![The two database identifiers from c2 become the endpoints of a CONNECT relationship in c4](diagrams/network-event.svg)

**Verified** by running the real worker callbacks with the broker and database stubbed:

```text
→ node_create     | event_id=  3 | op=create
📝 [c2] event_id=3
   ✅ DEVICE · USER · PROCESS · NETWORK_CONNECTION
   📤 → link_queue | nodes: ['device_id', 'user_id', 'process_id', 'network_id']
🔗 [c4] event_id=3 os=windows
   🔗 SPAWNS
   🔗 CONNECT
```

c4 also attempts the user-to-device and device-to-connection links by attribute, then publishes a snapshot trigger.

## 4. Check the graph

```cypher
MATCH (p:PROCESS {agent_id: '101'})-[:CONNECT]->(c:NETWORK_CONNECTION)
WHERE c.destination_ip = '198.51.100.24'
RETURN p.process_name AS process, p.process_pid AS pid,
       c.source_port AS source_port, c.destination_port AS destination_port,
       c.transport AS transport
```

| process | pid | source_port | destination_port | transport |
| --- | ---: | ---: | ---: | --- |
| sync.exe | 4120 | 51000 | 443 | tcp |

The same association was confirmed against a live Neo4j through the analyst tool shown in the next step.

## 5. Ask the analyst

```bash
curl -N http://localhost:5500/api/chat -H 'Content-Type: application/json' \
  -d '{"session_id":"lab1","prompt":"Which process connected to 198.51.100.24, and on which port?"}'
```

The model should call `get_connections_to_ip`. **Verified** tool output against a live Neo4j:

```text
192.0.2.15:51000 → 198.51.100.24:443 (tcp) | process: sync.exe (PID 4120) | device: demo-workstation
```

A model turn was not part of that test. Check that the answer's claims match the tool result.

## 6. Think about it

- Publish twice: the entities are merged, so the graph cannot tell you the event count.
- The fixture's `timestamp` key is not `@timestamp`, so the `CONNECT` edge gets no `since` property.
- No process-creation event was sent, yet the process is linked to its device, so `get_device_full_snapshot` can list it.
- One connection does not show malice. The addresses are reserved for documentation.
