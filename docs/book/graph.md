# Neo4j graph model

The graph separates telemetry entities so an analyst can traverse relationships across events. For the Windows Sysmon connection example, a process node connects to a network connection node with a `CONNECT` edge. Other events can produce edges such as `USES` and `SPAWNS`. The exact relationships depend on event type and available identifiers.

```cypher
MATCH (p:PROCESS)-[:CONNECT]->(n:NETWORK_CONNECTION)
WHERE n.destination_ip = '198.51.100.24'
RETURN p.process_name, n.destination_ip, n.destination_port, n.transport
LIMIT 20
```

Start with a bounded query for a known destination, then inspect the properties and expand the graph around the result. Graph snapshots are diagnostic artifacts. They can include telemetry details and should stay in local storage.

## Follow identities, then properties

A process name describes what ran; multiple machines can run a binary with the same name. The Sysmon parser can carry the process GUID, process ID and image through normalization. The graph workers use the available identifiers to connect a specific process to related evidence. Use a name to discover candidates, then narrow to a device, process identity or connection.

The event design drives the edges. A process creation record can establish a relationship around a process and its parent or device. A network connection record can associate that process with an observed endpoint. A graph traversal combines those observations while preserving which properties came from the telemetry.

### From a finding back to evidence

1. Query a small neighborhood around the destination and inspect source and destination properties.
2. Identify the process and collect the supporting rows. If more than one process matched the name, include the identifier or device you used to distinguish them.
3. Ask the analyst to summarize the same evidence, then compare its result to the graph. Treat classifications such as suspicious activity as conclusions that need supporting observations.

This separation helps diagnose differences. An incorrect graph edge points toward parsing or correlation. A correct edge with an incorrect answer points toward tool selection, result interpretation, or model synthesis.
