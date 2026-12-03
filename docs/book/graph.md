# Neo4j graph model

The graph separates telemetry entities so an analyst can traverse relationships across events. For the Windows Sysmon connection example, a process node connects to a network connection node with a `CONNECT` edge. Other events can produce edges such as `USES` and `SPAWNS`. The exact relationships depend on event type and available identifiers.

```cypher
MATCH (p:PROCESS)-[:CONNECT]->(n:NETWORK_CONNECTION)
WHERE n.destination_ip = '198.51.100.24'
RETURN p.process_name, n.destination_ip, n.destination_port, n.transport
LIMIT 20
```

Start with a bounded query for a known destination, then inspect the properties and expand the graph around the result. Graph snapshots are diagnostic artifacts. They can include telemetry details and should stay in local storage.
