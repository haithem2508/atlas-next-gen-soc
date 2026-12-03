# Neo4j graph model

## Endpoint graph

```mermaid
flowchart LR
  U((USER)) -- USES --> D((DEVICE))
  D -- SPAWNS --> P((PROCESS))
  P -- SPAWNS --> P
  D -- "CONNECT / HAS_CONNECTION" --> N((NETWORK_CONNECTION))
  P -- "CONNECT / INITIATES" --> N
  N -- CONN_TIED --> N
  P -- "CREATED_FILE / LOADED_DLL / EXECUTED" --> F((FILE))
  D -- "LOADED_DRIVER / HAS_FILE" --> F
  P -- "CREATED_REGISTRY / MODIFIED_REGISTRY" --> R((REGISTRY_KEY))
  P -- "CREATED_PIPE / CONNECTED_PIPE" --> PI((PIPE))
  P -- REGISTERED_WMI --> W((WMI_SUBSCRIPTION))
  P -- QUERIED_DNS --> Q((DNS_QUERY))
  P -- "INJECTED_INTO / ACCESSED_PROCESS" --> P
```

`DEVICE` also links directly to registry keys, WMI subscriptions and DNS queries (`HAS_REGISTRY`, `HAS_WMI`, `HAS_DNS`).

## Key properties

| Label | Properties |
| --- | --- |
| `DEVICE` | `agent_id`, `agent_name`, `agent_ip`, `name` |
| `USER` | `username`, `domain`, `full_name`, `agent_id` |
| `PROCESS` | `process_name`, `process_pid`, `process_guid`, `command_line`, `image`, `parent_name`, `parent_guid`, `agent_id` |
| `NETWORK_CONNECTION` | `source_ip`, `source_port`, `destination_ip`, `destination_port`, `transport`, `agent_id` |
| `FILE` | `path`, `name`, `directory`, `extension`, `file_type` |

Linux nodes add `os: "linux"` and `event_time`. Linux processes may add `cwd`, `exe` and `executed_file`.

Windows nodes carry no `os` property, so an `os` filter in a query selects only nodes that were stamped, which today means Linux.

## Useful queries

**Who connected to this address?**

```cypher
MATCH (p:PROCESS)-[:CONNECT|INITIATES]->(n:NETWORK_CONNECTION {destination_ip: $ip})
OPTIONAL MATCH (d:DEVICE {agent_id: n.agent_id})
RETURN d.agent_name, p.process_name, p.process_pid, p.command_line,
       n.destination_port, n.transport
```

**What did this process do?**

```cypher
MATCH (p:PROCESS {process_guid: $guid})-[r]->(x)
RETURN type(r) AS action, labels(x)[0] AS kind, properties(x) AS detail
```

**Process ancestry**

```cypher
MATCH path = (root:PROCESS)-[:SPAWNS*1..5]->(p:PROCESS {process_guid: $guid})
RETURN [n IN nodes(path) | n.process_name] AS chain
ORDER BY length(path) DESC LIMIT 1
```

![Atlas graph view showing a process linked to a file](screenshots/atlas-process-file.png)

*Lab deployment: a Linux process connected to the file it created.*
