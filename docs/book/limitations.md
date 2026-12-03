# Known limitations and roadmap

Atlas is a research prototype. These were identified while documenting the code. "Verified" items were reproduced by running the code; the rest come from reading the source.

## Correctness

| # | Finding | Effect | Proposed fix | Evidence |
| ---: | --- | --- | --- | --- |
| 1 | Variable-length patterns bind `r` to a list, then call `TYPE(r)` | `find_graph_relationships` and `export_subgraph` should fail with a Cypher type error | Unwind `relationships(path)` | Source |
| 2 | Generic graph tools filter on `label`, `ip`, `Process`, `EXECUTED_BY` | Empty results | Use the real schema | Source |
| 3 | `>=` and `<=` compile to strict comparisons | Boundary values are missed | Add negated forms | Verified |
| 4 | Neo4j helpers swallow errors | Messages acknowledged after failed writes | Re-raise and let workers requeue | Source |
| 5 | PDF extraction keeps the first span of each block | Text is lost | Join all lines and spans | Source |
| 6 | `get_threat_indicators` ignores `timeframe_hours` | Results are all-time | Filter on relationship time | Source |
| 7 | No user-to-process edge | Files and processes are attributed per device | Link the event's user to its process | Source |

## Fixed

| Was | Fix | Verified |
| --- | --- | --- |
| Queries used `EXECUTES_ON` and `ACCESSES`, which no worker writes | Queries walk `SPAWNS` and file edges; c4 links every process to its device | Live Neo4j |
| Sysmon 8, 10, 18 created no edges | c1 sends the envelope c4 expects | Live Neo4j |
| No tool went from an address to its process | `get_connections_to_ip` returns process and device, with a parameterized query | Live Neo4j |
| Imported packages missing from requirements | Added and pinned `fastapi`, `langchain-neo4j`, `langchain-aws`, `boto3`, `graphviz` | Clean environment |

Live tests used a throwaway Neo4j, with the message broker replaced by an in-process dispatcher. The repository has no automated test for them yet.

## Security

Run Atlas only on an isolated lab network until these are addressed.

| Finding | Risk | Proposed fix |
| --- | --- | --- |
| No authentication; CORS allows every origin | Anyone who can reach the port controls the analyst | Authentication and an origin allow-list |
| `POST /neo4j/query` runs arbitrary Cypher | Read or destroy the graph | Read-only role, or remove |
| Most query tools interpolate arguments into Cypher | Injection through model or telemetry-influenced text | Parameterize all queries |
| `block_ip` offered on every turn without confirmation | Prompt injection in telemetry could trigger a block | Human approval and an allow-list |
| TLS verification disabled for integrations | Interception | Verify by default |
| Services bind all interfaces; sample upload is open | Exposure | Bind to localhost |
| Default broker credentials | Unauthorized publishing | Require explicit secrets |

## Engineering roadmap

1. Unit tests for both parsers and the workers, with the existing fixture, in CI.
2. One schema module shared by writers and readers, so labels cannot drift.
3. A pooled Neo4j driver.
4. Dead-letter queues and publisher confirms.
5. Terminated-process history in place of deletion.
6. A content hash for snapshots.
7. Consolidate duplicated modules (`audit_tools.py` and `llm_tools/scanning_tools.py` are identical).
8. An evaluation set measuring retrieval and answer faithfulness.
