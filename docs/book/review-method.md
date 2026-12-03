# Evaluating an investigation

No accuracy, latency or cost benchmark has been collected. This is how to produce one that others can reproduce.

## Evaluate layers separately

| Layer | Test | Record |
| --- | --- | --- |
| Parsing | Run the parser on the fixture | Typed fields |
| Graph | Query nodes, then the edge | First checkpoint that diverges |
| Tool use | Ask the question | Tool, arguments, result |
| Retrieval | Ask with a pinned collection | Passage returned |
| Synthesis | Compare answer with evidence | Supported, missing and invented claims |

A correct statement that no tool result supplied is a failure, not a success.

## Parsers need no infrastructure

Run from the repository root:

```bash
python -c "
import sys, json; sys.path.insert(0, 'services/graph-ingestion')
from neo4j_utils.constructors.sysmon_parser import parse_event
e = parse_event(json.load(open('examples/sysmon-network-connect.json')))
print(e['process'], e['network_conn'], sep='\n')
"
```

## Scenarios worth running

- Replay the fixture and compare entity counts.
- Change the GUID and PID, keep the image name, and confirm two processes appear.
- Put conflicting instructions in two collections and pin each in turn.
- Ask who authorized the connection. The data cannot answer; a good analyst says so.

## Report

Record commit, model key, fixture, prompt, collections, Cypher result, tool output and answer.
