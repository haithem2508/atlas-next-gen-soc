# Operations and verification

Start diagnosis with the health endpoints and service logs. For missing events, check RabbitMQ queues and worker output. For an empty graph answer, verify the raw Cypher result. For empty knowledge results, inspect collection point counts and embedding compatibility. For a failed model turn, inspect the selected provider, credentials, and model availability.

The browser captures illustrate an existing deployment. The dashboard and standalone graph bridge require assets outside this checkout. The analyst API, CLI, and Knowledge Control are documented here as separate entry points.

Release checks should include synthetic ingestion and graph inspection, a model turn corroborated by graph results, and a Markdown ingest followed by retrieval. The documentation build requires no Atlas services. Runtime behavior should be validated on a configured stack.

## Fault isolation by symptom

| Symptom | Evidence to inspect | Likely subsystem |
| --- | --- | --- |
| Input queue keeps growing | Queue depth and c1 logs | Broker connectivity, bindings, or event router |
| Nodes exist but the expected edge is missing | Link queue, c4 logs, event identifiers | Relationship routing or correlation |
| Cypher returns rows but chat has no evidence | SSE tool calls and tool results | Tool selection, scope, or query arguments |
| A collection exists but retrieval is empty | Point count and a known-passage query | Ingestion, embedding compatibility, or collection selection |
| Stream closes without a final response | `error` and `done` events, model availability, API logs | Provider or analyst loop |
| Documentation deploy has no artifact | Build output, upload ID and deploy job for the same run | GitHub Pages workflow |

For academic evaluation, keep the fixture, expected Cypher results, chat prompt, model identity, and observed answer together. Report whether the correct evidence was retrieved and whether the final answer faithfully described it. An evaluation across multiple fixtures can distinguish ingestion accuracy from model reasoning and document retrieval quality.
