# Atlas SOC

Atlas SOC is a graph-backed security operations research prototype. This book follows telemetry from ingestion to investigation, explains the analyst interfaces and tool boundaries, and shows how to verify each subsystem in a local environment.

Start with [Setup](setup.md), then run the [synthetic investigation](investigation.md). Read [Tools and MCP](tools-and-mcp.md) to see how tool calls are wired in this checkout.

![Process linked to a file in the Atlas dashboard](screenshots/atlas-process-file.png)

*Graph view from an existing Atlas deployment.*

## What Atlas contributes

A log entry can identify a process and destination, but an investigation often starts with a different question: which device owned the process, which user was associated with it, and which other connections belong to the same activity? Atlas materializes those connections as graph relationships so that an investigator can navigate them with Cypher or ask the analyst to retrieve them.

The contribution is the integration of three mechanisms:

| Mechanism | Design choice | What a reviewer can inspect |
| --- | --- | --- |
| Event-to-graph translation | Classify telemetry and materialize relationships in separate stages | Queue routing, parser output, and the resulting Neo4j edge |
| Tool-grounded analysis | Give the model typed access to graph queries and knowledge retrieval | The requested tool, its returned evidence, and the final response |
| Observable investigation | Stream stages, tool activity, and final output through one HTTP response | The sequence from question to evidence to answer |

The research question is whether this combination makes investigations easier to reproduce and verify. The synthetic example demonstrates the mechanics. Measuring analyst time, answer accuracy, or operational improvements would require a separate evaluation.

## Repository map

| Directory | Responsibility |
| --- | --- |
| `services/graph-ingestion` | RabbitMQ consumers, event parsers, Neo4j mutations and snapshots |
| `services/analyst` | FastAPI and CLI entry points, model selection, tools, reports and integrations |
| `services/knowledge-ingestion` | PDF extraction, embedding and Qdrant import |
| `services/static-analysis` | File triage and optional Ghidra analysis |
| `interfaces/knowledge-control` | Markdown ingestion and collection browsing |

Follow [Telemetry pipeline](pipeline.md) if your starting point is an event. Follow [Analyst API and CLI](analyst.md) if your starting point is an investigation question.
