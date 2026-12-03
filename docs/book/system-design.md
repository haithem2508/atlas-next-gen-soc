# System architecture and design decisions

Atlas joins two different investigation tasks. One task reconstructs a sequence of activity from telemetry. The other interprets the activity using documents or a model. The division between the graph workers, knowledge tools and analyst service makes it possible to inspect the evidence at each boundary.

![Endpoint events pass through RabbitMQ workers to Neo4j. Document ingestion feeds Qdrant. The analyst reads from both paths.](diagrams/telemetry-pipeline.svg)

## Start with the question each service can answer

| Question | Owner | Evidence available |
| --- | --- | --- |
| Did the event reach an input queue? | RabbitMQ and c1 | Exchange binding, delivery, router output |
| Which process communicated with the endpoint? | c2, c4 and Neo4j | Resolved node identities, directed relationship and properties |
| Which handbook passage describes escalation? | Knowledge ingestion and Qdrant | Stored chunk, source metadata and retrieval result |
| How did the analyst arrive at this answer? | FastAPI streaming loop | Session, tool name, arguments, bounded result summary and final text |
| Which binary was analyzed? | Static-analysis service | SHA-256, job status and cached analysis |
| Which result can be shared? | Reporting tools | Generated report and the evidence used to check it |

## Walk across the process boundaries

1. **Infrastructure starts first.** The root Compose configuration provides RabbitMQ, Neo4j and Qdrant with persistent volumes. The shell launcher coordinates local Python processes and checks service availability. A running database alone provides neither ingestion nor a chat endpoint. [Compose configuration](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/docker-compose.yml) · [Launcher](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/scripts/start_atlas.sh)
2. **Telemetry moves asynchronously.** Workers acknowledge broker deliveries and create graph entities and relationships in separate callbacks. Queue depth can show a backlog between stages. The graph can briefly contain a process and endpoint before their relationship is present.
3. **Queries read materialized evidence.** The graph tool definitions describe their inputs to the model, while the query module determines which rows Neo4j actually returns. Inspect both when a plausible prompt produces an unexpected answer. [Tool definitions](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/ReadQueryData.py) · [Query implementation](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py)
4. **Documents enter on a second path.** PDF or Markdown content is chunked, embedded and saved in Qdrant. A graph edge can identify the process and destination. A retrieved passage can explain which evidence the local handbook requires for escalation.
5. **The API assembles the answer.** Session history, a selected model, scoped tools and optional collection selection enter the agent loop. Tool results become new messages that the model can use in a subsequent round. The streaming endpoint exposes that sequence to the client. [Analyst implementation](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py)

## Three different forms of state

Neo4j holds mutable entities and relationships. The c5 snapshot worker separately exports selected graph states when the observed counts change. Qdrant stores semantic representations and chunk payloads. The analyst saves conversation history so follow-up questions have context. A conversation may outlive the graph state on which its earlier answer was based. For a repeatable finding, keep the fixture, direct database result, and model response together.

## Research contribution and tradeoffs

Atlas makes one investigation inspectable at multiple levels. A reviewer can follow an input record through a parser, inspect the edge produced by deterministic code, identify the tool that queried the graph, and compare the model's conclusion to those rows. The two labs exercise this design with a known network connection and a short handbook passage.

This design introduces measurable tradeoffs. Staged writes create temporary gaps between nodes and edges. Merge keys can collapse repeated observations. Retrieval quality depends on chunking and collection selection. A model can retrieve the correct passage and still misinterpret it. Those failure modes lead to separate evaluation questions for ingestion, retrieval and synthesis.
