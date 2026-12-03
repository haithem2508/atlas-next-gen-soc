# Architecture and configuration

## Graph ingestion

RabbitMQ delivers Wazuh events on the **new_logs_from_siem** direct exchange with routing key **new_logs**. The c1 worker routes events by type. c2 creates and merges entities, c3 handles lifecycle updates, c4 creates relationships, and c5 saves graph snapshots. The Suricata consumer writes network alerts through a separate path. Start with [the Sysmon parser](../services/graph-ingestion/neo4j_utils/constructors/sysmon_parser.py) and [the relationship worker](../services/graph-ingestion/c4-snapshot_finerprint.py) to trace the synthetic investigation.

## Analyst and knowledge services

[The API](../services/analyst/callbackWrapper.py) owns chat sessions, tool selection, SSE, graph queries, and report downloads. [The CLI](../services/analyst/modelCallBack.py) provides a second analyst entry point. [AtlasTooling](../services/analyst/AtlasTooling) contains graph and knowledge retrieval tools, reports, and integrations. Knowledge Control ingests Markdown, while the [PDF embedder](../services/knowledge-ingestion/pdf_chunking/pdf_embedder.py) processes and uploads PDF chunks.

## Deployment settings

Use [the environment example](../.env.example) for Neo4j, RabbitMQ, Qdrant, Ollama, and optional endpoint configuration. The API and CLI retain support for the local **services/analyst/AtlasTooling/.env** integration file. Exported environment variables support a fresh checkout. The API can read Bedrock credentials from the normal AWS environment or its existing home-directory token file.

| Integration | Configuration |
| --- | --- |
| Shuffle | SHUFFLE_BASE_URL, SHUFFLE_API_KEY |
| TheHive | THEHIVE_URL, THEHIVE_API_KEY |
| AbuseIPDB | ABUSEIPDB_API_KEY |
| Scanner integration | SCANNER_API_URL |
| Firewall integrations | FIREWALL_BLOCK_URL, CHECKPOINT_HOST |
| Static analysis | RE_API_URL, optional GHIDRA_HOME, JAVA_HOME, and INDICATORS_DIR |

Basic static analysis runs independently of Ghidra. Deeper analysis requires a compatible Java installation and Ghidra. The [static-analysis service](../services/static-analysis/re_api.py) analyzes files without executing them.

Old deployment and ingestion paths are compatibility links to the new service directories. The root Compose file defines the main local stack. Local archives, configuration, sessions, model caches, database state, and binary samples are excluded by the repository ignore rules.
