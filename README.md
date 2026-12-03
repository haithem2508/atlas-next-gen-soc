# Atlas SOC

Atlas SOC is a research prototype for investigating security telemetry with a graph and a language model. It links events to the devices, users, processes, and network connections they describe, then lets an analyst ask questions about those relationships through a FastAPI service or a terminal interface.

The [synthetic investigation](examples/README.md) follows one Sysmon network event from ingestion to an analyst question. It shows how Atlas associates a destination IP and port with the process that initiated the connection.

## Documentation

Start with the [system architecture](docs/book/system-design.md), follow [one Sysmon event through the code](docs/book/investigation.md), then [add policy evidence](docs/book/knowledge-lab.md). The [evaluation guide](docs/book/review-method.md) explains how to test each layer independently.

## Architecture

1. **Ingest telemetry.** RabbitMQ delivers Windows Sysmon and Linux Wazuh events to graph workers. A separate consumer processes Suricata alerts.
2. **Build the graph.** Workers normalize events and write entities and relationships to Neo4j. A snapshot worker persists selected graph states for inspection.
3. **Investigate.** The analyst API and CLI expose tools for graph queries and Qdrant retrieval. The API streams tool activity and responses using server-sent events.
4. **Document findings.** Atlas can generate PDF reports, inspect uploaded binaries through a static-analysis service, and connect to configured incident-response integrations.

| Component | Source |
| --- | --- |
| Analyst API, CLI, and tool integrations | [services/analyst](services/analyst) |
| Event parsers, RabbitMQ workers, and graph writes | [services/graph-ingestion](services/graph-ingestion) |
| PDF extraction, embeddings, and Qdrant import | [services/knowledge-ingestion](services/knowledge-ingestion) |
| Binary triage and optional Ghidra analysis | [services/static-analysis](services/static-analysis) |
| Markdown ingestion and collection browsing | [interfaces/knowledge-control](interfaces/knowledge-control) |
| Deployment scripts and infrastructure | [scripts](scripts) · [Docker Compose](docker-compose.yml) |

See the [architecture and configuration guide](docs/architecture.md) for the queue topology, entry points, and integration settings.

## System screenshots

These screenshots show an existing Atlas deployment.

![Atlas Neo4j graph with a process linked to a file](docs/book/screenshots/atlas-process-file.png)

*Atlas graph view showing a process linked to the file it created.*

![Atlas deployment architecture from telemetry collection to analysis](docs/book/screenshots/atlas-architecture.png)

*Deployment diagram showing telemetry collection, SIEM processing, alerting, and incident response.*

<details>
<summary>Project overview graphic</summary>

![Atlas project overview graphic](docs/book/screenshots/atlas-project-overview.png)

</details>

[Read the documentation book](docs/book/SUMMARY.md) · [GitHub Pages](https://haithem2508.github.io/atlas-next-gen-soc/)

## Local setup

The startup script targets Linux with Python, Docker Compose, Ollama, curl, and the iproute2 utilities. The dependency manifest includes Torch and CUDA packages from the development environment. Installation on other platforms and CPU-only configurations has not been verified.

From the repository root, activate a Python virtual environment and copy [the environment template](.env.example).

```bash
cp .env.example .env
```

Set `NEO4J_PASSWORD` in `.env`. If you are reusing a Neo4j volume, use its existing password. Then export the configuration, install the dependencies, and start the stack.

```bash
set -a
source ./.env
set +a
python -m pip install -r requirements.txt
bash scripts/start_atlas.sh
```

| Entry point | Address or command |
| --- | --- |
| Analyst API and interactive API docs | `http://localhost:5500/docs` |
| Knowledge Control | `http://localhost:8001` |
| Neo4j Browser | `http://localhost:7474` |
| Analyst CLI | `python services/analyst/modelCallBack.py` |
| Shutdown | `bash scripts/stop_atlas.sh` |

The local setup uses Ollama with Qwen3 8B. The API can select a configured AWS Bedrock model when credentials and budget permit. The optional chat dashboard and standalone Neo4j bridge require additional frontend assets. The API docs and CLI are the entry points available in this checkout.

## Review and verification

Use the [synthetic Sysmon fixture](examples/sysmon-network-connect.json) to inspect the expected graph relationship and compare it with the analyst’s answer on a configured stack. The walkthrough describes an expected result from one event. Live ingestion, model output, and third-party integrations were outside the static verification of this checkout.
