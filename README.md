<div align="center">

# Atlas SOC

**A graph-backed security operations platform with a tool-using AI analyst**

Telemetry becomes a live Neo4j graph. An LLM investigates it through tools, and shows its work.

[**Read the documentation**](https://haithem2508.github.io/atlas-next-gen-soc/) · [Engineering tour](docs/book/tour.md) · [Architecture](docs/book/system-design.md) · [Quick start](#quick-start)

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Neo4j](https://img.shields.io/badge/Neo4j-4581C3?logo=neo4j&logoColor=white)
![RabbitMQ](https://img.shields.io/badge/RabbitMQ-FF6600?logo=rabbitmq&logoColor=white)
![Qdrant](https://img.shields.io/badge/Qdrant-DC244C)
![LangChain](https://img.shields.io/badge/LangChain-1C3C3C?logo=langchain&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

</div>

![Atlas graph view showing a process linked to the file it created](docs/book/screenshots/atlas-process-file.png)

## Architecture

```mermaid
flowchart LR
    A["Sysmon · Wazuh · Suricata"] --> B["RabbitMQ"] --> C["Graph workers"] --> D[("Neo4j")]
    E["PDF · Markdown"] --> F[("Qdrant")]
    G["Suspicious binaries"] --> H["Ghidra analysis service"]
    D --> I["AI analyst<br/>FastAPI · SSE"]
    F --> I
    H --> I
    I <--> J["Bedrock / Ollama"]
    I --> K["PDF reports · TheHive · Shuffle · Firewall"]
```

## Engineering highlights

| Area | What is built | Deep dive |
| --- | --- | --- |
| **Event-driven pipeline** | Six RabbitMQ consumers with durable queues, manual acknowledgement and idempotent `MERGE` writes | [Pipeline](docs/book/pipeline.md) |
| **Multi-source parsing** | 22 Sysmon event IDs, Linux auditd/Wazuh categorization, Suricata EVE alerts | [Parsing](docs/book/ingestion-models.md) |
| **Graph modelling** | Process ancestry, connections, files, registry, DNS, pipes and WMI | [Graph model](docs/book/graph.md) |
| **Agentic AI** | Custom streaming tool loop, concurrent execution, context compaction, 48 tools | [Agent loop](docs/book/agent-loop.md) |
| **LLM operations** | Provider fallback, token ledger, budget caps and kill switch | [Model routing](docs/book/model-routing.md) |
| **RAG** | Three ingestion paths into Qdrant with collection-scoped retrieval | [Knowledge](docs/book/knowledge.md) |
| **Malware analysis** | Ghidra headless pipeline with syscall, capability and IOC extraction | [Static analysis](docs/book/analysis.md) |
| **SOAR automation** | YAML-to-Shuffle workflow compiler with branching and reusable blocks | [Compiler](docs/book/shuffle.md) |

## Repository layout

| Path | Contents |
| --- | --- |
| [`services/graph-ingestion`](services/graph-ingestion) | Parsers, RabbitMQ workers, Neo4j operations |
| [`services/analyst`](services/analyst) | API, CLI, agent tools, reports, integrations |
| [`services/knowledge-ingestion`](services/knowledge-ingestion) | PDF extraction and embedding |
| [`services/static-analysis`](services/static-analysis) | Binary triage and Ghidra analysis |
| [`interfaces/knowledge-control`](interfaces/knowledge-control) | Knowledge base web interface |
| [`scripts`](scripts) · [`docker-compose.yml`](docker-compose.yml) | Launch and infrastructure |
| [`docs/book`](docs/book/SUMMARY.md) | The documentation book |

## Quick start

Linux with Python, Docker Compose and Ollama.

```bash
python3 -m venv .venv && source .venv/bin/activate
cp .env.example .env                      # set NEO4J_PASSWORD
set -a; source ./.env; set +a
pip install -r requirements.txt -r services/static-analysis/requirements.txt
bash scripts/start_atlas.sh
```

Then open <http://localhost:5500/docs> and follow [Lab 1](docs/book/investigation.md). Details and caveats are in [setup](docs/book/setup.md).

## Deployment context

![Lab deployment: collection, SIEM, alerting, SOAR and analysis](docs/book/screenshots/atlas-architecture.png)

*A lab deployment around Atlas. The Wazuh, Elastic, TheHive, Cortex and MISP components are external to this repository.*

## Status

Research prototype, intended for isolated lab networks: the services have no authentication. The documentation separates what was verified from what is expected, and tracks defects openly in [Known limitations and roadmap](docs/book/limitations.md).
