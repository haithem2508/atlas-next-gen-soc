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
| **Graph modelling** | Fixed, hand-written schema: `USER`, `DEVICE`, `PROCESS`, `NETWORK_CONNECTION`, `FILE`, registry, DNS, pipes and WMI for endpoints; `Alert`, `IOC` and flow nodes for Suricata | [Graph model](docs/book/graph.md) |
| **Agentic AI** | Custom streaming tool loop, concurrent execution, context compaction, 48 tools | [Agent loop](docs/book/agent-loop.md) |
| **LLM operations** | Provider fallback, token ledger, budget caps and kill switch | [Model routing](docs/book/model-routing.md) |
| **RAG** | Three ingestion paths into Qdrant. Threat intelligence and company policy live in separate collections, and the `seek_knowledge` tool queries one at a time (top 6 hits, similarity ≥ 0.5) | [Knowledge](docs/book/knowledge.md) |
| **Hybrid retrieval (graph + vector)** | Two retrieval paths feed the model: typed Cypher tools over the Neo4j graph for relationships (process → file → connection → user) and Qdrant vector search for threat intelligence and policy. The model chooses and combines them through tool calls; there is no embedding index over the graph itself | [Tools](docs/book/tools.md) · [Knowledge](docs/book/knowledge.md) |
| **Deterministic risk scoring** | `get_user_risk_profile` computes a 0–100 score in code from device count, LOLBin processes and suspicious files, then maps it to LOW / MEDIUM / HIGH / CRITICAL. The LLM reads the result and does not compute it | [Tools](docs/book/tools.md) |
| **MITRE ATT&CK** | The analyst prompt asks for technique IDs; TheHive cases are tagged with them and the case report resolves 35 techniques to name, tactic and attack.mitre.org link; knowledge chunks are auto-tagged with `Txxxx` IDs | [Reports](docs/book/reports.md) |
| **Malware analysis** | Ghidra headless pipeline with syscall, capability and IOC extraction | [Static analysis](docs/book/analysis.md) |
| **SOAR automation** | YAML-to-Shuffle workflow compiler with branching and reusable blocks | [Compiler](docs/book/shuffle.md) |

## How the analyst reasons

The analyst is a tool-calling loop. It does not follow a fixed script: the model picks tools, and each step is streamed to the client.

1. **Graph first.** The model queries Neo4j through typed tools. Flags such as LOLBin execution, connections to ports outside a fixed allow-list, and users spread across several devices are plain Cypher and Python rules in the tool code.
2. **Knowledge second.** The CLI system prompt (`modelCallBack.py`) tells the model to call `seek_knowledge` for every suspicious process, file or IP, using `threat_intel_kb` for attack techniques and `global_policy_kb` for policy and compliance questions. Keeping them in separate collections keeps each retrieval narrow.
3. **Grounded answers.** The system prompt requires every claim to come from tool output and tells the model to say so when the data is thin or ambiguous. The streaming API emits each `tool_call` (name and arguments) and `tool_result` summary before the final answer, so a client can show which graph or knowledge-base evidence supports a finding. The answer itself is free text: there is no structured citation or confidence field.
4. **Scoring in code.** Risk levels come from the scoring function above, not from the model's judgement.
5. **Output.** Findings go out as a PDF report, a TheHive case or alert with ATT&CK tags, a Shuffle workflow, or a firewall block.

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

Research prototype, intended for isolated lab networks: the services have no authentication. Tools are wired through LangChain, so there is no MCP server or client. The graph schema is fixed in the parsers, with no learned baseline of normal behaviour, and there is no STIX export, analyst-authored rule store, or per-system knowledge base. The documentation separates what was verified from what is expected, and tracks defects openly in [Known limitations and roadmap](docs/book/limitations.md).
