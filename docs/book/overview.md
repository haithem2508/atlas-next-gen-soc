# Atlas SOC

**A graph-backed security operations platform with a tool-using AI analyst.** Atlas turns endpoint and network telemetry into a live Neo4j graph, then lets an analyst question that graph in natural language, with every tool call visible.

<div class="hero">

| Event-driven ingestion | AI analyst | Analysis and response |
| :--- | :--- | :--- |
| 6 RabbitMQ consumers | 48 registered tools | Ghidra-based static analysis |
| 22 Sysmon event IDs routed | Streaming agent loop over SSE | PDF reports from live graph data |
| Windows, Linux and Suricata sources | Bedrock → local Ollama fallback | TheHive and Shuffle integrations |

</div>

![Atlas graph view showing a process linked to the file it created](screenshots/atlas-process-file.png)

*Graph view from an Atlas lab deployment. The dashboard front end is not part of this repository.*

## The problem

A log line says a process opened a connection. An investigator needs to know more: which machine ran it, which user was there, what spawned it, what else it touched. In a flat log store each of those is another search and a manual join. Atlas does the joins at ingestion time, so they become edges that can be traversed.

```mermaid
flowchart LR
    A["Telemetry<br/>Sysmon · Wazuh · Suricata"] --> B["RabbitMQ"]
    B --> C["Python graph workers"]
    C --> D[("Neo4j<br/>entity graph")]
    E["PDF · Markdown"] --> F[("Qdrant<br/>vector store")]
    D --> G["AI analyst<br/>FastAPI + LangChain"]
    F --> G
    G --> H["Streaming answer<br/>+ evidence trail"]
    G --> I["PDF reports · TheHive<br/>Shuffle · firewall"]
    J["Suspicious binary"] --> K["Static analysis service<br/>Ghidra headless"]
    K --> G
```

## Technology

| Layer | Used here |
| --- | --- |
| Language | Python, with one Java Ghidra export script and Bash launch scripts |
| Messaging | RabbitMQ (`pika`), direct exchanges, durable queues, manual acknowledgement |
| Storage | Neo4j (graph), Qdrant (vectors), JSON files (sessions, snapshots, caches) |
| APIs | FastAPI, Server-Sent Events |
| AI | LangChain tool calling, Amazon Bedrock, Ollama (`qwen3:8b`), `all-mpnet-base-v2` embeddings |
| Analysis | Ghidra headless, `file`, `strings`, entropy and capability heuristics |
| Documents | PyMuPDF, ReportLab |
| Delivery | Docker Compose, mdBook, GitHub Actions to GitHub Pages |

## Choose a reading path

| If you have | Read |
| --- | --- |
| **5 minutes** | [Engineering tour](tour.md): the most interesting parts of the code |
| **20 minutes** | [System architecture](system-design.md), then [The agent loop](agent-loop.md) |
| **An afternoon** | The pipeline chapters in order, then [Lab 1](investigation.md) |
| **A review to run** | [Evaluating an investigation](review-method.md) and [Known limitations](limitations.md) |

## Project status

Atlas is a **research prototype**. This book describes the code in this repository. Behaviour marked as *verified* was reproduced by running the code: parsers, chunker and compiler in isolation, and the graph writes and analyst queries against a live Neo4j where stated. The remainder comes from reading the source. A full live run with RabbitMQ, a model and the external services has not been recorded here, and no accuracy or performance benchmark is claimed. Defects found while documenting are listed in [Known limitations and roadmap](limitations.md).
