# System architecture

Atlas separates two kinds of work. **Ingestion** reconstructs what happened and stores it deterministically. **Analysis** interprets it, with a language model that can only learn about the environment through tools. The databases are the boundary between them.

## Component map

```mermaid
flowchart TB
  subgraph Sources
    S1["Windows Sysmon<br/>via Wazuh"]
    S2["Linux Wazuh alerts"]
    S3["Suricata EVE alerts<br/>via Logstash"]
    S4["PDF and Markdown"]
    S5["Suspicious binaries"]
  end
  subgraph Pipeline["services/graph-ingestion"]
    Q1(["new_logs"]) --> C1["c1 router"]
    C1 --> C2["c2 create"]
    C1 --> C3["c3 lifecycle"]
    C1 --> C4["c4 relationships"]
    C2 --> C4
    C3 --> C4
    C4 --> C5["c5 snapshots"]
    C3 --> C5
    SC["Suricata consumer"]
  end
  S1 --> Q1
  S2 --> Q1
  S3 --> SC
  C2 --> N[("Neo4j")]
  C3 --> N
  C4 --> N
  SC --> N
  N --> C5
  S4 --> K["Knowledge ingestion"] --> V[("Qdrant")]
  S5 --> RE["Static analysis :5055"]
  subgraph Analyst["services/analyst"]
    API["FastAPI :5500"]
    CLI["Terminal CLI"]
  end
  N --> API
  V --> API
  RE <--> API
  N --> CLI
  V --> CLI
  API --> LLM["Bedrock or Ollama"]
  API --> OUT["Reports · TheHive · Shuffle · Firewall · AbuseIPDB"]
```

## Processes and ports

| Process | Port | Started by | Source |
| --- | ---: | --- | --- |
| Analyst API | 5500 | `start_atlas.sh` | [`callbackWrapper.py`](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py) |
| Knowledge Control | 8001 | `start_atlas.sh` | [`atlas_kb.py`](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/interfaces/knowledge-control/atlas_kb.py) |
| Static analysis | 5055 | `start_atlas.sh` | [`re_api.py`](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/static-analysis/re_api.py) |
| Graph workers c1–c5, Suricata | none | `start_atlas.sh` | [`graph-ingestion`](https://github.com/haithem2508/atlas-next-gen-soc/tree/main/services/graph-ingestion) |
| Neo4j | 7474, 7687 | Docker Compose | |
| Qdrant | 6333, 6334 | Docker Compose | |
| RabbitMQ | 5672, 15672 | Docker Compose | |
| Ollama | 11434 | `start_atlas.sh` | |

## One question, end to end

```mermaid
sequenceDiagram
  participant S as SIEM
  participant R as RabbitMQ
  participant W as Workers c1, c2, c4
  participant G as Neo4j
  participant A as Analyst API
  participant M as Model
  participant U as Analyst
  S->>R: Sysmon event 3
  R->>W: classify, merge entities, link
  W->>G: PROCESS -[CONNECT]-> NETWORK_CONNECTION
  U->>A: POST /api/chat
  A->>M: history + scoped tools
  M-->>A: tool call
  A->>G: Cypher
  G-->>A: rows
  A->>M: tool result
  M-->>A: answer
  A-->>U: SSE: tool_call, tool_result, response, done
```

## State, and who owns it

| State | Location | Written by | Lifetime |
| --- | --- | --- | --- |
| Entity graph | Neo4j volume | Graph workers | Mutable: lifecycle events delete nodes |
| Vectors and chunk payloads | Qdrant volume | Ingestion paths | Until the collection is removed |
| In-flight events | RabbitMQ durable queues | Producers and workers | Until acknowledged |
| Graph snapshots | `services/graph-ingestion/snapshots/` | c5 | Append-only JSON files |
| Conversations | `services/analyst/atlas_sessions/` | Analyst API | Until reset or removed |
| Model spend ledger | `/tmp/atlas_logs/bedrock_spend.json` | Cost guard | As long as `/tmp` persists |
| PDF reports | `/tmp/atlas_reports/` | Reporting tools | As long as `/tmp` persists |
| Binary analysis cache | `services/static-analysis/re_cache/` | RE service | Keyed by SHA-256 |

The graph is *current* state, a conversation is *historical*. An old answer may cite a node that a later termination event removed. Save the query result alongside any finding you need to defend.

## Trust boundaries

| Boundary | What crosses it | Control in the code |
| --- | --- | --- |
| Telemetry → parsers | Attacker-influenced strings | Typed model objects; Cypher parameters for values on the write path |
| Binary → RE service | Hostile files | Never executed; flat filenames confined to one directory; size caps |
| Model → tools | Model-chosen names and arguments | Typed argument schemas; see [limitations](limitations.md) for query interpolation |
| Browser → analyst API | Prompts, raw Cypher | **No authentication.** Run on a trusted, isolated network only |
