# HTTP API reference

Interactive schemas are served at `/docs` on ports 5500 and 5055. **None of these services authenticates callers.**

## Analyst API, port 5500

| Method and path | Purpose |
| --- | --- |
| `POST /api/chat` | Ask the analyst (SSE or JSON) |
| `POST /reset` | Reset a session |
| `GET /sessions/{id}/history` | In-memory counts |
| `GET /api/sessions` | List sessions |
| `GET /api/sessions/{id}/messages` | Transcript |
| `POST /api/sessions/{id}/display` | Save client transcript |
| `POST /neo4j/query` | Run **arbitrary Cypher**; returns rows, nodes, relationships |
| `GET /kb/collections` | List collections |
| `POST /kb/ingest` | Ingest Markdown |
| `GET /report/list` | List PDFs |
| `GET /report/download/{filename}` | Download a PDF |
| `GET /health` | Liveness and Neo4j state |
| `GET /dashboard/health` | Latency and state of dependencies |
| `GET /dashboard/budget` | Spend ledger |
| `GET /dashboard/queues` | Queue depth and rates |
| `GET /dashboard/logs/{service}` | Tail an allow-listed log |
| `GET /dashboard/ollama` | Available and running models |
| `GET /re/indicators`, `POST /re/triage`, `/re/upload`, `/re/analyze` | Static-analysis proxy |
| `GET /re/analyze/status`, `/re/analysis` and `/summary`, `/syscalls`, `/memorymap`, `/capabilities`, `/decompile` | Static-analysis results |

## Static analysis, port 5055

| Method and path | Purpose |
| --- | --- |
| `GET /health` | Liveness |
| `GET /indicators`, `POST /upload` | Samples |
| `POST /triage` | Fast triage |
| `POST /analyze`, `GET /analyze/status` | Deep analysis job |
| `GET /analysis`, `/analysis/summary`, `/syscalls`, `/memorymap`, `/capabilities`, `/decompile` | Results (all under `/analysis`) |

## Dependency health checks

```python
checks = await asyncio.gather(
    ping("atlas_backend", "http://localhost:5500/health"),
    ping("neo4j",         NEO4J_HTTP_URL),
    ping("qdrant",        os.getenv("QDRANT_URL", "http://localhost:6333").rstrip("/") + "/healthz"),
    ping("rabbitmq",      f"{RABBITMQ_MANAGEMENT_URL}/api/overview",
         auth=(os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASSWORD", "guest"))),
    ping("ollama",        f"{OLLAMA_URL}/api/tags"),
    ping("neo4j_bridge",  "http://localhost:8000/health"),
    ping("ai_ui",         "http://localhost:5500"),
    ping("kb_control",    "http://localhost:8001"),
    # SOAR services
    ping("shuffle",       f"{shuffle_url}/api/v1/workflows",
         verify_ssl=False,
         auth=("", shuffle_key) if shuffle_key else None),
    ping("thehive",       f"{thehive_url}/api/health",   verify_ssl=False),
    ping("scanner",       f"{scanner_url}/health"),
)
services = {sid: info for sid, info in checks}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L1662-L1679"><code>callbackWrapper.py</code> · lines 1662–1679</a></div>

Checks run concurrently, so the endpoint takes about as long as the slowest dependency.
