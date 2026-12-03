# Local setup

Use Linux with Python, Docker Compose, Ollama, curl, and iproute2. Create and activate a virtual environment, copy the example environment file, and set a Neo4j password. Use the existing password if you reuse a database volume.

```bash
cp .env.example .env
# Edit .env and set NEO4J_PASSWORD.
set -a
source ./.env
set +a
python -m pip install -r requirements.txt
bash scripts/start_atlas.sh
```

| Service | Local endpoint |
| --- | --- |
| Analyst API and OpenAPI | http://localhost:5500/docs |
| Knowledge Control | http://localhost:8001 |
| Neo4j Browser | http://localhost:7474 |
| Qdrant | http://localhost:6333 |
| RabbitMQ management | http://localhost:15672 |
| Static-analysis service | http://localhost:5055 |

Run the CLI with `python services/analyst/modelCallBack.py`, or stop the stack with `bash scripts/stop_atlas.sh`. The root Compose file manages Neo4j, Qdrant, and RabbitMQ. The startup script also launches the Python services and workers, checks Ollama, and uses `qwen3:8b`. The dependency manifest reflects the development environment and includes CUDA packages. CPU-only installation remains unverified.

## Verify startup in dependency order

1. Run `docker compose ps` from the repository root. Check the Neo4j, Qdrant and RabbitMQ containers before investigating application failures.
2. Open Neo4j Browser and authenticate with the credentials for the volume you started. A reachable HTTP port establishes that the browser responds. A successful database query also checks credentials and the database path.
3. Open RabbitMQ management and check for the `new_logs` input queue and the `node_operations` exchange. These objects are declared by workers during startup. Seeing the management page alone does not establish that a consumer is listening.
4. Check the application endpoints below. The first request goes to the analyst API, the second goes through its Qdrant client, and the third goes directly to the static-analysis service.

```sh
curl -sS http://localhost:5500/health
curl -sS http://localhost:5500/kb/collections
curl -sS http://localhost:5055/health
```

5. Open a new session in the analyst API or CLI. For a graph-only fixture, start with [Lab 1](investigation.md). To test document ingestion and collection scoping independently, start with [Lab 2](knowledge-lab.md).

The environment template lists optional integration endpoints separately. The two labs cover local graph investigation and document retrieval. External case creation, reputation services and workflow deployment require their respective services and credentials. Logs under `/tmp/atlas_logs/` can help identify which process exited during startup.
