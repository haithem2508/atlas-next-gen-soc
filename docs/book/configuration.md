# Configuration

Copy `.env.example` to `.env`. The analyst also reads `services/analyst/AtlasTooling/.env` for integration settings.

## Core

| Variable | Default | Used by |
| --- | --- | --- |
| `NEO4J_URI`, `NEO4J_USER` | `bolt://localhost:7687`, `neo4j` | Workers, analyst |
| `NEO4J_PASSWORD` | empty; Compose requires it | Workers, analyst, Compose |
| `NEO4J_HTTP_URL` | `http://localhost:7474` | Health checks |
| `QDRANT_URL` | `http://localhost:6333` | Analyst, Knowledge Control |
| `RABBITMQ_HOST`, `_PORT`, `_USER`, `_PASSWORD` | `localhost`, `5672`, `guest`, `guest` | Workers |
| `RABBITMQ_VHOST`, `RABBITMQ_EXCHANGE`, `RABBITMQ_QUEUE_SURICATA` | `/`, `siem.events`, `siem.suricata` | Suricata consumer |
| `RABBITMQ_MANAGEMENT_URL` | `http://localhost:15672` | Dashboard |
| `OLLAMA_URL` | `http://localhost:11434` | Analyst API |
| `SENTENCE_TRANSFORMERS_HOME` | library default | Embedding cache |

## Integrations

| Variable | Purpose |
| --- | --- |
| `SHUFFLE_BASE_URL`, `SHUFFLE_API_KEY` | Workflow deployment |
| `THEHIVE_URL`, `THEHIVE_API_KEY` | Cases and alerts |
| `ABUSEIPDB_API_KEY`, `ABUSEIPDB_URL` | Reputation |
| `FIREWALL_BLOCK_URL` | `block_ip` webhook |
| `CHECKPOINT_HOST` | Check Point workflow block |
| `SCANNER_API_URL`, `SCANNER_API_TIMEOUT` | CLI scanning |
| `AWS_BEARER_TOKEN_BEDROCK` | Bedrock access |
| `ATLAS_BEDROCK_IAM_USER`, `ATLAS_BEDROCK_POLICY_ARN` | Optional IAM revocation |

## Static analysis

| Variable | Default |
| --- | --- |
| `RE_API_URL`, `RE_API_PORT` | `http://127.0.0.1:5055`, `5055` |
| `INDICATORS_DIR` | `services/analyst/indicators` |
| `RE_CACHE_DIR`, `RE_GHIDRA_PROJ` | beside the service; system temp |
| `GHIDRA_HOME`, `JAVA_HOME` | `/opt/ghidra`, `/usr/lib/jvm/java-21-openjdk` |
| `RE_GHIDRA_TIMEOUT` | `900` s |
| `RE_GHIDRA_MAX_FUNCS`, `_DECOMP`, `_INSNS` | `600`, `12000`, `800` |
| `RE_MAX_TRIAGE_BYTES`, `RE_MAX_UPLOAD_BYTES` | 64 MB, 256 MB |
| `RE_STRINGS_LIMIT` | `120` |
| `RE_API_TIMEOUT`, `RE_ANALYZE_WAIT` | `120` s, `420` s |

## Settings in code

| Setting | File |
| --- | --- |
| Model chain and prices | `model_registry.py` |
| Budget cap and thresholds | `cost_guard.py` |
| Tool scoping keywords | `callbackWrapper.py` |
| Workflow blocks and presets | `workflow_blocks.py` |
| Syscall capability groups | `syscall_tables.py` |

Secrets, sessions, caches, databases and samples are excluded by `.gitignore`.
