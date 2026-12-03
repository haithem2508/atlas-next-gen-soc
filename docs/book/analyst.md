# Analyst service

`services/analyst/callbackWrapper.py` is the FastAPI application on port 5500. It owns model selection, tool scoping, the agent loop, sessions, reports, knowledge ingestion, a static-analysis proxy and operational endpoints.

![HTTP request to scoped tools, concurrent execution, evidence feedback and final response](diagrams/analyst-streaming.svg)

## Startup

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 Atlas API + UI starting on port 5500")
    init_neo4j()
    await _warmup_model()
    yield
    logger.info("🛑 Atlas API shutting down")
    close_neo4j()
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L598-L605"><code>callbackWrapper.py</code> · lines 598–605</a></div>

The local model is warmed into memory so the first question does not pay the load time. A warm-up failure is logged and ignored.

## Request model

```python
class GraphScope(BaseModel):
    """Structured snapshot of what's actually visible on the analyst's
    filtered Neo4j graph view — sent on every chat turn so the agent stays
    grounded in the real scope (not a stale one-shot blob) and can confine
    its tool calls to it instead of sweeping the whole environment."""
    node_count: int = 0
    edge_count: int = 0
    devices: list[str] = []
    users: list[str] = []
    os: list[str] = []
    type_counts: dict[str, int] = {}
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L619-L629"><code>callbackWrapper.py</code> · lines 619–629</a></div>

```python
class PromptRequest(BaseModel):
    prompt: str
    session_id: str = "default"
    stream: bool = True
    rag_collections: list[str] | None = None   # None = agent picks from all; list = restrict to these
    graph_scope: GraphScope | None = None       # the analyst's current filtered graph view, if any
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L632-L637"><code>callbackWrapper.py</code> · lines 632–637</a></div>

## Talk to it

```bash
curl -N http://localhost:5500/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"What network connections are in the graph?","session_id":"demo"}'
```

## Investigation scope

When a front end sends the analyst's filtered graph view, it is rendered into a context block and prepended to **every** turn, because filters change between messages.

```python
def _format_graph_scope(scope) -> str | None:
    """Render the analyst's current filtered-graph view as a compact context
    block. Sent on EVERY turn (not stored once) so the agent always knows what
    subset of the environment is actually on screen — and can pass that same
    device/OS scope into scoped-capable tools instead of sweeping everything."""
    if scope is None or not scope.node_count:
        return None
    bits = [f"{scope.node_count} nodes / {scope.edge_count} edges visible"]
    if scope.os:
        bits.append(f"OS in view: {', '.join(scope.os)}")
    if scope.devices:
        bits.append(f"devices in view: {', '.join(scope.devices)}")
    if scope.users:
        bits.append(f"users in view: {', '.join(scope.users)}")
    return (
        "[ACTIVE INVESTIGATION SCOPE — the analyst has filtered the graph view "
        "to this subset; ground your answer in it and confine any scoped tool "
        "calls (device/OS parameters) to exactly these devices/OS — do not "
        "report on devices or users outside this scope unless explicitly asked "
        f"to broaden the view]\n{'; '.join(bits)}"
    )
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L382-L402"><code>callbackWrapper.py</code> · lines 382–402</a></div>

This guides relevance. It is not an authorization boundary: nothing prevents a query outside the stated scope.

## System prompt

The prompt sets evidentiary standards, not just a persona.

```python
SYSTEM_PROMPT = """\
You are Atlas, a SOC analyst AI. You have tools to query a Neo4j security graph \
(devices, users, processes, network connections, files) and a threat-intel/policy \
knowledge base. Investigate by calling tools, then answer from what they return.

Ground every claim in tool output — never state a conclusion the data doesn't \
support. An IP being external, a process being unfamiliar, or a port being \
non-standard is not by itself evidence of malice; only call something suspicious \
or malicious when the graph or knowledge base actually shows indicators for it. \
If the data is thin or ambiguous, say so plainly instead of filling the gap with \
a guess.
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L293-L303"><code>callbackWrapper.py</code> · lines 293–303</a></div>

## Streaming and JSON modes

| | `stream: true` (default) | `stream: false` |
| --- | --- | --- |
| Transport | Server-Sent Events | One JSON object |
| Tool execution | Concurrent within a round | Sequential |
| `rag_collections` | Applied | Ignored |
| Per-turn token ceiling | Enforced | Not enforced |
| Empty-answer retry | Yes | No |
| Workflow YAML auto-deploy | Only if `create_shuffle_workflow` was called | Whenever the answer contains workflow YAML |

Use streaming mode unless a client cannot consume SSE.
