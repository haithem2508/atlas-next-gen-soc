# The agent loop

Atlas implements its loop directly, which keeps every limit and recovery path explicit.

```mermaid
flowchart TB
  S["select model · scope tools · append prompt"] --> I["invoke model"]
  I --> U["record token usage"]
  U --> Q{"tool calls?"}
  Q -- yes --> B{"token ceiling<br/>exceeded?"}
  B -- yes --> F["stub results,<br/>demand an answer"] --> I
  B -- no --> E["announce calls →<br/>run concurrently"]
  E --> T["truncate, emit, append,<br/>compact older rounds"]
  T --> L{"10 tool rounds?"}
  L -- yes --> F2["demand an answer"] --> I
  L -- no --> I
  Q -- no --> C{"empty text?"}
  C -- "yes, fewer than 3 times" --> R["re-prompt"] --> I
  C -- "third time" --> X["error"]
  C -- no --> O["strip reasoning tags and emoji<br/>stream answer"]
  O --> P["persist session · done"]
  X --> P
```

## Guardrails

| Limit | Value | Where |
| --- | ---: | --- |
| Tool rounds per turn | 10 | `run_agent` |
| Empty-answer retries | 3 | `run_agent` |
| Tokens per turn | 100,000 | `MAX_TOKENS_PER_RUN` |
| Fresh tool result kept | 2,000 characters | `run_agent` |
| Older tool result kept | 600 characters | `_compact_history_tool_msgs` |
| Result preview sent to client | 500 characters | `run_agent` |

## Invoking without blocking

The model call is synchronous, so it runs in an executor and the event loop stays free.

```python
# Run LLM in executor so it doesn't block the event loop
response = await _asyncio.get_event_loop().run_in_executor(
    None, lambda: llm_with_tools.invoke(history)
)
raw_content = response.content or ""
logger.info(f"[{session_id}] Response content: {raw_content[:100] if raw_content else 'EMPTY'}")

# Token ledger — priced via the registry, persisted, checked against
# the $80 cap/nuke thresholds in cost_guard. Local models are free
# (price 0/0) so this only ever affects Bedrock spend.
in_tok, out_tok = extract_usage(response)
run_tokens += in_tok + out_tok
record_usage(model_key, in_tok, out_tok)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L950-L962"><code>callbackWrapper.py</code> · lines 950–962</a></div>

## The budget kill switch

Providers require every tool request to receive a result. When the ceiling is hit, Atlas answers each pending call with a stub, so the history stays valid, and then asks for a final answer.

```python
# Per-turn kill switch — a single user message burning more than
# MAX_TOKENS_PER_RUN tokens (summed across all rounds) gets cut off
# and forced to synthesize NOW, regardless of how many tool turns
# remain. Protects against one expensive prompt blowing the budget.
if run_tokens > MAX_TOKENS_PER_RUN and tool_calls:
    logger.warning(
        f"[{session_id}] Per-run token ceiling hit "
        f"({run_tokens} > {MAX_TOKENS_PER_RUN}) — forcing synthesis"
    )
    yield _sse("stage", {
        "stage": "limit",
        "status": f"token budget exhausted ({run_tokens} > {MAX_TOKENS_PER_RUN}) — "
                  f"skipping {len(tool_calls)} pending tool call(s), forcing final answer",
    })
    history.append(response)
    # Anthropic/Bedrock require every tool_use to be answered by a
    # tool_result before the next turn — stub these out rather than
    # actually running them, since we're cutting the loop short.
    for tc in tool_calls:
        history.append(ToolMessage(
            content="(skipped — per-turn token budget exhausted)",
            tool_call_id=tc.get("id", "budget_cutoff"),
        ))
    history.append(HumanMessage(
        content="/no_think Token budget for this turn is exhausted. "
                "Answer now with what you have — do not call any more tools."
    ))
    tool_turns = max_tool_turns  # also stops further tool rounds below
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L968-L995"><code>callbackWrapper.py</code> · lines 968–995</a></div>

## Concurrent tools

```python
async def _run_tool_async(tool_name: str, args: dict, tools_map: dict) -> tuple[str, str, str]:
    """Execute a single tool in a thread-pool and return (name, call_id, result_str)."""
    # Scoping controls what the LLM sees — not what can execute. Fall back to
    # the full TOOLS_MAP so a tool called outside its scope still runs rather
    # than silently failing with "Unknown tool".
    t = tools_map.get(tool_name) or TOOLS_MAP.get(tool_name)
    if t is None:
        return tool_name, "", f"❌ Unknown tool: {tool_name}"
    try:
        result = await _asyncio.get_event_loop().run_in_executor(None, lambda: t.invoke(args))
        return tool_name, "", result if isinstance(result, str) else json.dumps(result, default=str)
    except Exception as te:
        logger.error(f"Tool {tool_name} failed: {te}")
        return tool_name, "", f"❌ Error: {str(te)}"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L837-L850"><code>callbackWrapper.py</code> · lines 837–850</a></div>

```python
# Execute ALL tools concurrently
tasks = [_run_tool_async(name, args, active_tools_map) for name, args, _ in parsed_calls]
results = await _asyncio.gather(*tasks)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L1036-L1038"><code>callbackWrapper.py</code> · lines 1036–1038</a></div>

Results are matched to their call IDs in the original order. Result events are sent after the whole batch returns.

## Context compaction

```python
def _compact_history_tool_msgs(history: list, keep_from_idx: int, keep_chars: int = 600) -> None:
    """
    Shrink ToolMessage content for every round BEFORE keep_from_idx.
    The model has already processed those results; compacting them now
    frees context for subsequent rounds without losing any information
    the model hasn't used yet. Tool-call IDs are preserved so the
    conversation structure stays valid.
    """
    for i in range(keep_from_idx):
        msg = history[i]
        if isinstance(msg, ToolMessage) and len(msg.content) > keep_chars:
            history[i] = ToolMessage(
                content=msg.content[:keep_chars] + "\n[...compacted]",
                tool_call_id=msg.tool_call_id,
            )
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L820-L834"><code>callbackWrapper.py</code> · lines 820–834</a></div>

## Repairing weak tool arguments

Small models sometimes open a case with no observables. Atlas harvests them from earlier tool results.

```python
def _auto_extract_observables(history: list) -> list:
    """
    Scan the last 15 ToolMessages in the conversation and extract IOCs
    (IPs, hashes, commands, users) to auto-populate TheHive observables
    when the model forgot to include them.
    """
    seen: dict[str, dict] = {}  # data → obs dict, deduped

    def _add(dtype: str, data: str, msg: str):
        key = f"{dtype}:{data}"
        if key not in seen and len(data) > 1:
            seen[key] = {"dataType": dtype, "data": data, "message": msg, "ioc": True}

    tool_msgs = [m for m in history if hasattr(m, 'tool_call_id')][-15:]
    for msg in tool_msgs:
        text = msg.content if isinstance(msg.content, str) else json.dumps(msg.content, default=str)
        for ip in _IP_RE.findall(text):
            # Skip loopback and common non-IOC addresses
            if not ip.startswith(("127.", "0.", "255.")):
                _add("ip", ip, "Extracted from graph query result")
        for h in _HASH_RE.findall(text):
            _add("hash", h, "File hash from graph data")
        for cmd in _CMD_RE.findall(text)[:5]:
            cmd = cmd.strip().rstrip('",')
            if len(cmd) > 5:
                _add("process", cmd, "Command/process from graph data")
        for u in _USER_RE.findall(text)[:5]:
            u = u.strip().rstrip('",')
            if len(u) > 1:
                _add("other", u, "User/account from graph data")

    return list(seen.values())[:20]  # cap at 20 observables
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L786-L817"><code>callbackWrapper.py</code> · lines 786–817</a></div>

Extraction is pattern-based, so it can include benign addresses. **Verified:** from a single connection row it returns both the workstation address and the destination, each marked `ioc: true`. Review before escalating.

## Event stream

| Event | Payload | Meaning |
| --- | --- | --- |
| `stage` | `stage`, `status` | Progress: reasoning, tools, synthesis, retry, limit |
| `tool_call` | `name`, `args` | The model requested a tool |
| `tool_result` | `name`, `summary` | Bounded result preview |
| `report` | `filename`, `url` | A PDF is ready |
| `token` | `char` | A word-sized chunk of the finished answer |
| `response` | `text` | The complete answer |
| `deploy` | `result` | Workflow deployment output |
| `error` | `message` | The turn failed |
| `done` | | Always last, including after errors |

```python
def _sse(event: str, data: dict) -> str:
    """Format a Server-Sent Event frame."""
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L377-L379"><code>callbackWrapper.py</code> · lines 377–379</a></div>

`token` events are cut from the completed response. They improve presentation and do not measure model generation speed.
