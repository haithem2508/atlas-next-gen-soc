# Model routing and cost guard

## One registry for every backend

```python
"bedrock-claude-haiku": {
    "provider": "bedrock_converse",
    # Bedrock requires the cross-region inference profile ID for this
    # model — the bare "anthropic.claude-haiku-4-5..." ID raises
    # ValidationException ("on-demand throughput isn't supported").
    "model": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "region_name": "us-east-1",
    "max_tokens": 1024,
    "temperature": 0.1,
    # Claude Haiku 4.5 on-demand list price ≈ $1.00 / $5.00 per million
    # input/output tokens. Verify against your AWS console — Bedrock
    # pricing varies by region and changes over time.
    "price_in_per_1k": 0.0010,
    "price_out_per_1k": 0.0050,
},
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/model_registry.py#L19-L33"><code>model_registry.py</code> · lines 19–33</a></div>

```python
# Priority order. First entry = primary; Atlas falls through to the next
# entry on init failure, throttling, or a tripped budget guard. Always keep
# a free local model last so Atlas can never go fully offline.
MODEL_CHAIN = [
    "bedrock-claude-haiku",
    "local-qwen3-8b",
]
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/model_registry.py#L69-L75"><code>model_registry.py</code> · lines 69–75</a></div>

`init_chat_model` gives every provider the same `bind_tools` / `invoke` interface, so the loop never branches on vendor.

```python
def _build_llm(model_key: str):
    """Instantiate a chat model from a registry entry key via init_chat_model.

    init_chat_model() gives us one return type (BaseChatModel, with a uniform
    .bind_tools()/.invoke() surface) regardless of whether the entry points at
    Bedrock or local Ollama — so the rest of the agent loop never needs to know
    which provider is actually running.
    """
    entry = registry_entry(model_key)
    kwargs = {k: v for k, v in entry.items() if k not in _NON_PROVIDER_KEYS}
    return init_chat_model(model=entry["model"], model_provider=entry["provider"], **kwargs)
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L705-L715"><code>callbackWrapper.py</code> · lines 705–715</a></div>

## Selection with fallback

```python
def _select_llm():
    """Walk MODEL_CHAIN in priority order and return (llm, model_key) for the
    first entry that's both budget-clear and actually usable.

    Bedrock entries are skipped — not failed, silently falling through — when:
      - cost_guard says spend is at/above the hard cap or the nuke switch has
        tripped (should_use_bedrock() == False), or
      - no AWS credentials resolve for that entry's region (_bedrock_creds_present)

    Local entries always pass the budget check (priced at 0.0/0.0) and need no
    credential check, so as long as the LAST entry in MODEL_CHAIN is a local
    model, this can never strand the agent with no usable model.
    """
    from AtlasTooling.cost_guard import should_use_bedrock

    last_err = None
    for key in MODEL_CHAIN:
        entry = MODEL_REGISTRY.get(key)
        if entry is None:
            logger.warning(f"MODEL_CHAIN references unknown key '{key}' — skipping")
            continue

        if entry["provider"].startswith("bedrock"):
            if not should_use_bedrock():
                logger.warning(f"Skipping '{key}' — Bedrock budget guard is active (cap reached or nuked)")
                continue
            if not _bedrock_creds_present(entry):
                logger.warning(f"Skipping '{key}' — no AWS credentials resolved for region "
                               f"'{entry.get('region_name')}' (configure AWS creds to enable Bedrock)")
                continue

        try:
            return _build_llm(key), key
        except Exception as e:
            last_err = e
            logger.error(f"Failed to initialize model '{key}' ({e}) — trying next in chain")
            continue

    raise RuntimeError(f"No usable model in MODEL_CHAIN={MODEL_CHAIN} (last error: {last_err})")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L739-L777"><code>callbackWrapper.py</code> · lines 739–777</a></div>

```mermaid
flowchart LR
  A["next key in MODEL_CHAIN"] --> B{"Bedrock?"}
  B -- no --> I["initialize"]
  B -- yes --> G{"budget clear?"}
  G -- no --> A
  G -- yes --> C{"AWS credentials?"}
  C -- no --> A
  C -- yes --> I
  I -- error --> A
  I -- ok --> U["use"]
```

Selection happens once per turn. A provider error during the call ends that turn; it does not switch models mid-turn.

## Spend thresholds

| Guard | Trigger | Effect |
| --- | --- | --- |
| Soft cap | 70% of $80 | Warning |
| Hard cap | 90% | Bedrock skipped; local model used |
| Kill switch | 97% | Bedrock disabled persistently |
| Spike | $2 within 60 s | Kill switch immediately |

```python
def record_usage(model_key: str, input_tokens: int, output_tokens: int) -> dict:
    """Price + persist one LLM call's token usage. Returns the updated ledger.

    Safe to call for local models too — their registry price is 0.0/0.0 so
    they show up in `by_model` for visibility without affecting the budget.
    """
    from AtlasTooling.model_registry import registry_entry
    entry = registry_entry(model_key)
    cost = (input_tokens / 1000.0) * entry.get("price_in_per_1k", 0.0) \
         + (output_tokens / 1000.0) * entry.get("price_out_per_1k", 0.0)

    with _lock:
        data = _load()
        data["total_cost_usd"]        += cost
        data["total_input_tokens"]    += input_tokens
        data["total_output_tokens"]   += output_tokens

        m = data["by_model"].setdefault(model_key, {
            "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "calls": 0,
        })
        m["input_tokens"]  += input_tokens
        m["output_tokens"] += output_tokens
        m["cost_usd"]      += cost
        m["calls"]         += 1

        if cost > 0:
            now = time.time()
            cutoff = now - SPIKE_WINDOW_SEC
            calls = [c for c in data["recent_calls"] if c[0] >= cutoff]
            calls.append([now, cost])
            data["recent_calls"] = calls[-200:]

        _save(data)
        _evaluate_guards(data)
        return data
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/cost_guard.py#L82-L116"><code>cost_guard.py</code> · lines 82–116</a></div>

```python
def _revoke_bedrock_access(reason: str) -> None:
    """Best-effort: detach the bedrock:InvokeModel policy from the IAM user
    Atlas authenticates as, so the credential loses Bedrock access at the AWS
    side — not just in this process. Requires ATLAS_BEDROCK_IAM_USER and
    ATLAS_BEDROCK_POLICY_ARN env vars (and iam:DetachUserPolicy permission on
    the credential itself, or a separate admin credential). No-ops if unset,
    since most setups won't grant a service its own lockout permission."""
    import boto3
    user       = os.environ.get("ATLAS_BEDROCK_IAM_USER")
    policy_arn = os.environ.get("ATLAS_BEDROCK_POLICY_ARN")
    if not user or not policy_arn:
        logger.warning(
            "ATLAS_BEDROCK_IAM_USER / ATLAS_BEDROCK_POLICY_ARN not set — skipping "
            "automatic IAM revoke. The app-wide disabled flag still blocks all "
            "further Bedrock calls from Atlas; revoke the credential's Bedrock "
            "policy by hand if you want a hard AWS-side lockout too."
        )
        return
    iam = boto3.client("iam")
    iam.detach_user_policy(UserName=user, PolicyArn=policy_arn)
    logger.critical(f"🔒 Detached {policy_arn} from IAM user '{user}' — Bedrock access revoked at AWS ({reason})")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/cost_guard.py#L154-L174"><code>cost_guard.py</code> · lines 154–174</a></div>

The ledger is written with a temporary file and atomic rename under a thread lock. Its figures are **estimates** from registry prices; the provider's billing is authoritative. The ledger lives under `/tmp`, so clearing that directory resets the history, including a tripped switch.

## Credentials

A Bedrock bearer token can be read from `~/.aws/bedrock_token.env`, outside the project tree, and an exported variable always wins.

```python
def _load_bedrock_token():
    import os
    token_file = Path.home() / ".aws" / "bedrock_token.env"
    if not token_file.exists():
        return
    try:
        from dotenv import dotenv_values
        for k, v in dotenv_values(token_file).items():
            if v:
                os.environ.setdefault(k, v)
    except Exception:
        pass
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L31-L42"><code>callbackWrapper.py</code> · lines 31–42</a></div>

`GET /dashboard/budget` reports spend and whether a token is configured, never its value.
