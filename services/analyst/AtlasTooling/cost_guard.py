"""
Cost guard — token ledger, $80 Bedrock budget cap, and the "nuke" kill switch.

Atlas pairs every LLM response's `usage_metadata` (uniformly available across
providers via LangChain) with the registry's per-1k pricing to maintain a
persisted spend ledger. Three thresholds gate Bedrock usage:

  SOFT_CAP_RATIO (70%) — log a warning only, keep going
  HARD_CAP_RATIO (90%) — stop calling Bedrock; agent loop falls back to the
                         last (free, local) entry in MODEL_CHAIN
  NUKE_RATIO     (97%) — trip the kill switch: persist a disabled flag
                         (survives restarts) and best-effort revoke the IAM
                         permission that lets the credential call Bedrock at
                         all, so a runaway process physically cannot spend more

A sudden-spike detector (>$2 within 60s) trips the same kill switch
immediately, regardless of total spend — catches runaway reasoning loops fast.

Local-model usage is recorded too (for visibility in the dashboard) but never
counts toward the cap since its registry price is 0.0/0.0.
"""

import json
import logging
import os
import threading
import time
from pathlib import Path

logger = logging.getLogger(__name__)

LEDGER_PATH = Path("/tmp/atlas_logs/bedrock_spend.json")
LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)

# ── Budget configuration — tune these to match your actual AWS budget ────────
BUDGET_CAP_USD   = 80.0   # your stated max Bedrock spend
SOFT_CAP_RATIO   = 0.70   # warn only
HARD_CAP_RATIO   = 0.90   # stop using Bedrock; fall back to local models
NUKE_RATIO       = 0.97   # trip kill switch — disable Bedrock app-wide

# Per-turn ceiling: if a single user message's tool-loop burns more than this
# many tokens (input+output, summed across all rounds), force synthesis now.
MAX_TOKENS_PER_RUN = 100_000

# Spike detector — catches a runaway loop fast, before it reaches the total cap.
SPIKE_USD        = 2.00
SPIKE_WINDOW_SEC = 60

_lock = threading.Lock()


def _empty_ledger() -> dict:
    return {
        "total_cost_usd": 0.0,
        "total_input_tokens": 0,
        "total_output_tokens": 0,
        "by_model": {},
        "disabled": False,
        "disabled_reason": None,
        "disabled_at": None,
        "recent_calls": [],   # [[ts, cost_usd], ...] — rolling window for spike detection
    }


def _load() -> dict:
    try:
        with open(LEDGER_PATH) as f:
            data = json.load(f)
        data.setdefault("recent_calls", [])
        return data
    except (FileNotFoundError, json.JSONDecodeError):
        return _empty_ledger()


def _save(data: dict) -> None:
    tmp = LEDGER_PATH.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    tmp.replace(LEDGER_PATH)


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


def _evaluate_guards(data: dict) -> None:
    """Threshold checks — called with _lock held, immediately after persisting."""
    if data["disabled"]:
        return

    total = data["total_cost_usd"]
    spike = sum(c for _, c in data["recent_calls"])

    if spike >= SPIKE_USD:
        _trip(data, f"spend spike: ${spike:.2f} within {SPIKE_WINDOW_SEC}s (limit ${SPIKE_USD:.2f})")
    elif total >= BUDGET_CAP_USD * NUKE_RATIO:
        _trip(data, f"total spend ${total:.2f} reached nuke threshold "
                    f"({NUKE_RATIO:.0%} of ${BUDGET_CAP_USD:.0f} cap)")
    elif total >= BUDGET_CAP_USD * HARD_CAP_RATIO:
        logger.error(f"💸 Bedrock HARD CAP reached: ${total:.2f} / ${BUDGET_CAP_USD:.0f} "
                     f"— falling back to local models only")
    elif total >= BUDGET_CAP_USD * SOFT_CAP_RATIO:
        logger.warning(f"💸 Bedrock soft cap reached: ${total:.2f} / ${BUDGET_CAP_USD:.0f}")


def _trip(data: dict, reason: str) -> None:
    """Disable Bedrock app-wide (persisted — survives restarts) and best-effort
    revoke the IAM permission so the credential physically cannot call Bedrock
    again, even if this process crashes or is redeployed."""
    data["disabled"]        = True
    data["disabled_reason"] = reason
    data["disabled_at"]     = time.time()
    _save(data)
    logger.critical(f"🛑 NUKE TRIPPED — Bedrock disabled app-wide: {reason}")
    try:
        _revoke_bedrock_access(reason)
    except Exception as e:
        logger.error(f"Could not auto-revoke Bedrock IAM access — manual action required: {e}")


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


# ── Query helpers used by the agent loop & dashboard ─────────────────────────

def is_bedrock_disabled() -> bool:
    return _load().get("disabled", False)


def should_use_bedrock() -> bool:
    """Pre-flight check the agent loop makes before every Bedrock-bound turn."""
    data = _load()
    if data["disabled"]:
        return False
    return data["total_cost_usd"] < BUDGET_CAP_USD * HARD_CAP_RATIO


def budget_status() -> dict:
    """Snapshot for the dashboard — current spend, remaining headroom, state."""
    data = _load()
    total = data["total_cost_usd"]
    return {
        "total_cost_usd":   round(total, 4),
        "budget_cap_usd":   BUDGET_CAP_USD,
        "remaining_usd":    round(max(BUDGET_CAP_USD - total, 0.0), 4),
        "ratio":            round(total / BUDGET_CAP_USD, 4) if BUDGET_CAP_USD else 0.0,
        "soft_cap_usd":     round(BUDGET_CAP_USD * SOFT_CAP_RATIO, 2),
        "hard_cap_usd":     round(BUDGET_CAP_USD * HARD_CAP_RATIO, 2),
        "nuke_cap_usd":     round(BUDGET_CAP_USD * NUKE_RATIO, 2),
        "disabled":         data["disabled"],
        "disabled_reason":  data["disabled_reason"],
        "disabled_at":      data["disabled_at"],
        "by_model":         data["by_model"],
    }


def reset_ledger() -> None:
    """Manual reset — e.g. after raising the cap or rotating credentials.
    Intentionally not exposed to the agent or any HTTP route; run by hand
    from a console (`python3 -c "from AtlasTooling.cost_guard import reset_ledger; reset_ledger()"`)."""
    with _lock:
        _save(_empty_ledger())


def extract_usage(response) -> tuple[int, int]:
    """Pull (input_tokens, output_tokens) out of a LangChain response in a
    provider-agnostic way — `usage_metadata` is populated uniformly for both
    ChatBedrockConverse and ChatOllama."""
    usage = getattr(response, "usage_metadata", None) or {}
    return int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)
