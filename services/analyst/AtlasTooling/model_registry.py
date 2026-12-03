"""
Model registry — the single place to add, remove, reorder, or re-price the
LLM backends Atlas can use (Bedrock or local Ollama).

Atlas walks MODEL_CHAIN in order and uses the first entry that initializes
and responds successfully. To change which model is primary, or to add a
fallback, just edit MODEL_CHAIN below — no other code needs to change.

Pricing is USD per 1,000 tokens, used purely for the cost ledger/budget
guardrails (see cost_guard.py). Local models are free (0.0/0.0). Bedrock
prices are approximate on-demand list prices — keep them in sync with
https://aws.amazon.com/bedrock/pricing/ for your region.
"""

import os


MODEL_REGISTRY = {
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
    "bedrock-deepseek-r1": {
        "provider": "bedrock_converse",
        "model": "us.deepseek.r1-v1:0",
        "region_name": "us-east-1",
        "max_tokens": 1024,
        "temperature": 0.1,
        "price_in_per_1k": 0.00135,
        "price_out_per_1k": 0.0054,
    },
    "bedrock-qwen3": {
        "provider": "bedrock_converse",
        # Adjust to the actual Bedrock model id available in your region —
        # Qwen models on Bedrock are rolled out region-by-region.
        "model": "qwen.qwen3-8b-v1:0",
        "region_name": "us-east-1",
        "max_tokens": 1024,
        "temperature": 0.1,
        "price_in_per_1k": 0.00060,
        "price_out_per_1k": 0.00060,
    },
    "local-qwen3-8b": {
        "provider": "ollama",
        "model": "qwen3:8b",
        "base_url": os.getenv("OLLAMA_URL", "http://localhost:11434"),
        "temperature": 0.1,
        "top_k": 40,
        "top_p": 0.9,
        "num_ctx": 8192,
        "num_predict": 2048,
        "keep_alive": -1,
        "price_in_per_1k": 0.0,
        "price_out_per_1k": 0.0,
    },
}

# Priority order. First entry = primary; Atlas falls through to the next
# entry on init failure, throttling, or a tripped budget guard. Always keep
# a free local model last so Atlas can never go fully offline.
MODEL_CHAIN = [
    "bedrock-claude-haiku",
    "local-qwen3-8b",
]


def registry_entry(key: str) -> dict:
    """Look up a registry entry by key, raising a clear error if missing."""
    try:
        return MODEL_REGISTRY[key]
    except KeyError:
        raise KeyError(
            f"Unknown model key '{key}' — known keys: {sorted(MODEL_REGISTRY)}"
        )
