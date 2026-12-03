# Terminal analyst

`services/analyst/modelCallBack.py` is a second entry point with its own loop, aimed at autonomous hunting from a terminal.

```bash
python services/analyst/modelCallBack.py
```

| | API | CLI |
| --- | --- | --- |
| Model | Registry chain | Local `qwen3:8b` only |
| Prompt | Concise, evidence-first | Long investigation protocol |
| Tool scoping | By prompt | All tools |
| Extra tools | TheHive, response, RE, generic graph | Nmap and Nuclei scanning |
| History | Persisted per session | In memory |
| Round limit | 10 | None |

| Command | Effect |
| --- | --- |
| `/help` | Tool overview |
| `/history` | Turn count |
| `/reset` | Clear conversation |
| `/clear` | Clear screen |
| `/deploy` | Paste Shuffle YAML and deploy |
| `exit`, `quit` | Leave |

## Steering a small model

After certain tools the CLI injects a follow-up instruction so a multi-step task is not abandoned halfway.

```python
# After get_workflow_docs, force the model to use build_workflow
if tool_name == "get_workflow_docs":
    conversation_history.append(HumanMessage(
        content=(
            "[SYSTEM] You have the workflow reference. "
            "Now call build_workflow with the name, description, "
            "and the correct block list for the user's request. "
            "Do NOT write YAML. Do NOT explain anything. "
            "Call build_workflow RIGHT NOW."
        )
    ))
    logger.info("Injected forcing message after get_workflow_docs")

# After validate_workflow succeeds, force immediate deployment.
elif tool_name == "validate_workflow":
    result_str = str(result)
    if "VALIDATION PASSED" in result_str or "Valid workflow" in result_str:
        conversation_history.append(HumanMessage(
            content=(
                "[SYSTEM] Validation passed. "
                "Now immediately call create_shuffle_workflow with the exact same YAML. "
                "Do NOT respond with text. Deploy it NOW."
            )
        ))
        logger.info("Injected forcing message after validate_workflow passed")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/modelCallBack.py#L709-L733"><code>modelCallBack.py</code> · lines 709–733</a></div>

## Scanning tools

```python
def _get(endpoint: str, params: dict) -> str:
    """
    Call the scanner API and return the LLM-ready result string.
    Raises RuntimeError on HTTP or network errors so LangChain can
    surface a clean message back to the agent.
    """
    url = f"{_API_BASE}{endpoint}"
    try:
        resp = requests.get(url, params=params, timeout=_TIMEOUT)
        resp.raise_for_status()
    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            f"Cannot reach Scanner API at {_API_BASE}. "
            "Make sure scanner_api.py is running."
        )
    except requests.exceptions.Timeout:
        raise RuntimeError(
            f"Scanner API timed out after {_TIMEOUT}s. "
            "The scan is taking too long — try a narrower target."
        )
    except requests.exceptions.HTTPError as exc:
        # Try to surface the API's own error message
        try:
            detail = resp.json().get("error", str(exc))
        except Exception:
            detail = str(exc)
        raise RuntimeError(f"Scanner API error: {detail}")

    data = resp.json()
    if not data.get("success"):
        raise RuntimeError(f"Scan failed: {data.get('error', 'unknown error')}")

    return data["result"]
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/audit_tools.py#L46-L78"><code>audit_tools.py</code> · lines 46–78</a></div>

These call a separate scanner service (`SCANNER_API_URL`) that is not part of this repository.

> **Authorization.** The CLI prompt encourages autonomous action: it can scan hosts and deploy workflows without confirmation. Point it only at systems you are authorized to test.
