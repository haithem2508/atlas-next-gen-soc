# Sessions and persistence

| Representation | Writer | Reader | Contains |
| --- | --- | --- | --- |
| In-memory list | Agent loop | Next turn | System prompt, messages, tool exchange |
| `<id>.json` | Backend | Session loader | Serialized LangChain messages |
| `<id>.display.json` | Client, via API | Message list | The transcript as the user saw it |

## Atomic save

```python
def _save_session(session_id: str, history: list) -> None:
    from langchain_core.messages import message_to_dict
    data = {
        "session_id": session_id,
        "updated": _time.time(),
        "messages": [],
    }
    for m in history:
        try:
            data["messages"].append(message_to_dict(m))
        except Exception:
            pass
    p = _session_path(session_id)
    tmp = p.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(data))
        tmp.replace(p)
    except Exception as e:
        logger.warning(f"Could not save session {session_id}: {e}")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L418-L436"><code>callbackWrapper.py</code> · lines 418–436</a></div>

Writing to a temporary file and renaming means a reader never sees half a file.

## Load and repair

```python
def _load_session(session_id: str) -> list | None:
    from langchain_core.messages import messages_from_dict
    p = _session_path(session_id)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
        msgs = messages_from_dict(data.get("messages", []))
        # Always keep SystemMessage as first entry
        if not msgs or not hasattr(msgs[0], 'content') or msgs[0].type != "system":
            msgs = [SystemMessage(content=SYSTEM_PROMPT)] + [m for m in msgs if m.type != "system"]
        return msgs
    except Exception as e:
        logger.warning(f"Could not load session {session_id}: {e}")
        return None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L439-L453"><code>callbackWrapper.py</code> · lines 439–453</a></div>

## Safe filenames

```python
def _session_path(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "_-")
    return SESSION_DIR / f"{safe}.json"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/callbackWrapper.py#L413-L415"><code>callbackWrapper.py</code> · lines 413–415</a></div>

Filtering prevents path traversal. It also means `lab.a` and `laba` share a file, so use simple, distinct IDs.

## Routes

| Route | Behaviour |
| --- | --- |
| `GET /api/sessions` | All sessions, newest first, with a preview |
| `GET /api/sessions/{id}/messages` | Display file if present, else text rebuilt from history |
| `POST /api/sessions/{id}/display` | Store the client's transcript |
| `GET /sessions/{id}/history` | Counts for the **in-memory** session |
| `POST /reset` | Clear memory and the model history file |

`/reset` leaves the display file, so a client can show an old transcript while the model starts fresh. The JSON (non-streaming) path does not save the session to disk.
