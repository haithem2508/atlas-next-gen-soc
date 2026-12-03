# Linux (Wazuh) parsing

Linux alerts have no equivalent of a Sysmon event ID, so `linux_parser.py` infers a **category** and returns the same dictionary shape as the Windows parser. c2 and c4 can then treat both operating systems similarly.

## Detection

```python
def is_linux_log(log_dict: dict) -> bool:
    """Return True if this log came from a Linux Wazuh agent (not Windows Sysmon)."""
    # Windows Sysmon always has this key
    if log_dict.get("data.win.system.eventID") or log_dict.get("win.system.eventID"):
        return False
    # Wazuh Linux alerts always have rule.id and agent fields
    return bool(log_dict.get("rule.id") or log_dict.get("rule", {}).get("id"))
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L48-L54"><code>linux_parser.py</code> · lines 48–54</a></div>

## Categorization: strongest signal first

```mermaid
flowchart TB
  A["rule.groups"] -->|no match| B["decoder.name"] -->|no match| C["rule.id range"] -->|no match| D["fields present"] -->|no match| E["generic"]
```

```python
def get_linux_category(log: dict) -> str:
    """
    Classify a Linux Wazuh alert into a broad category.
    Returns one of: exec | network | file | auth | audit | ossec | generic
    """
    groups  = _groups(log)
    decoder = _decoder(log)
    rid     = _rule_id(log)

    # Explicit group matches (most reliable)
    if groups & {"audit_command", "execve", "process_create", "command_execution"}:
        return "exec"
    if groups & {"sshd", "pam", "authentication_success",
                 "authentication_failed", "invalid_login", "sudo"}:
        return "auth"
    if groups & {"audit_file_access", "audit_watch_write",
                 "audit_watch_delete", "syscheck", "file_monitor"}:
        return "file"
    if groups & {"connection_attempt", "netinfo", "firewall",
                 "web_log", "audit_socket"}:
        return "network"
    if groups & {"ossec", "rootcheck", "vulnerability_detector"}:
        return "ossec"

    # Decoder fallback
    if decoder in ("auditd", "audit"):
        return "audit"
    if decoder in ("sshd", "pam"):
        return "auth"
    if decoder in ("sudo",):
        return "auth"

    # Rule ID fallback
    if rid in RULE_AUTH_IDS or rid in RULE_SUDO_IDS:
        return "auth"
    if rid in RULE_AUDIT_IDS:
        return "audit"
    if rid in RULE_FILE_IDS:
        return "file"
    if rid in RULE_OSSEC_IDS:
        return "ossec"

    # Data field presence
    if _get(log, "data.audit.exe", "data.audit.command"):
        return "exec"
    if _get(log, "data.srcip", "data.dstip", "source.ip", "destination.ip"):
        return "network"
    if _get(log, "data.audit.file.name", "data.audit.file.path", "syscheck.path"):
        return "file"

    return "generic"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L145-L195"><code>linux_parser.py</code> · lines 145–195</a></div>

| Category | Entities parsed |
| --- | --- |
| `exec` | Process, executed file |
| `auth` | User, network connection, process when a command is present |
| `network` | Network connection, process |
| `file` | File, process |
| `audit`, `generic` | Process, connection, file |
| `ossec` | File (for example a rotated log) |

The device is always parsed, and a user whenever one can be recovered.

## Recovering the username

auditd often reports numeric UIDs. The parser tries name fields, then patterns in the raw log, and only then keeps a UID, skipping the "no session" sentinels.

```python
def _parse_user(log: dict) -> User | None:
    import re
    # Try explicit name-based fields first (these are usually display names, not UIDs)
    username = (
        _get(log, "data.srcuser", "data.dstuser",
             "data.audit.acct",
             "user.name", "related.user") or ""
    )

    # Numeric result or empty — means we got a UID, not a username.
    # auditd encodes the actual name in full_log as AUID="name" / UID="name".
    if not username or username.isdigit() or username in ("-", "root_or_unknown"):
        fl = _full_log(log)
        for pattern in (
            r'AUID="([^"0-9][^"]*)"',          # AUID="intelbro_elk" (non-numeric)
            r'\bUID="([^"0-9][^"]*)"',           # UID="intelbro_elk"  (non-numeric)
            r'sudo:\s+(\w+)\s+:',               # sudo: alice :
            r'session opened for user (\w+)',
            r'Accepted \w+ for (\w+) from',
        ):
            m = re.search(pattern, fl)
            if m and not m.group(1).isdigit():
                username = m.group(1)
                break

    # Last resort: use numeric UID from audit fields so the node at least exists.
    # Skip AUDIT_UID_UNSET (4294967295 / -1 / 4294967294) — "no session" sentinel.
    _UNSET = {"4294967295", "4294967294", "-1", "0"}
    if not username or username.isdigit():
        uid = _get(log, "data.audit.auid", "data.audit.uid", "data.audit.euid") or ""
        if uid and uid not in _UNSET:
            username = uid   # e.g. "1000" — better than nothing

    if not username or username.lower() in ("unknown", "-", "") or username in _UNSET:
        return None
    return User(username=username, domain="LINUX")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L214-L249"><code>linux_parser.py</code> · lines 214–249</a></div>

## Recovering the executed file

```python
_INTERPRETERS = {
    "python", "python2", "python3", "bash", "sh", "dash", "zsh", "ksh",
    "perl", "ruby", "node", "nodejs", "php", "lua", "pwsh", "rscript",
    "awk", "gawk", "tclsh", "expect", "fish",
}


def _execve_argv(log: dict, max_args: int = 64) -> list:
    """Reconstruct the full argv list from data.audit.execve.a0..aN."""
    argv = []
    for i in range(max_args):
        v = _get(log, f"data.audit.execve.a{i}")
        if not v:
            break
        argv.append(v)
    return argv
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L254-L269"><code>linux_parser.py</code> · lines 254–269</a></div>

```python
def _resolve_executed_file(log: dict) -> str | None:
    """
    Determine the absolute path of the file that was actually executed.

      • interpreter run  (python3 poc.py)  → the *script*, made absolute via cwd
                                              → /home/analyst/examples/poc.py
      • direct binary    (/usr/bin/reset)  → the binary on disk (PATH item 0)
    """
    exe   = _get(log, "data.audit.exe")                                  # /usr/bin/python3
    cwd   = _get(log, "data.audit.cwd")                                  # /home/analyst/examples
    path0 = _get(log, "data.audit.file.name", "data.audit.file.path")   # PATH item 0
    argv  = _execve_argv(log)                                            # ["python3","poc.py"]

    base = (exe or path0 or (argv[0] if argv else "")).split("/")[-1].lower()
    is_interp = base in _INTERPRETERS or base.rstrip("0123456789.") in _INTERPRETERS

    if is_interp and len(argv) > 1:
        # first non-flag argv element after the interpreter is the script
        for arg in argv[1:]:
            if arg.startswith("-"):
                continue
            script = arg
            if not script.startswith("/") and cwd:           # relative → resolve via cwd
                script = f"{cwd.rstrip('/')}/{script}"
            return script

    # direct binary execution (or interpreter with no script arg, e.g. `python -c`)
    return path0 or exe or None
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L272-L299"><code>linux_parser.py</code> · lines 272–299</a></div>

## Event time versus ingestion time

For forensics, *when it happened* matters more than when it was indexed. auditd embeds the kernel's epoch timestamp in the raw line.

```python
def best_event_time(log: dict) -> str:
    """
    Return the most accurate *event* time (when the activity actually happened
    on the agent) as an ISO-8601 UTC string — NOT the Wazuh/ES index time.

    Priority:
      1. auditd epoch embedded in full_log   → audit(<epoch>:<serial>)  — real syscall time
      2. timestamp / data.timestamp          → decoder-reported event time
      3. @timestamp                          → Wazuh/Elasticsearch index time (last resort)
    """
    import re
    from datetime import datetime, timezone

    fl = _full_log(log)
    if fl:
        m = re.search(r"audit\((\d+(?:\.\d+)?):", fl)
        if m:
            try:
                return (datetime.fromtimestamp(float(m.group(1)), tz=timezone.utc)
                        .isoformat().replace("+00:00", "Z"))
            except (ValueError, OverflowError):
                pass
    # decoder event time before ES index time
    return _get(log, "timestamp", "data.timestamp", "@timestamp", default="")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/linux_parser.py#L117-L140"><code>linux_parser.py</code> · lines 117–140</a></div>

Nodes then carry `event_time` (agent) alongside `created_at` (graph write), which exposes ingestion lag.

## Verified example

For an alert with `a0=python3`, `a1=poc.py`, working directory `/home/analyst/examples` and `audit(1768471200.5:42)`:

```text
event_id  = 'linux_exec'
timestamp = '2026-01-15T10:00:00.500000Z'
user      = User(LINUX\analyst)
process   = Process(name=python3, pid=900, guid=None)   command_line: python3 poc.py
file      = File(/home/analyst/examples/poc.py)
```
