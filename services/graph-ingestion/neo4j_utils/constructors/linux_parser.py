"""
linux_parser.py
Parses Wazuh alerts from Linux agents into the same typed objects used by
sysmon_parser.py so c2/c3 can create identical Neo4j node types.

Supported event categories (detected from rule.groups + decoder.name):
  exec        → PROCESS  (auditd EXECVE / syscall)
  network     → NETWORK_CONNECTION (auditd CONNECT, sshd connection)
  file        → FILE  (auditd file-access)
  auth        → USER  (sshd login, PAM, sudo)
  audit       → PROCESS + FILE (generic auditd)
  syslog      → generic log node
  ossec       → monitoring/rotation events (low-value — still store DEVICE)
  generic     → whatever fields are present

All nodes receive  os="linux"  so the graph can colour-code them separately.
"""

from .raw_log import User, Device, Process, NetworkConnection, File

# ── Linux event category → operation mapping ──────────────────────────────
# Maps to the same operation strings used by sysmon_parser (create / update / terminate)

LINUX_CREATE_GROUPS = {
    "audit_command", "audit_file_access", "audit_watch_write",
    "audit_watch_delete", "sshd", "pam", "sudo",
    "web_log", "firewall", "netinfo", "syslog",
    "authentication_success", "authentication_failed",
    "connection_attempt", "invalid_login",
}

LINUX_TERMINATE_GROUPS = {
    "audit_delete", "process_exit",
}

LINUX_UPDATE_GROUPS = {
    "audit_watch_write", "configuration_changed", "policy_changed",
}

# Rule ID ranges by category (Wazuh built-in)
RULE_AUTH_IDS    = set(range(5500, 5750))   # sshd / PAM
RULE_SUDO_IDS    = set(range(5400, 5500))   # sudo
RULE_AUDIT_IDS   = set(range(80700, 80800)) # auditd
RULE_FILE_IDS    = set(range(550, 600))     # file integrity
RULE_OSSEC_IDS   = set(range(591, 600))     # ossec internals


def is_linux_log(log_dict: dict) -> bool:
    """Return True if this log came from a Linux Wazuh agent (not Windows Sysmon)."""
    # Windows Sysmon always has this key
    if log_dict.get("data.win.system.eventID") or log_dict.get("win.system.eventID"):
        return False
    # Wazuh Linux alerts always have rule.id and agent fields
    return bool(log_dict.get("rule.id") or log_dict.get("rule", {}).get("id"))


def _get(log: dict, *keys, default=""):
    """Safe multi-key getter — handles both flat dot-notation and nested dicts."""
    for key in keys:
        # Flat dot-notation key (Logstash output)
        v = log.get(key)
        if v is not None and str(v).strip() not in ("", "-", "?"):
            return str(v).strip()
        # Walk nested path
        parts = key.split(".")
        node = log
        for p in parts:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(p)
        if node is not None and str(node).strip() not in ("", "-", "?"):
            return str(node).strip()
    return default


def _get_int(log: dict, *keys, default=0) -> int:
    for key in keys:
        v = _get(log, key)
        if v:
            try:
                return int(v)
            except (ValueError, TypeError):
                pass
    return default


def _rule_id(log: dict) -> int:
    try:
        return int(_get(log, "rule.id", "rule.rule_id", default="0"))
    except (ValueError, TypeError):
        return 0


def _groups(log: dict) -> set:
    """Return the set of rule group strings."""
    raw = (
        log.get("rule.groups") or
        (log.get("rule") or {}).get("groups") or
        []
    )
    if isinstance(raw, str):
        raw = [raw]
    return {g.lower() for g in raw}


def _decoder(log: dict) -> str:
    return (
        _get(log, "decoder.name", "decoder.parent") or ""
    ).lower()


def _full_log(log: dict) -> str:
    return _get(log, "full_log", "log.original", default="")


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


# ── Category detection ────────────────────────────────────────────────────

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


def get_linux_operation(category: str) -> str:
    if category in ("exec", "auth", "network", "file", "audit", "generic"):
        return "create"
    return "create"


# ── Field parsers ─────────────────────────────────────────────────────────

def _parse_device(log: dict) -> Device:
    return Device(
        agent_id   = _get(log, "agent.id"),
        agent_name = _get(log, "agent.name"),
        agent_ip   = _get(log, "agent.ip"),
    )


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


# Interpreters whose *script argument* is the real file being executed.
# For `python3 poc.py` the binary is python3 but the executed file is poc.py.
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


def _parse_exec_file(log: dict) -> File | None:
    """FILE node for the binary or script that was executed (exec category)."""
    path = _resolve_executed_file(log)
    if not path:
        return None
    name = path.split("/")[-1] if "/" in path else path
    directory = "/".join(path.split("/")[:-1]) if "/" in path else ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else None
    return File(path=path, name=name, directory=directory,
                extension=ext, file_type="executed")


def _parse_process(log: dict) -> Process | None:
    # auditd EXECVE / SYSCALL / sudo command field
    exe = _get(log, "data.audit.exe", "data.audit.command",
               "data.command", "process.executable", "process.name")
    if not exe:
        return None
    # exe may be "path args" (e.g. "/usr/bin/echo hello world") — take the first token
    exe_path = exe.split()[0] if " " in exe else exe
    name = exe_path.split("/")[-1] if "/" in exe_path else exe_path
    pid  = _get_int(log, "data.audit.pid", "data.audit.ppid",
                   "process.pid", "data.pid")
    # command_line: reconstruct the FULL argv (a0 a1 ...) so "python3 poc.py" is
    # preserved instead of just "python3"; fall back to audit fields / exe.
    argv = _execve_argv(log)
    if argv:
        cmd = " ".join(argv)
    else:
        cmd = _get(log, "data.audit.command", "data.audit.execve.a0",
                   "process.command_line") or exe
    # data.audit.ppid is a numeric PID — not useful as a parent *name*
    parent = _get(log, "process.parent.name") or None
    if not parent and "sudo" in _decoder(log):
        parent = "sudo"
    proc = Process(
        process_name = name,
        process_pid  = pid,
        command_line = cmd,
        parent_name  = parent,
    )
    # Forensic context written as node properties (auditd exec events).
    # vars(obj) in merge_node serialises these automatically.
    cwd = _get(log, "data.audit.cwd")
    if cwd:
        proc.cwd = cwd                                   # working dir at exec time
    if exe_path:
        proc.exe = exe_path                              # resolved binary path
    executed = _resolve_executed_file(log)
    if executed:
        proc.executed_file = executed                    # path of script/binary run
    return proc


def _parse_network(log: dict) -> NetworkConnection | None:
    src_ip  = _get(log, "data.srcip", "source.ip",
                   "data.audit.socket.saddr",
                   "data.win.eventdata.sourceIp")  # fallback
    dst_ip  = _get(log, "data.dstip", "destination.ip",
                   "data.audit.socket.daddr")
    if not src_ip and not dst_ip:
        return None
    # For auth events, agent IP is the source
    if not src_ip:
        src_ip = _get(log, "agent.ip") or "0.0.0.0"
    if not dst_ip:
        dst_ip = _get(log, "agent.ip") or "0.0.0.0"
    return NetworkConnection(
        source_ip        = src_ip,
        destination_ip   = dst_ip,
        source_port      = _get_int(log, "data.srcport", "source.port"),
        destination_port = _get_int(log, "data.dstport", "destination.port"),
        transport        = _get(log, "network.transport", "data.protocol") or "tcp",
    )


def _parse_file(log: dict) -> File | None:
    path = (
        _get(log, "data.audit.file.name", "data.audit.file.path",
             "syscheck.path", "file.path") or ""
    )
    if not path:
        # Try extracting from full_log: "File rotated: '/var/log/...'"
        import re
        fl = _full_log(log)
        m = re.search(r"'(/[^']+)'", fl)
        if m:
            path = m.group(1)
    if not path:
        return None
    name = path.split("/")[-1] if "/" in path else path
    directory = "/".join(path.split("/")[:-1]) if "/" in path else ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else None
    return File(path=path, name=name, directory=directory,
                extension=ext, file_type="file")


def _parse_alert_extra(log: dict) -> dict:
    """Extract Wazuh rule metadata as supplemental properties."""
    return {
        "rule_id":          _get(log, "rule.id"),
        "rule_description": _get(log, "rule.description"),
        "rule_level":       _get_int(log, "rule.level"),
        "rule_groups":      str(_groups(log)),
        "decoder":          _decoder(log),
        "full_log":         _full_log(log)[:300] if _full_log(log) else None,
    }


# ── Main parser ───────────────────────────────────────────────────────────

def parse_linux_event(log: dict) -> dict:
    """
    Parse a flat Wazuh Linux alert dict.
    Returns the same structure as sysmon_parser.parse_event() so c2/c3 work unchanged.
    All entities get  os="linux"  stamped into their attributes.
    """
    category  = get_linux_category(log)
    operation = get_linux_operation(category)
    device    = _parse_device(log)
    user      = _parse_user(log)
    extra     = _parse_alert_extra(log)

    result = {
        "event_id":         f"linux_{category}",   # synthetic — not a Sysmon ID
        "operation":        operation,
        "timestamp":        best_event_time(log),   # real event time, not ES index time
        "device":           device,
        "user":             user,
        "process":          None,
        "network_conn":     None,
        "file":             None,
        "registry_key":     None,
        "dns_query":        None,
        "pipe":             None,
        "wmi_subscription": None,
        "source_process":   None,
        "target_process":   None,
        "terminate_guid":   None,
        "terminate_name":   None,
        "terminate_pid":    None,
        "extra":            extra,
        "raw":              log,
        "os":               "linux",
        "linux_category":   category,
    }

    if category == "exec":
        result["process"] = _parse_process(log)
        result["file"]    = _parse_exec_file(log)   # the binary/script that ran

    elif category == "auth":
        result["user"]    = _parse_user(log) or user
        result["network_conn"] = _parse_network(log)   # src IP of SSH connection
        # sudo / privilege-escalation events carry the executed command in data.command
        if _get(log, "data.command", "data.audit.exe", "data.audit.command"):
            result["process"] = _parse_process(log)

    elif category == "network":
        result["network_conn"] = _parse_network(log)
        result["process"]      = _parse_process(log)

    elif category == "file":
        result["file"]    = _parse_file(log)
        result["process"] = _parse_process(log)

    elif category in ("audit", "generic"):
        # Parse everything available — c2 will skip Nones
        result["process"]      = _parse_process(log)
        result["network_conn"] = _parse_network(log)
        # prefer the executed-file (exec syscalls) over a plain file-access path
        result["file"]         = _parse_exec_file(log) or _parse_file(log)

    elif category == "ossec":
        # Monitoring / rotation events: only DEVICE matters
        result["file"] = _parse_file(log)   # e.g. the rotated log file path

    # Stamp os="linux" + the real event time onto every entity that will be stored.
    # event_time = when it happened on the agent; created_at (set by Neo4j at merge)
    # = when the pipeline wrote it — keeping both lets you see ingestion lag.
    for entity in (result["process"], result["network_conn"],
                   result["file"], result["user"], result["device"]):
        if entity is not None:
            entity.os = "linux"
            if result["timestamp"]:
                entity.event_time = result["timestamp"]

    return result
