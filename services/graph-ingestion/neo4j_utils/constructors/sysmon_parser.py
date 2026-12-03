"""
sysmon_parser.py
Central dispatcher: parses a flat Logstash dot-notation log dict into typed
Python objects based on the Sysmon event ID.

Usage:
    from neo4j_utils.constructors.sysmon_parser import parse_event, get_operation
    evt = parse_event(log_dict)
    # evt["event_id"], evt["operation"], evt["device"], evt["user"],
    # evt["process"], evt["network_conn"], evt["file"], evt["registry_key"],
    # evt["dns_query"], evt["pipe"], evt["wmi_subscription"]
"""

from .raw_log import (
    User, Device, Process, NetworkConnection,
    File, RegistryKey, DnsQuery, Pipe, WmiSubscription,
)

# ─────────────────────────────────────────────────────────────────────────────
# Event ID classification
# ─────────────────────────────────────────────────────────────────────────────

# Route to node_create queue
CREATE_IDS    = {"1","3","6","7","11","12","15","17","19","20","21","22"}

# Route to node_lifecycle queue (c3 will distinguish update vs delete)
UPDATE_IDS    = {"2","4","13","25"}
TERMINATE_IDS = {"5","14","23"}
LIFECYCLE_IDS = UPDATE_IDS | TERMINATE_IDS

# Route directly to link_queue — these events only create edges, no new nodes
EDGE_ONLY_IDS = {"8","10","18"}

# All known Sysmon IDs
SYSMON_IDS = CREATE_IDS | LIFECYCLE_IDS | EDGE_ONLY_IDS


def get_event_id(log_dict: dict) -> str:
    return str(
        log_dict.get("data.win.system.eventID") or
        log_dict.get("win.system.eventID") or
        ""
    ).strip()


def get_operation(event_id: str) -> str:
    if event_id in CREATE_IDS:    return "create"
    if event_id in UPDATE_IDS:    return "update"
    if event_id in TERMINATE_IDS: return "terminate"
    if event_id in EDGE_ONLY_IDS: return "edge_only"
    return "create"   # non-Sysmon Wazuh events → treated as create


# ─────────────────────────────────────────────────────────────────────────────
# Field helpers (handle both ECS-mapped and raw data.win.* paths)
# ─────────────────────────────────────────────────────────────────────────────

def _str(log, *keys, default=""):
    for k in keys:
        v = log.get(k)
        if v is not None and str(v).strip():
            return str(v).strip()
    return default


def _int(log, *keys, default=0):
    for k in keys:
        v = log.get(k)
        if v is not None:
            try:
                return int(v)
            except (ValueError, TypeError):
                pass
    return default


def _split_path(path: str):
    """Return (name, directory) from a Windows or Unix path string."""
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    name = parts[-1] if parts else path
    directory = "/".join(parts[:-1]) if len(parts) > 1 else ""
    return name, directory


# ─────────────────────────────────────────────────────────────────────────────
# Per-field parsers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_device(log) -> Device:
    return Device(
        agent_id  = log.get("agent.id"),
        agent_name= log.get("agent.name"),
        agent_ip  = log.get("agent.ip"),
    )


def _parse_user(log) -> User:
    raw = _str(log, "data.win.eventdata.user", "data.win.eventdata.User")
    if not raw or raw.lower() in ("", "-"):
        return None
    if "\\" in raw:
        domain, username = raw.split("\\", 1)
    else:
        domain, username = "UNKNOWN", raw
    if not username or username.lower() in ("unknown", "-"):
        return None
    return User(username=username, domain=domain)


def _parse_process(log) -> Process:
    name = _str(log,
                "process.name",
                "data.win.eventdata.image",
                "data.win.eventdata.Image")
    # image paths like "C:\Windows\...\svchost.exe" → just take the filename
    if "\\" in name:
        name = name.split("\\")[-1]
    if not name:
        return None

    return Process(
        process_name = name,
        process_pid  = _int(log, "process.pid",
                            "data.win.eventdata.processId",
                            "data.win.eventdata.ProcessId"),
        process_guid = _str(log, "process.entity_id",
                            "data.win.eventdata.processGuid",
                            "data.win.eventdata.ProcessGuid") or None,
        command_line = _str(log, "process.command_line",
                            "data.win.eventdata.commandLine",
                            "data.win.eventdata.CommandLine") or None,
        image        = _str(log, "data.win.eventdata.image",
                            "data.win.eventdata.Image") or None,
        parent_guid  = _str(log, "data.win.eventdata.parentProcessGuid",
                            "data.win.eventdata.ParentProcessGuid") or None,
        parent_pid   = _int(log, "data.win.eventdata.parentProcessId",
                            "data.win.eventdata.ParentProcessId") or None,
        parent_name  = (_str(log, "data.win.eventdata.parentImage",
                             "data.win.eventdata.ParentImage").split("\\")[-1]) or None,
    )


def _parse_source_process(log) -> Process:
    """For events 8/10 — the source (injecting) process."""
    name = _str(log, "data.win.eventdata.sourceImage",
                "data.win.eventdata.SourceImage")
    if "\\" in name:
        name = name.split("\\")[-1]
    if not name:
        return None
    return Process(
        process_name = name,
        process_pid  = _int(log, "data.win.eventdata.sourceProcessId",
                            "data.win.eventdata.SourceProcessId"),
        process_guid = _str(log, "data.win.eventdata.sourceProcessGuid",
                            "data.win.eventdata.SourceProcessGuid") or None,
    )


def _parse_target_process(log) -> Process:
    """For events 8/10 — the target (injected-into / accessed) process."""
    name = _str(log, "data.win.eventdata.targetImage",
                "data.win.eventdata.TargetImage")
    if "\\" in name:
        name = name.split("\\")[-1]
    if not name:
        return None
    return Process(
        process_name = name,
        process_pid  = _int(log, "data.win.eventdata.targetProcessId",
                            "data.win.eventdata.TargetProcessId"),
        process_guid = _str(log, "data.win.eventdata.targetProcessGuid",
                            "data.win.eventdata.TargetProcessGuid") or None,
    )


def _parse_network_conn(log) -> NetworkConnection:
    src_ip  = _str(log, "source.ip",
                   "data.win.eventdata.sourceIp",
                   "data.win.eventdata.SourceIp")
    dst_ip  = _str(log, "destination.ip",
                   "data.win.eventdata.destinationIp",
                   "data.win.eventdata.DestinationIp")
    if not src_ip or not dst_ip:
        return None
    return NetworkConnection(
        source_ip        = src_ip,
        destination_ip   = dst_ip,
        source_port      = _int(log, "source.port",
                                "data.win.eventdata.sourcePort",
                                "data.win.eventdata.SourcePort"),
        destination_port = _int(log, "destination.port",
                                "data.win.eventdata.destinationPort",
                                "data.win.eventdata.DestinationPort"),
        transport        = _str(log, "network.transport",
                                "data.win.eventdata.protocol",
                                "data.win.eventdata.Protocol") or "tcp",
    )


def _parse_file(log, file_type="file") -> File:
    path = _str(log,
                "file.path",
                "data.win.eventdata.targetFilename",
                "data.win.eventdata.TargetFilename",
                "data.win.eventdata.imageLoaded",
                "data.win.eventdata.ImageLoaded")
    if not path:
        return None
    name, directory = _split_path(path)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else None
    return File(path=path, name=name, directory=directory,
                extension=ext, file_type=file_type)


def _parse_registry_key(log) -> RegistryKey:
    key_path = _str(log,
                    "registry.key",
                    "data.win.eventdata.targetObject",
                    "data.win.eventdata.TargetObject")
    if not key_path:
        return None
    value_name = key_path.split("\\")[-1] if "\\" in key_path else None
    value_data = _str(log,
                      "registry.data.strings",
                      "data.win.eventdata.details",
                      "data.win.eventdata.Details") or None
    return RegistryKey(key_path=key_path, value_name=value_name, value_data=value_data)


def _parse_dns_query(log) -> DnsQuery:
    name = _str(log,
                "dns.question.name",
                "data.win.eventdata.queryName",
                "data.win.eventdata.QueryName")
    if not name:
        return None
    results = _str(log,
                   "dns.resolved_ip",
                   "data.win.eventdata.queryResults",
                   "data.win.eventdata.QueryResults") or None
    return DnsQuery(query_name=name, query_results=results)


def _parse_pipe(log) -> Pipe:
    name = _str(log,
                "data.win.eventdata.pipeName",
                "data.win.eventdata.PipeName",
                "file.name")
    if not name:
        return None
    return Pipe(pipe_name=name)


def _parse_wmi(log, event_id) -> WmiSubscription:
    sub_name = (
        _str(log, "data.win.eventdata.name",  "data.win.eventdata.Name") or
        _str(log, "data.win.eventdata.eventNamespace",
             "data.win.eventdata.EventNamespace") or
        f"wmi_event_{event_id}"
    )
    return WmiSubscription(
        subscription_name = sub_name,
        event_namespace   = _str(log, "data.win.eventdata.eventNamespace",
                                  "data.win.eventdata.EventNamespace") or None,
        filter_name       = _str(log, "data.win.eventdata.name",
                                  "data.win.eventdata.Name") or None,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Main parser
# ─────────────────────────────────────────────────────────────────────────────

def parse_event(log_dict: dict) -> dict:
    """
    Parse a flat Logstash log dict into typed objects.

    Returns a dict with guaranteed keys:
        event_id, operation, timestamp, device, user
    Plus event-specific keys (None when not applicable):
        process, network_conn, file, registry_key, dns_query,
        pipe, wmi_subscription,
        source_process, target_process,   # events 8/10/18
        process_guid, process_name, process_pid  # events 5/14/23 (terminate lookup)
        extra                              # dict of raw supplemental fields
    """
    event_id  = get_event_id(log_dict)
    operation = get_operation(event_id)

    result = {
        "event_id":         event_id,
        "operation":        operation,
        "timestamp":        log_dict.get("@timestamp"),
        "device":           _parse_device(log_dict),
        "user":             _parse_user(log_dict),
        # populated below
        "process":          None,
        "network_conn":     None,
        "file":             None,
        "registry_key":     None,
        "dns_query":        None,
        "pipe":             None,
        "wmi_subscription": None,
        "source_process":   None,
        "target_process":   None,
        # termination lookup fields
        "terminate_guid":   None,
        "terminate_name":   None,
        "terminate_pid":    None,
        # raw access
        "extra":            {},
        "raw":              log_dict,
    }

    # ── Non-Sysmon (Wazuh generic) ───────────────────────────────────────────
    if not event_id or event_id not in SYSMON_IDS:
        result["process"]      = _parse_process(log_dict)
        result["network_conn"] = _parse_network_conn(log_dict)
        return result

    # ── Event 1: ProcessCreate ───────────────────────────────────────────────
    if event_id == "1":
        result["process"] = _parse_process(log_dict)

    # ── Event 2: FileCreationTimeChanged ────────────────────────────────────
    elif event_id == "2":
        result["file"]    = _parse_file(log_dict)
        result["process"] = _parse_process(log_dict)

    # ── Event 3: NetworkConnect ──────────────────────────────────────────────
    elif event_id == "3":
        result["process"]      = _parse_process(log_dict)
        result["network_conn"] = _parse_network_conn(log_dict)

    # ── Event 4: ServiceStateChanged ────────────────────────────────────────
    elif event_id == "4":
        result["extra"]["service_state"] = _str(log_dict, "data.win.eventdata.state")

    # ── Event 5: ProcessTerminate ────────────────────────────────────────────
    elif event_id == "5":
        result["terminate_guid"] = (
            _str(log_dict, "data.win.eventdata.processGuid",
                 "data.win.eventdata.ProcessGuid",
                 "process.entity_id") or None
        )
        result["terminate_name"] = _parse_process(log_dict)
        result["terminate_pid"]  = _int(log_dict,
                                        "data.win.eventdata.processId",
                                        "data.win.eventdata.ProcessId",
                                        "process.pid")

    # ── Event 6: DriverLoaded ────────────────────────────────────────────────
    elif event_id == "6":
        result["file"]    = _parse_file(log_dict, file_type="driver")
        result["process"] = _parse_process(log_dict)

    # ── Event 7: ImageLoaded (DLL) ───────────────────────────────────────────
    elif event_id == "7":
        result["file"]    = _parse_file(log_dict, file_type="dll")
        result["process"] = _parse_process(log_dict)

    # ── Event 8: CreateRemoteThread (edge only) ──────────────────────────────
    elif event_id == "8":
        result["source_process"] = _parse_source_process(log_dict)
        result["target_process"] = _parse_target_process(log_dict)
        result["extra"]["start_address"] = _str(log_dict,
            "data.win.eventdata.startAddress",
            "data.win.eventdata.StartAddress") or None

    # ── Event 10: ProcessAccess (edge only) ──────────────────────────────────
    elif event_id == "10":
        result["source_process"] = _parse_source_process(log_dict)
        result["target_process"] = _parse_target_process(log_dict)
        result["extra"]["granted_access"] = _str(log_dict,
            "data.win.eventdata.grantedAccess",
            "data.win.eventdata.GrantedAccess") or None
        result["extra"]["call_trace"] = _str(log_dict,
            "data.win.eventdata.callTrace",
            "data.win.eventdata.CallTrace") or None

    # ── Events 11/15: FileCreate / FileCreateStreamHash ──────────────────────
    elif event_id in ("11", "15"):
        ftype = "ads" if event_id == "15" else "file"
        result["file"]    = _parse_file(log_dict, file_type=ftype)
        result["process"] = _parse_process(log_dict)

    # ── Event 12: RegistryCreate ─────────────────────────────────────────────
    elif event_id == "12":
        result["registry_key"] = _parse_registry_key(log_dict)
        result["process"]      = _parse_process(log_dict)

    # ── Event 13: RegistrySetValue ───────────────────────────────────────────
    elif event_id == "13":
        result["registry_key"] = _parse_registry_key(log_dict)
        result["process"]      = _parse_process(log_dict)

    # ── Event 14: RegistryDelete ─────────────────────────────────────────────
    elif event_id == "14":
        result["terminate_name"] = _parse_registry_key(log_dict)  # what to delete
        result["process"]        = _parse_process(log_dict)

    # ── Event 17: PipeCreate ─────────────────────────────────────────────────
    elif event_id == "17":
        result["pipe"]    = _parse_pipe(log_dict)
        result["process"] = _parse_process(log_dict)

    # ── Event 18: PipeConnect (edge only) ────────────────────────────────────
    elif event_id == "18":
        result["pipe"]           = _parse_pipe(log_dict)
        result["source_process"] = _parse_process(log_dict)

    # ── Events 19/20/21: WMI Subscription ───────────────────────────────────
    elif event_id in ("19", "20", "21"):
        result["wmi_subscription"] = _parse_wmi(log_dict, event_id)
        result["process"]          = _parse_process(log_dict)

    # ── Event 22: DNSQuery ───────────────────────────────────────────────────
    elif event_id == "22":
        result["dns_query"] = _parse_dns_query(log_dict)
        result["process"]   = _parse_process(log_dict)

    # ── Event 23: FileDelete ─────────────────────────────────────────────────
    elif event_id == "23":
        result["terminate_name"] = _parse_file(log_dict)   # file to delete
        result["process"]        = _parse_process(log_dict)

    # ── Event 25: ProcessTampering ───────────────────────────────────────────
    elif event_id == "25":
        result["process"] = _parse_process(log_dict)
        result["extra"]["tamper_type"] = _str(log_dict,
            "data.win.eventdata.type",
            "data.win.eventdata.Type") or None

    return result
