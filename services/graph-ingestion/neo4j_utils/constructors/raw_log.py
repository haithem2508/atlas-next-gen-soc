from datetime import datetime
from typing import Optional, Dict, Any


# ─────────────────────────────────────────────────────────────────────────────
# Core entities
# ─────────────────────────────────────────────────────────────────────────────

class User:
    def __init__(self, username: str, domain: Optional[str] = None,
                 agent_id: Optional[str] = None):
        self.username  = username
        self.domain    = domain or "UNKNOWN"
        self.full_name = f"{self.domain}\\{self.username}"
        self.agent_id  = agent_id  # stamped at creation for USER-[USES]->DEVICE linking
        self.name      = self.full_name  # Neo4j Browser / Bloom display caption

    def __repr__(self):
        return f"User({self.full_name})"


class Device:
    def __init__(self, agent_id: str, agent_name: str, agent_ip: str):
        self.agent_id   = agent_id    # merge key
        self.agent_name = agent_name
        self.agent_ip   = agent_ip
        self.name       = agent_ip or agent_name  # Neo4j Browser / Bloom display caption

    def __repr__(self):
        return f"Device(id={self.agent_id}, name={self.agent_name}, ip={self.agent_ip})"


class Process:
    def __init__(self, process_name: str, process_pid: int,
                 process_guid: Optional[str]  = None,
                 command_line: Optional[str]  = None,
                 image:        Optional[str]  = None,
                 parent_guid:  Optional[str]  = None,
                 parent_pid:   Optional[int]  = None,
                 parent_name:  Optional[str]  = None,
                 agent_id:     Optional[str]  = None):
        self.process_name = process_name
        self.process_pid  = process_pid
        self.process_guid = process_guid   # Sysmon GUID — preferred lookup key
        self.command_line = command_line
        self.image        = image
        self.parent_guid  = parent_guid
        self.parent_pid   = parent_pid
        self.parent_name  = parent_name
        self.agent_id     = agent_id  # stamped at creation for DEVICE-[SPAWNS]->PROCESS linking
        self.name         = process_name  # Neo4j Browser / Bloom display caption

    def __repr__(self):
        return f"Process(name={self.process_name}, pid={self.process_pid}, guid={self.process_guid})"


class NetworkConnection:
    def __init__(self, source_ip: str, destination_ip: str,
                 source_port: int = 0, destination_port: int = 0,
                 transport: str = "tcp",
                 agent_id: Optional[str] = None):
        self.source_ip        = source_ip
        self.destination_ip   = destination_ip
        self.source_port      = source_port
        self.destination_port = destination_port
        self.transport        = transport
        self.agent_id         = agent_id  # stamped at creation for DEVICE-[CONNECT]->NC linking
        self.name             = f"{source_ip}→{destination_ip}"  # Neo4j Browser / Bloom caption

    def __repr__(self):
        return f"NC({self.source_ip}:{self.source_port} → {self.destination_ip}:{self.destination_port})"


# ─────────────────────────────────────────────────────────────────────────────
# Extended node types (Sysmon events)
# ─────────────────────────────────────────────────────────────────────────────

class File:
    """Sysmon events 6, 7, 11, 15, 23."""
    def __init__(self, path: str, name: Optional[str] = None,
                 directory: Optional[str] = None, extension: Optional[str] = None,
                 file_type: str = "file"):
        self.path      = path       # merge key
        self.name      = name
        self.directory = directory
        self.extension = extension
        self.file_type = file_type  # "file" | "driver" | "dll" | "ads"

    def __repr__(self):
        return f"File({self.path})"


class RegistryKey:
    """Sysmon events 12, 13, 14."""
    def __init__(self, key_path: str,
                 value_name: Optional[str] = None,
                 value_data: Optional[str] = None):
        self.key_path   = key_path    # merge key
        self.value_name = value_name
        self.value_data = value_data

    def __repr__(self):
        return f"RegistryKey({self.key_path})"


class DnsQuery:
    """Sysmon event 22."""
    def __init__(self, query_name: str, query_results: Optional[str] = None):
        self.query_name    = query_name    # merge key
        self.query_results = query_results

    def __repr__(self):
        return f"DnsQuery({self.query_name})"


class Pipe:
    """Sysmon events 17, 18."""
    def __init__(self, pipe_name: str):
        self.pipe_name = pipe_name    # merge key

    def __repr__(self):
        return f"Pipe({self.pipe_name})"


class WmiSubscription:
    """Sysmon events 19, 20, 21."""
    def __init__(self, subscription_name: str,
                 event_namespace: Optional[str] = None,
                 filter_name: Optional[str]     = None):
        self.subscription_name = subscription_name    # merge key
        self.event_namespace   = event_namespace
        self.filter_name       = filter_name

    def __repr__(self):
        return f"WmiSubscription({self.subscription_name})"


# ─────────────────────────────────────────────────────────────────────────────
# RawLog — kept for backward compatibility
# ─────────────────────────────────────────────────────────────────────────────

class RawLog:
    """Legacy wrapper. New code should use sysmon_parser.parse_event()."""
    def __init__(self, timestamp, user, device, network_conn, process):
        self.timestamp    = timestamp
        self.user         = user
        self.device       = device
        self.network_conn = network_conn
        self.process      = process

    def __repr__(self):
        return f"RawLog(ts={self.timestamp}, user={self.user}, device={self.device})"

    @staticmethod
    def from_json(log_dict: Dict[str, Any]) -> 'RawLog':
        try:
            user_str = log_dict.get("data.win.eventdata.user", "UNKNOWN\\unknown")
            if "\\" in user_str:
                domain, username = user_str.split("\\", 1)
            else:
                domain, username = "UNKNOWN", user_str or "unknown"

            user = User(username=username, domain=domain)

            device = Device(
                agent_id  = log_dict.get("agent.id"),
                agent_name= log_dict.get("agent.name"),
                agent_ip  = log_dict.get("agent.ip"),
            )

            network_conn = NetworkConnection(
                source_ip       = log_dict.get("source.ip"),
                destination_ip  = log_dict.get("destination.ip"),
                source_port     = int(log_dict.get("source.port")      or 0),
                destination_port= int(log_dict.get("destination.port") or 0),
                transport       = log_dict.get("network.transport", "tcp"),
            )

            process = Process(
                process_name = log_dict.get("process.name"),
                process_pid  = int(log_dict.get("process.pid") or 0),
            )

            return RawLog(
                timestamp    = log_dict.get("@timestamp"),
                user         = user,
                device       = device,
                network_conn = network_conn,
                process      = process,
            )
        except Exception as e:
            print(f"❌ RawLog.from_json error: {e}")
            return None
