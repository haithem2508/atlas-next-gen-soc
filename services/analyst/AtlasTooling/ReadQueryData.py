from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field
from .llm_tools.database_query import (
    # Original queries
    get_users_on_device,
    get_active_devices,
    get_device_details,
    get_user_devices,
    get_user_activity,
    get_privileged_users,
    get_suspicious_processes,
    get_process_chain,
    get_powershell_activity,
    get_network_connections,
    get_connections_to_ip,
    get_suspicious_ports,
    get_files_by_user,
    get_suspicious_files,
    get_user_process_file_chain,
    detect_lateral_movement,
    get_threat_indicators,
    # Advanced queries
    get_device_full_snapshot,
    search_command_patterns,
    get_user_risk_profile,
    get_process_anomalies,
    get_network_threat_map,
    search_ioc_in_graph,
    get_high_risk_correlations,
)

# ─────────────────────────────────────────────────────────────────────────────
# DEVICE TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetUsersOnDeviceInput(BaseModel):
    device_name: str = Field(description="The device agent_name (e.g. 'G15', 'DESKTOP-ABC123'). Get from get_active_devices or get_device_details first.")

get_users_on_device_tool = StructuredTool.from_function(
    func=get_users_on_device,
    name="get_users_on_device",
    description=(
        "Get all users logged into a specific device by agent_name. "
        "Returns: username, domain, login since-date. "
        "Use when you need to identify WHO was on a suspicious device. "
        "Always follow up with get_user_risk_profile on suspicious usernames."
    ),
    args_schema=GetUsersOnDeviceInput,
)

class GetActiveDevicesInput(BaseModel):
    days: int = Field(description="Look-back window in days (e.g. 7, 30). Use 7 for recent activity, 30 for broader coverage.")

get_active_devices_tool = StructuredTool.from_function(
    func=get_active_devices,
    name="get_active_devices",
    description=(
        "List all devices active in the last N days with user counts. "
        "Returns: device name, IP, user_count. "
        "Good starting point for network-wide visibility. "
        "Devices with high user_count may indicate shared/compromised systems. "
        "Follow up with get_device_full_snapshot on interesting devices."
    ),
    args_schema=GetActiveDevicesInput,
)

class GetDeviceDetailsInput(BaseModel):
    device_name: str = Field(description="The device agent_name to look up.")

get_device_details_tool = StructuredTool.from_function(
    func=get_device_details,
    name="get_device_details",
    description=(
        "Get full metadata for a device: IP address, agent ID, agent name. "
        "Use this to get the IP address of a named device before searching network connections. "
        "Always call this when you have a device name and need its IP for network analysis."
    ),
    args_schema=GetDeviceDetailsInput,
)

class GetDeviceFullSnapshotInput(BaseModel):
    device_name: str = Field(description="The device agent_name (e.g. 'G15', 'DESKTOP-XYZ'). Required.")

get_device_full_snapshot_tool = StructuredTool.from_function(
    func=get_device_full_snapshot,
    name="get_device_full_snapshot",
    description=(
        "Complete 360° investigation snapshot of a device in one call. "
        "Returns: ALL users, ALL processes with parent chains, ALL files accessed, "
        "ALL network connections — with automatic suspicious-item flagging (⚠). "
        "This is your primary deep-dive tool for a specific device. "
        "Use this immediately when a device is flagged as suspicious by any other tool. "
        "Always check flagged processes and non-standard port connections in the output."
    ),
    args_schema=GetDeviceFullSnapshotInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# USER TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetUserDevicesInput(BaseModel):
    username: str = Field(description="Username or partial full_name to search (e.g. 'driss', 'john.doe', 'AUTORITE NT\\\\Système').")

get_user_devices_tool = StructuredTool.from_function(
    func=get_user_devices,
    name="get_user_devices",
    description=(
        "Get all devices a user is logged into, with timestamps. "
        "Returns: device name, IP, since-date. "
        "If a user appears on 2+ devices, that is a lateral movement indicator — "
        "always follow up with detect_lateral_movement and get_user_risk_profile."
    ),
    args_schema=GetUserDevicesInput,
)

class GetUserActivityInput(BaseModel):
    username: str = Field(description="Username or partial full_name to search.")
    days: int = Field(description="Look-back window in days (e.g. 7 for recent, 30 for historical).")

get_user_activity_tool = StructuredTool.from_function(
    func=get_user_activity,
    name="get_user_activity",
    description=(
        "Get a user's recent activity across devices for the last N days. "
        "Returns: device names they were active on, activity count. "
        "Use for timeline reconstruction during incident investigation. "
        "Follow up with get_user_process_file_chain for the full execution chain."
    ),
    args_schema=GetUserActivityInput,
)

class GetPrivilegedUsersInput(BaseModel):
    devices: list[str] | None = Field(default=None, description="Optional — confine results to these device agent_names (pass the analyst's active investigation scope when one is set).")
    os: str | None = Field(default=None, description="Optional — confine results to devices running this OS.")

get_privileged_users_tool = StructuredTool.from_function(
    func=get_privileged_users,
    name="get_privileged_users",
    description=(
        "Get all SYSTEM, Administrator, and AUTORITE NT accounts with their device counts. "
        "Returns: account name, domain, device_count. "
        "High device_count for privileged accounts is a critical indicator of compromise. "
        "Always check privileged users early in every investigation. "
        "When an active investigation scope is set, pass its devices/os to stay within it."
    ),
    args_schema=GetPrivilegedUsersInput,
)

class GetUserRiskProfileInput(BaseModel):
    username: str = Field(description="Username or partial full_name to profile.")

get_user_risk_profile_tool = StructuredTool.from_function(
    func=get_user_risk_profile,
    name="get_user_risk_profile",
    description=(
        "Compute a multi-signal risk profile for a user: CRITICAL/HIGH/MEDIUM/LOW score. "
        "Aggregates: device count (lateral movement), LOLBin executions, suspicious file access. "
        "Returns risk level, score, devices, process names, suspicious files. "
        "Call this on every user identified in a suspicious context. "
        "CRITICAL or HIGH scores require immediate follow-up with get_user_process_file_chain."
    ),
    args_schema=GetUserRiskProfileInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# PROCESS TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetSuspiciousProcessesInput(BaseModel):
    limit: int = Field(default=20, description="Max results to return (default 20). Raise only for broad sweeps — fetch what you need, not more.")
    devices: list[str] | None = Field(default=None, description="Optional — confine results to these device agent_names (pass the analyst's active investigation scope when one is set).")
    os: str | None = Field(default=None, description="Optional — confine results to devices running this OS.")

get_suspicious_processes_tool = StructuredTool.from_function(
    func=get_suspicious_processes,
    name="get_suspicious_processes",
    description=(
        "Get all LOLBin/suspicious processes in the graph: powershell.exe, cmd.exe, wmic.exe, "
        "certutil.exe, mshta.exe, rundll32.exe, bitsadmin.exe, cscript.exe, regsvcs.exe, secedit.exe. "
        "Returns: PID, process name, parent process, full command line. "
        "ALWAYS call this when asked about processes, endpoint activity, or suspicious execution. "
        "When an active investigation scope is set, pass its devices/os to stay within it. "
        "Follow up with get_process_anomalies for malicious-argument detection."
    ),
    args_schema=GetSuspiciousProcessesInput,
)

class GetProcessChainInput(BaseModel):
    process_name: str = Field(description="Exact process name to trace children of (e.g. 'powershell.exe', 'cmd.exe', 'explorer.exe').")

get_process_chain_tool = StructuredTool.from_function(
    func=get_process_chain,
    name="get_process_chain",
    description=(
        "Get all child processes spawned by a given parent process name (SPAWNS relationship). "
        "Returns: parent → child, child PID, command line. "
        "Critical for attack chain reconstruction. "
        "If you see Office apps or browsers spawning PowerShell/cmd — that is malicious. "
        "Use after get_suspicious_processes to trace how an attack propagated."
    ),
    args_schema=GetProcessChainInput,
)

class GetPowershellActivityInput(BaseModel):
    limit: int = Field(default=15, description="Max PowerShell executions to return (default 15).")

get_powershell_activity_tool = StructuredTool.from_function(
    func=get_powershell_activity,
    name="get_powershell_activity",
    description=(
        "Get all PowerShell executions with full command lines — auto-flags dangerous patterns. "
        "Returns: PID, command line, parent process. Flags: ENCODED, IEX, DOWNLOAD, BYPASS, HIDDEN. "
        "ALWAYS call this when asked about processes, PowerShell, endpoint activity, or execution. "
        "Any flagged result is an immediate IOC — cross-reference with seek_knowledge."
    ),
    args_schema=GetPowershellActivityInput,
)

class GetProcessAnomaliesInput(BaseModel):
    pass  # No args — scans all processes for malicious argument patterns

get_process_anomalies_tool = StructuredTool.from_function(
    func=get_process_anomalies,
    name="get_process_anomalies",
    description=(
        "Deep scan for processes with confirmed-malicious argument signatures: "
        "PowerShell -enc/-bypass/-hidden, certutil urlcache, wmic process call create, "
        "mshta.exe, bitsadmin transfer, rundll32+javascript, secedit.exe. "
        "Returns processes with full command lines and flags. "
        "ALWAYS call this when asked about processes or suspicious endpoint activity. "
        "Call seek_knowledge on every finding."
    ),
    args_schema=GetProcessAnomaliesInput,
)

class SearchCommandPatternsInput(BaseModel):
    pattern: str = Field(description=(
        "Keyword or substring to search in ALL process command lines. "
        "Examples: 'encodedcommand', 'downloadstring', '192.0.2.', 'temp\\\\', "
        "'bypass', 'secedit', '/export', 'invoke', 'mimikatz', 'procdump'. "
        "Use specific terms — searches case-insensitively."
    ))

search_command_patterns_tool = StructuredTool.from_function(
    func=search_command_patterns,
    name="search_command_patterns",
    description=(
        "Full-text keyword search across ALL process command lines in the graph. "
        "Returns matching processes with full command lines and parent process names. "
        "Use to hunt for specific techniques: encoded payloads, download cradles, "
        "C2 URLs, credential dumping commands, persistence mechanisms. "
        "More targeted than get_suspicious_processes — use when you have a specific IOC or TTP."
    ),
    args_schema=SearchCommandPatternsInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# NETWORK TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetNetworkConnectionsInput(BaseModel):
    limit: int = Field(default=30, description="Max connections to return (default 30). Raise only for a full inventory sweep.")

get_network_connections_tool = StructuredTool.from_function(
    func=get_network_connections,
    name="get_network_connections",
    description=(
        "Get ALL network connections: source_ip:port → destination_ip:port, protocol, frequency. "
        "Auto-flags non-standard destination ports. Ordered by connection frequency (most active first). "
        "ALWAYS call this when asked about network connections, traffic, or communication. "
        "Follow with get_network_threat_map for anomaly focus, get_connections_to_ip for specific IPs."
    ),
    args_schema=GetNetworkConnectionsInput,
)

class GetConnectionsToIpInput(BaseModel):
    ip: str = Field(description="Exact IP address to search (e.g. '192.0.2.1', '198.51.100.5'). Both source and destination are checked.")

get_connections_to_ip_tool = StructuredTool.from_function(
    func=get_connections_to_ip,
    name="get_connections_to_ip",
    description=(
        "Get all connections to/from a specific IP address, and WHICH PROCESS made each one. "
        "Returns: source:port → destination:port, protocol, process name and PID, device. "
        "Use to answer which process or machine contacted an address. "
        "Use when you have a specific suspicious IP from threat intel or scanning. "
        "Also call seek_knowledge with the IP to check threat intel databases."
    ),
    args_schema=GetConnectionsToIpInput,
)

class GetSuspiciousPortsInput(BaseModel):
    pass

get_suspicious_ports_tool = StructuredTool.from_function(
    func=get_suspicious_ports,
    name="get_suspicious_ports",
    description=(
        "Get connections to non-standard destination ports (excludes common services). "
        "Returns: destination IP:port, connection count. "
        "High-count connections to odd ports = likely C2 beaconing. "
        "Use get_network_threat_map for the full picture with source IPs."
    ),
    args_schema=GetSuspiciousPortsInput,
)

class GetNetworkThreatMapInput(BaseModel):
    devices: list[str] | None = Field(default=None, description="Optional — confine results to connections sourced from these device agent_names (pass the analyst's active investigation scope when one is set).")
    os: str | None = Field(default=None, description="Optional — confine results to devices running this OS.")

get_network_threat_map_tool = StructuredTool.from_function(
    func=get_network_threat_map,
    name="get_network_threat_map",
    description=(
        "Map ALL connections to non-standard ports: src_ip → dst_ip:port, protocol, count. "
        "Ordered by frequency — repeated connections to same IP:port = C2 beaconing. "
        "ALWAYS call this when asked about network activity, connections, or suspicious traffic. "
        "When an active investigation scope is set, pass its devices/os to stay within it. "
        "Use get_connections_to_ip and seek_knowledge on high-frequency destinations."
    ),
    args_schema=GetNetworkThreatMapInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# FILE TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetFilesByUserInput(BaseModel):
    username: str = Field(description="Username or partial full_name to search for file access.")

get_files_by_user_tool = StructuredTool.from_function(
    func=get_files_by_user,
    name="get_files_by_user",
    description=(
        "Get files created, executed or loaded by processes on the devices a user uses. "
        "Attribution is per device: on a shared machine, confirm which user acted. "
        "Returns: filename, extension, path. "
        "Look for: scripts (.ps1, .vbs, .bat), executables in TEMP, "
        "files in AppData\\Roaming. These are artifact/dropper indicators."
    ),
    args_schema=GetFilesByUserInput,
)

class GetSuspiciousFilesInput(BaseModel):
    pass

get_suspicious_files_tool = StructuredTool.from_function(
    func=get_suspicious_files,
    name="get_suspicious_files",
    description=(
        "Find files with dangerous extensions (ps1, vbs, bat, cmd, exe, dll, scr) "
        "or files stored in Temp directories. "
        "Returns: filename, path. "
        "These represent malware droppers, scripts, or staging artifacts. "
        "Always cross-reference filenames with seek_knowledge."
    ),
    args_schema=GetSuspiciousFilesInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# CORRELATION & THREAT HUNTING TOOLS
# ─────────────────────────────────────────────────────────────────────────────

class GetUserProcessFileChainInput(BaseModel):
    username: str = Field(description="Username or partial full_name to build the full attack chain for.")

get_user_process_file_chain_tool = StructuredTool.from_function(
    func=get_user_process_file_chain,
    name="get_user_process_file_chain",
    description=(
        "Build the complete attack chain: User → Device → Process → File. "
        "Returns: user, device, process, file — all correlated in one query. "
        "This is the primary tool for full incident reconstruction. "
        "Call this for any user flagged as HIGH/CRITICAL risk. "
        "Processes and files are attributed through the device the user uses, not to the user directly."
    ),
    args_schema=GetUserProcessFileChainInput,
)

class DetectLateralMovementInput(BaseModel):
    days: int = Field(default=7, description="Look-back window in days (default 7, use 14-30 for broader analysis).")
    devices: list[str] | None = Field(default=None, description="Optional — confine results to these device agent_names (pass the analyst's active investigation scope when one is set).")
    os: str | None = Field(default=None, description="Optional — confine results to devices running this OS.")

detect_lateral_movement_tool = StructuredTool.from_function(
    func=detect_lateral_movement,
    name="detect_lateral_movement",
    description=(
        "Detect lateral movement: users active on 2+ devices in the same timeframe. "
        "Returns: username, domain, device_count — ordered by spread. "
        "Users on 3+ devices in 7 days is a critical indicator. "
        "When an active investigation scope is set, pass its devices/os to stay within it. "
        "Always follow up with get_user_risk_profile and get_user_process_file_chain "
        "for every user with device_count > 1."
    ),
    args_schema=DetectLateralMovementInput,
)

class GetThreatIndicatorsInput(BaseModel):
    timeframe_hours: int = Field(default=24, description="Look-back in hours (default 24, use 72 for wider scope).")
    devices: list[str] | None = Field(default=None, description="Optional — confine results to these device agent_names (pass the analyst's active investigation scope when one is set).")
    os: str | None = Field(default=None, description="Optional — confine results to devices running this OS.")

get_threat_indicators_tool = StructuredTool.from_function(
    func=get_threat_indicators,
    name="get_threat_indicators",
    description=(
        "Consolidated threat dashboard: suspicious processes, privileged account activity, "
        "anomalous ports, and lateral movement candidates — all in one call. "
        "ALWAYS call this first at the start of every investigation to get situational awareness. "
        "When an active investigation scope is set, pass its devices/os to stay within it. "
        "Each section of the output should drive follow-up tool calls."
    ),
    args_schema=GetThreatIndicatorsInput,
)

class SearchIocInGraphInput(BaseModel):
    ioc_value: str = Field(description=(
        "The IOC to search across all graph entities. Can be: "
        "IP address (e.g. '198.51.100.5'), filename fragment (e.g. 'payload'), "
        "URL fragment (e.g. 'pastebin'), username, process name fragment, "
        "path keyword (e.g. 'AppData'), or any suspicious string."
    ))

search_ioc_in_graph_tool = StructuredTool.from_function(
    func=search_ioc_in_graph,
    name="search_ioc_in_graph",
    description=(
        "Search for any IOC value across ALL graph entities: network connections, files, "
        "processes, and users — in a single call. "
        "Returns every entity in the graph that references the IOC. "
        "Use this when you have a specific IOC from threat intel, scanning, or KB results. "
        "Essential for validating whether an external IOC exists in your environment."
    ),
    args_schema=SearchIocInGraphInput,
)

class GetHighRiskCorrelationsInput(BaseModel):
    pass  # No args — correlates all users+LOLBins+network

get_high_risk_correlations_tool = StructuredTool.from_function(
    func=get_high_risk_correlations,
    name="get_high_risk_correlations",
    description=(
        "Correlate users with LOLBin process activity AND anomalous outbound network in one call. "
        "Returns: users + their LOLBin list + anomalous network destinations + IP overlap. "
        "IP overlap between LOLBin device and anomalous traffic = confirmed active compromise. "
        "ALWAYS call this when asked about users + network together, or full security posture."
    ),
    args_schema=GetHighRiskCorrelationsInput,
)

# ─────────────────────────────────────────────────────────────────────────────
# TOOLS REGISTRY
# ─────────────────────────────────────────────────────────────────────────────

ALL_TOOLS = [
    # Device tools
    get_users_on_device_tool,
    get_active_devices_tool,
    get_device_details_tool,
    get_device_full_snapshot_tool,
    # User tools
    get_user_devices_tool,
    get_user_activity_tool,
    get_privileged_users_tool,
    get_user_risk_profile_tool,
    # Process tools
    get_suspicious_processes_tool,
    get_process_chain_tool,
    get_powershell_activity_tool,
    get_process_anomalies_tool,
    search_command_patterns_tool,
    # Network tools
    get_network_connections_tool,
    get_connections_to_ip_tool,
    get_suspicious_ports_tool,
    get_network_threat_map_tool,
    # File tools
    get_files_by_user_tool,
    get_suspicious_files_tool,
    # Correlation & Threat Detection
    get_user_process_file_chain_tool,
    detect_lateral_movement_tool,
    get_threat_indicators_tool,
    search_ioc_in_graph_tool,
    get_high_risk_correlations_tool,
]

TOOLS_MAP = {tool.name: tool for tool in ALL_TOOLS}
