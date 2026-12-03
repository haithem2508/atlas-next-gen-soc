from langchain_neo4j import Neo4jGraph
from .proprteies.Graph_parameters import GRAPH_PARMATERS
import json
from typing import List, Dict

GRAPH_DATABASE = Neo4jGraph(
    url=GRAPH_PARMATERS.url,
    username=GRAPH_PARMATERS.username,
    password=GRAPH_PARMATERS.password,
    enhanced_schema=False
)


def _scope_filter(devices: list[str] | None, os: str | None, alias: str = "d") -> str:
    """Build an optional ' AND ...' Cypher fragment that confines a broad-sweep
    query to specific devices/OS — lets the agent mirror the analyst's active
    graph-filter view instead of always sweeping the whole graph."""
    clauses = []
    if devices:
        names = ", ".join("'{}'".format(d.replace("'", "")) for d in devices)
        clauses.append(f"{alias}.agent_name IN [{names}]")
    if os:
        clauses.append("{}.os = '{}'".format(alias, os.replace("'", "")))
    return (" AND " + " AND ".join(clauses)) if clauses else ""

# ─────────────────────────────────────────────────────────────────────────────
# DEVICE QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_users_on_device(device_name: str) -> str:
    """Get all users logged into a specific device."""
    try:
        query = f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE d.agent_name = '{device_name}'
        RETURN u.full_name as user, u.domain as domain, r.since as since_date
        ORDER BY r.since DESC
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No users found on device '{device_name}'."
        return "\n".join([f"  {r['user']} ({r['domain']}) - since {r['since_date']}" for r in data])
    except Exception as e:
        return f"Error querying device users: {str(e)}"

def get_active_devices(days: int) -> str:
    """Get all devices active in the last N days."""
    try:
        query = f"""
        MATCH (d:DEVICE)<-[r:USES]-(u:USER)
        WHERE datetime(r.since) >= datetime() - duration({{days: {days}}})
        RETURN DISTINCT d.agent_name as device, d.agent_ip as ip, COUNT(u) as user_count
        ORDER BY user_count DESC
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No active devices in the last {days} days."
        return "\n".join([f"  {r['device']} ({r['ip']}) - {r['user_count']} users" for r in data])
    except Exception as e:
        return f"Error querying active devices: {str(e)}"

def get_device_details(device_name: str) -> str:
    """Get full details about a device."""
    try:
        query = f"""
        MATCH (d:DEVICE)
        WHERE d.agent_name = '{device_name}'
        RETURN d.agent_id as agent_id, d.agent_ip as ip, d.agent_name as name, d.name as device_name
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"Device '{device_name}' not found."
        r = data[0]
        return f"Device: {r['name']}\n  ID: {r['agent_id']}\n  IP: {r['ip']}"
    except Exception as e:
        return f"Error querying device details: {str(e)}"

# ─────────────────────────────────────────────────────────────────────────────
# USER QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_user_devices(username: str) -> str:
    """Get all devices a user is logged into."""
    try:
        query = f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}'
        RETURN u.full_name as user, d.agent_name as device, d.agent_ip as ip, r.since as since_date
        ORDER BY d.agent_name
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"User '{username}' not found or has no devices."
        return "\n".join([f"  {r['device']} ({r['ip']}) - since {r['since_date']}" for r in data])
    except Exception as e:
        return f"Error querying user devices: {str(e)}"

def get_user_activity(username: str, days: int) -> str:
    """Get user activity in the last N days (processes, files, network)."""
    try:
        query = f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE (u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}')
        AND datetime(r.since) >= datetime() - duration({{days: {days}}})
        RETURN u.full_name as user, d.agent_name as device, COUNT(DISTINCT r) as activity_count
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No activity found for user '{username}' in the last {days} days."
        return "\n".join([f"  {r['user']} on {r['device']}" for r in data])
    except Exception as e:
        return f"Error querying user activity: {str(e)}"

def get_privileged_users(devices: list[str] | None = None, os: str | None = None) -> str:
    """Get users with potential privilege escalation (SYSTEM, Administrator).
    Pass `devices`/`os` to confine results to the analyst's active graph scope."""
    try:
        query = f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE (u.full_name CONTAINS 'SYSTEM' OR u.full_name CONTAINS 'Administrator' OR u.full_name CONTAINS 'AUTORITE NT'){_scope_filter(devices, os)}
        RETURN DISTINCT u.full_name as user, u.domain as domain, COUNT(DISTINCT d) as device_count
        ORDER BY device_count DESC
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No privileged users found."
        return "\n".join([f"  {r['user']} ({r['domain']}) - on {r['device_count']} devices" for r in data])
    except Exception as e:
        return f"Error querying privileged users: {str(e)}"

# ─────────────────────────────────────────────────────────────────────────────
# PROCESS QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_suspicious_processes(limit: int = 20, devices: list[str] | None = None, os: str | None = None) -> str:
    """Get processes matching known suspicious patterns (LOLBins, PowerShell, etc).
    Pass `devices`/`os` to confine results to the analyst's active graph scope."""
    try:
        scope = _scope_filter(devices, os)
        device_join = "MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)" if scope else "MATCH (p:PROCESS)"
        query = f"""
        {device_join}
        WHERE (p.process_name IN ['powershell.exe', 'cmd.exe', 'SecEdit.exe', 'wmic.exe',
                                  'rundll32.exe', 'regsvcs.exe', 'certutil.exe', 'mshta.exe',
                                  'cscript.exe', 'wscript.exe', 'bitsadmin.exe', 'regsvr32.exe']
        OR p.command_line CONTAINS 'secedit' OR p.command_line CONTAINS '/export'){scope}
        RETURN DISTINCT p.process_name as process, p.process_pid as pid,
               p.command_line as command, p.parent_name as parent
        ORDER BY p.process_pid DESC
        LIMIT {limit}
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No suspicious processes found."
        results = [f"SUSPICIOUS PROCESSES ({len(data)} found):"]
        for r in data:
            results.append(f"  [{r['pid']}] {r['process']} ← parent: {r.get('parent','?')}")
            if r.get('command'):
                results.append(f"       CMD: {r['command'][:120]}")
        return "\n".join(results)
    except Exception as e:
        return f"Error querying suspicious processes: {str(e)}"

def get_process_chain(process_name: str) -> str:
    """Get parent-child process relationships."""
    try:
        query = f"""
        MATCH (parent:PROCESS)-[r:SPAWNS]->(child:PROCESS)
        WHERE parent.process_name = '{process_name}'
        RETURN parent.process_name as parent, child.process_name as child, child.process_pid as child_pid, child.command_line as command
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No child processes spawned by '{process_name}'."
        return "\n".join([f"  {r['parent']} → {r['child']} (PID: {r['child_pid']})" for r in data])
    except Exception as e:
        return f"Error querying process chain: {str(e)}"

def get_powershell_activity(limit: int = 15) -> str:
    """Get all PowerShell execution and commands."""
    try:
        query = f"""
        MATCH (p:PROCESS)
        WHERE p.process_name = 'powershell.exe'
        RETURN p.process_pid as pid, p.process_name as process,
               p.command_line as command, p.parent_name as parent
        ORDER BY pid DESC
        LIMIT {limit}
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No PowerShell activity found."
        results = [f"POWERSHELL EXECUTIONS ({len(data)} found):"]
        for r in data:
            flags = []
            cmd = (r.get('command') or '').lower()
            if '-enc' in cmd or 'encodedcommand' in cmd: flags.append('ENCODED')
            if 'iex' in cmd or 'invoke-expression' in cmd: flags.append('IEX')
            if 'downloadstring' in cmd or 'downloadfile' in cmd: flags.append('DOWNLOAD')
            if 'bypass' in cmd: flags.append('BYPASS')
            if '-windowstyle hidden' in cmd: flags.append('HIDDEN')
            flag_str = ' ⚠ ' + '+'.join(flags) if flags else ''
            results.append(f"  PID {r['pid']} ← {r.get('parent','?')}{flag_str}")
            results.append(f"       CMD: {(r.get('command') or '')[:150]}")
        return "\n".join(results)
    except Exception as e:
        return f"Error querying PowerShell activity: {str(e)}"

# ─────────────────────────────────────────────────────────────────────────────
# NETWORK QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_network_connections(limit: int = 30) -> str:
    """Get all network connections with source, destination, port, and protocol."""
    try:
        query = f"""
        MATCH (nc:NETWORK_CONNECTION)
        RETURN nc.source_ip as source, nc.source_port as src_port,
               nc.destination_ip as destination, nc.destination_port as dst_port,
               nc.transport as protocol, COUNT(*) as conn_count
        ORDER BY conn_count DESC
        LIMIT {limit}
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No network connections found in the graph."
        std_ports = {80, 443, 22, 53, 3389, 8080, 8443, 3306, 5432, 25, 110, 143, 389, 445, 123}
        results = [f"NETWORK CONNECTIONS ({len(data)} entries, ordered by frequency):"]
        for r in data:
            dst_port = r.get('dst_port')
            flag = " ⚠ NON-STANDARD" if dst_port not in std_ports else ""
            results.append(
                f"  {r.get('source','?')}:{r.get('src_port','?')} → "
                f"{r.get('destination','?')}:{dst_port} ({r.get('protocol','?')}) "
                f"x{r.get('conn_count',1)}{flag}"
            )
        return "\n".join(results)
    except Exception as e:
        return f"Error querying network connections: {str(e)}"

def get_connections_to_ip(ip: str) -> str:
    """Get all connections to/from a specific IP, with the owning process and device."""
    try:
        query = """
        MATCH (nc:NETWORK_CONNECTION)
        WHERE nc.source_ip = $ip OR nc.destination_ip = $ip
        OPTIONAL MATCH (p:PROCESS)-[:CONNECT|INITIATES]->(nc)
        OPTIONAL MATCH (d:DEVICE)-[:CONNECT|HAS_CONNECTION]->(nc)
        RETURN DISTINCT nc.source_ip as source, nc.source_port as src_port,
               nc.destination_ip as destination, nc.destination_port as port,
               nc.transport as protocol, p.process_name as process,
               p.process_pid as pid, d.agent_name as device
        ORDER BY destination, port
        LIMIT 50
        """
        data = GRAPH_DATABASE.query(query, params={"ip": ip})
        if not data:
            return f"No connections found for IP '{ip}'."
        lines = []
        for r in data:
            owner = f"{r['process']} (PID {r['pid']})" if r['process'] else "not recorded"
            lines.append(
                f"  {r['source']}:{r['src_port']} → {r['destination']}:{r['port']} ({r['protocol']})"
                f" | process: {owner} | device: {r['device'] or 'not recorded'}"
            )
        return "\n".join(lines)
    except Exception as e:
        return f"Error querying IP connections: {str(e)}"

def get_suspicious_ports() -> str:
    """Get connections to unusual ports (not 80, 443, 22, etc)."""
    try:
        query = """
        MATCH (nc:NETWORK_CONNECTION)
        WHERE NOT nc.destination_port IN [80, 443, 22, 23, 25, 53, 123, 161, 389, 445, 3306, 3389, 5432, 5984, 6379, 8080, 8443]
        RETURN DISTINCT nc.destination_ip as ip, nc.destination_port as port, COUNT(*) as connection_count
        ORDER BY connection_count DESC
        LIMIT 15
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No unusual port connections found."
        return "\n".join([f"  {r['ip']}:{r['port']} - {r['connection_count']} connections" for r in data])
    except Exception as e:
        return f"Error querying suspicious ports: {str(e)}"

# ─────────────────────────────────────────────────────────────────────────────
# FILE QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_files_by_user(username: str) -> str:
    """Get files accessed/created by a specific user."""
    try:
        query = f"""
        MATCH (u:USER)-[:USES]->(:DEVICE)-[:SPAWNS]->(:PROCESS)-[:CREATED_FILE|EXECUTED|LOADED_DLL]->(f:FILE)
        WHERE u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}'
        RETURN DISTINCT f.name as filename, f.path as path, f.extension as ext
        LIMIT 20
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No files found for user '{username}'."
        return "\n".join([f"  {r['filename']} ({r['ext']}) - {r['path']}" for r in data])
    except Exception as e:
        return f"Error querying user files: {str(e)}"

def get_suspicious_files() -> str:
    """Get potentially suspicious files (scripts, executables in temp, etc)."""
    try:
        query = """
        MATCH (f:FILE)
        WHERE f.extension IN ['ps1', 'vbs', 'bat', 'cmd', 'exe', 'dll', 'scr']
        OR f.path CONTAINS 'Temp' OR f.path CONTAINS 'temp' OR f.path CONTAINS 'SystemTemp'
        RETURN f.name as filename, f.path as path, f.extension as ext
        LIMIT 25
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return "No suspicious files found."
        return "\n".join([f"  {r['filename']} - {r['path']}" for r in data])
    except Exception as e:
        return f"Error querying suspicious files: {str(e)}"

# ─────────────────────────────────────────────────────────────────────────────
# CORRELATION QUERIES (Advanced)
# ─────────────────────────────────────────────────────────────────────────────

def get_user_process_file_chain(username: str) -> str:
    """Get complete chain: User → Device → Process → File."""
    try:
        query = f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)-[:SPAWNS]->(p:PROCESS)-[:CREATED_FILE|EXECUTED|LOADED_DLL]->(f:FILE)
        WHERE u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}'
        RETURN DISTINCT u.full_name as user, d.agent_name as device, p.process_name as process, f.name as file
        LIMIT 15
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No process-file chain found for user '{username}'."
        return "\n".join([f"  {r['user']} → {r['device']} → {r['process']} → {r['file']}" for r in data])
    except Exception as e:
        return f"Error querying activity chain: {str(e)}"

def detect_lateral_movement(days: int = 7, devices: list[str] | None = None, os: str | None = None) -> str:
    """Detect potential lateral movement (same user on multiple devices).
    Pass `devices`/`os` to confine results to the analyst's active graph scope."""
    try:
        query = f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE datetime(r.since) >= datetime() - duration({{days: {days}}}){_scope_filter(devices, os)}
        WITH u, COUNT(DISTINCT d) as device_count
        WHERE device_count > 1
        RETURN u.full_name as user, u.domain as domain, device_count
        ORDER BY device_count DESC
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No lateral movement detected in the last {days} days."
        return "\n".join([f"  {r['user']} ({r['domain']}) - on {r['device_count']} devices" for r in data])
    except Exception as e:
        return f"Error detecting lateral movement: {str(e)}"

def get_threat_indicators(timeframe_hours: int = 24, devices: list[str] | None = None, os: str | None = None) -> str:
    """Get consolidated threat indicators across processes, users, and network.
    Pass `devices`/`os` to confine results to the analyst's active graph scope."""
    try:
        results = ["=== THREAT INDICATORS SUMMARY ==="]
        scope = _scope_filter(devices, os)
        proc_join = "MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)" if scope else "MATCH (p:PROCESS)"

        # Suspicious processes with execution counts
        proc_data = GRAPH_DATABASE.query(f"""
        {proc_join}
        WHERE (p.process_name IN ['powershell.exe', 'cmd.exe', 'SecEdit.exe', 'wmic.exe',
                                  'certutil.exe', 'mshta.exe', 'regsvcs.exe', 'cscript.exe',
                                  'wscript.exe', 'bitsadmin.exe', 'rundll32.exe']
        OR p.command_line CONTAINS 'secedit' OR p.command_line CONTAINS 'privilege'
        OR p.command_line CONTAINS '/export' OR p.command_line CONTAINS '-enc'
        OR p.command_line CONTAINS 'downloadstring' OR p.command_line CONTAINS 'iex'){scope}
        RETURN DISTINCT p.process_name as process, COUNT(*) as count
        ORDER BY count DESC
        """)
        if proc_data:
            results.append("\n[SUSPICIOUS PROCESSES]")
            for r in proc_data:
                results.append(f"  {r['process']} — {r['count']} execution(s)")

        # Privileged account activity
        priv_data = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE (u.full_name CONTAINS 'SYSTEM' OR u.full_name CONTAINS 'Administrator'
        OR u.full_name CONTAINS 'AUTORITE NT' OR u.full_name CONTAINS 'NT AUTHORITY'){scope}
        RETURN DISTINCT u.full_name as user, COUNT(DISTINCT d) as device_count
        ORDER BY device_count DESC
        """)
        if priv_data:
            results.append("\n[PRIVILEGED ACCOUNT ACTIVITY]")
            for r in priv_data:
                results.append(f"  {r['user']} — active on {r['device_count']} device(s)")

        # Anomalous ports — joined through DEVICE.agent_ip when scoped, since
        # NETWORK_CONNECTION nodes carry no direct device relationship.
        if scope:
            net_data = GRAPH_DATABASE.query(f"""
            MATCH (d:DEVICE)
            WHERE true{scope}
            WITH collect(d.agent_ip) as ips
            MATCH (nc:NETWORK_CONNECTION)
            WHERE nc.source_ip IN ips AND NOT nc.destination_port IN
                  [80, 443, 22, 53, 3389, 8080, 8443, 3306, 5432, 25, 110, 143, 389, 445, 123, 161]
            RETURN DISTINCT nc.destination_ip as ip, nc.destination_port as port,
                   COUNT(*) as connection_count
            ORDER BY connection_count DESC LIMIT 10
            """)
        else:
            net_data = GRAPH_DATABASE.query("""
            MATCH (nc:NETWORK_CONNECTION)
            WHERE NOT nc.destination_port IN [80, 443, 22, 53, 3389, 8080, 8443,
                                               3306, 5432, 25, 110, 143, 389, 445, 123, 161]
            RETURN DISTINCT nc.destination_ip as ip, nc.destination_port as port,
                   COUNT(*) as connection_count
            ORDER BY connection_count DESC LIMIT 10
            """)
        if net_data:
            results.append("\n[ANOMALOUS NETWORK PORTS]")
            for r in net_data:
                results.append(f"  {r['ip']}:{r['port']} — {r['connection_count']} connection(s)")

        # Lateral movement candidates
        lat_data = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE true{scope}
        WITH u, COUNT(DISTINCT d) as dev_count
        WHERE dev_count > 1
        RETURN u.full_name as user, dev_count
        ORDER BY dev_count DESC LIMIT 5
        """)
        if lat_data:
            results.append("\n[LATERAL MOVEMENT CANDIDATES]")
            for r in lat_data:
                results.append(f"  {r['user']} — active on {r['dev_count']} devices")

        if len(results) == 1:
            return "No active threat indicators found in the database."
        return "\n".join(results)
    except Exception as e:
        return f"Error querying threat indicators: {str(e)}"


# ─────────────────────────────────────────────────────────────────────────────
# ADVANCED CORRELATION & ANOMALY DETECTION QUERIES
# ─────────────────────────────────────────────────────────────────────────────

def get_device_full_snapshot(device_name: str) -> str:
    """360° snapshot of a device: users, processes (with parent chains), files, network."""
    try:
        output = [f"=== DEVICE SNAPSHOT: {device_name} ==="]

        # Users
        users = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[r:USES]->(d:DEVICE)
        WHERE d.agent_name = '{device_name}'
        RETURN u.full_name as user, u.username as username, u.domain as domain, r.since as since
        ORDER BY r.since DESC LIMIT 10
        """)
        output.append(f"\n[USERS] {len(users)} found")
        for r in (users or []):
            output.append(f"  • {r.get('user','?')} ({r.get('username','?')}@{r.get('domain','?')}) — since {r.get('since','?')}")

        # Processes with parent
        procs = GRAPH_DATABASE.query(f"""
        MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)
        WHERE d.agent_name = '{device_name}'
        RETURN DISTINCT p.process_name as process, p.process_pid as pid,
               p.command_line as cmd, p.parent_name as parent
        ORDER BY p.process_pid DESC LIMIT 20
        """)
        output.append(f"\n[PROCESSES] {len(procs)} found")
        suspicious_names = {'powershell.exe','cmd.exe','secedit.exe','wmic.exe','certutil.exe',
                            'mshta.exe','regsvcs.exe','cscript.exe','wscript.exe','rundll32.exe',
                            'bitsadmin.exe','regsvr32.exe'}
        for r in (procs or []):
            flag = " ⚠ SUSPICIOUS" if (r.get('process') or '').lower() in suspicious_names else ""
            cmd = (r.get('cmd') or '')[:90]
            output.append(f"  • [{r.get('pid','?')}] {r.get('process','?')} ← {r.get('parent','?')}{flag}")
            if cmd:
                output.append(f"       CMD: {cmd}")

        # Files accessed on this device
        files = GRAPH_DATABASE.query(f"""
        MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)-[:CREATED_FILE|EXECUTED|LOADED_DLL]->(f:FILE)
        WHERE d.agent_name = '{device_name}'
        RETURN DISTINCT f.name as filename, f.path as path, f.extension as ext,
               p.process_name as process
        LIMIT 15
        """)
        output.append(f"\n[FILES] {len(files)} found")
        susp_ext = {'ps1','vbs','bat','cmd','scr','exe','dll','hta'}
        for r in (files or []):
            ext_flag = " ⚠" if (r.get('ext') or '').lower() in susp_ext else ""
            path_flag = " ⚠ TEMP" if 'temp' in (r.get('path') or '').lower() else ""
            output.append(f"  • {r.get('filename','?')} ({r.get('ext','?')}){ext_flag}{path_flag} @ {r.get('path','?')} [via {r.get('process','?')}]")

        # Network: get device IP first, then connections
        dev_info = GRAPH_DATABASE.query(f"""
        MATCH (d:DEVICE)
        WHERE d.agent_name = '{device_name}'
        RETURN d.agent_ip as ip, d.agent_id as agent_id LIMIT 1
        """)
        if dev_info:
            ip = dev_info[0].get('ip', '')
            output.append(f"\n[DEVICE] IP: {ip} | Agent: {dev_info[0].get('agent_id','N/A')}")
            if ip:
                net = GRAPH_DATABASE.query(f"""
                MATCH (nc:NETWORK_CONNECTION)
                WHERE nc.source_ip = '{ip}'
                RETURN nc.destination_ip as dst_ip, nc.destination_port as dst_port,
                       nc.transport as protocol, COUNT(*) as cnt
                ORDER BY cnt DESC LIMIT 15
                """)
                output.append(f"\n[NETWORK] {len(net)} destination(s)")
                std_ports = {80,443,22,53,3389,8080,8443,3306,5432,25,110,143,389,445,123,161}
                for r in (net or []):
                    flag = " ⚠ NON-STANDARD PORT" if r.get('dst_port') not in std_ports else ""
                    output.append(f"  • → {r.get('dst_ip','?')}:{r.get('dst_port','?')} ({r.get('protocol','?')}) x{r.get('cnt',0)}{flag}")

        if not users and not procs and not files:
            return f"Device '{device_name}' not found or has no recorded activity in the graph."
        return "\n".join(output)
    except Exception as e:
        return f"Error getting device snapshot: {str(e)}"


def search_command_patterns(pattern: str) -> str:
    """Full-text search across all process command lines for a keyword or technique signature."""
    try:
        query = f"""
        MATCH (p:PROCESS)
        WHERE toLower(p.command_line) CONTAINS toLower('{pattern}')
        RETURN p.process_name as process, p.process_pid as pid,
               p.command_line as command, p.parent_name as parent
        ORDER BY p.process_pid DESC LIMIT 20
        """
        data = GRAPH_DATABASE.query(query=query)
        if not data:
            return f"No processes found with '{pattern}' in their command line."
        results = [f"Processes matching '{pattern}' in command line ({len(data)} found):"]
        for r in data:
            results.append(f"  [{r.get('pid','?')}] {r.get('process','?')} ← {r.get('parent','?')}")
            results.append(f"       CMD: {(r.get('command') or '')[:120]}")
        return "\n".join(results)
    except Exception as e:
        return f"Error searching command patterns: {str(e)}"


def get_user_risk_profile(username: str) -> str:
    """Aggregate multi-signal risk profile for a user: devices, LOLBins, suspicious files."""
    try:
        # Device count
        dev_data = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}'
        RETURN u.full_name as user, u.domain as domain,
               COUNT(DISTINCT d) as device_count,
               COLLECT(DISTINCT d.agent_name) as devices
        """)

        # Suspicious process count
        proc_data = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)-[:SPAWNS]->(p:PROCESS)
        WHERE (u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}')
        AND p.process_name IN ['powershell.exe', 'cmd.exe', 'SecEdit.exe', 'wmic.exe',
                                'rundll32.exe', 'certutil.exe', 'mshta.exe', 'cscript.exe',
                                'wscript.exe', 'bitsadmin.exe', 'regsvr32.exe']
        RETURN COUNT(DISTINCT p) as count, COLLECT(DISTINCT p.process_name) as processes
        """)

        # Suspicious file count
        file_data = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)-[:USES]->(:DEVICE)-[:SPAWNS]->(:PROCESS)-[:CREATED_FILE|EXECUTED|LOADED_DLL]->(f:FILE)
        WHERE (u.full_name CONTAINS '{username}' OR u.username CONTAINS '{username}')
        AND (f.extension IN ['ps1', 'vbs', 'bat', 'cmd', 'scr', 'hta']
             OR toLower(f.path) CONTAINS 'temp')
        RETURN COUNT(DISTINCT f) as count, COLLECT(DISTINCT f.name)[..5] as examples
        """)

        dev_count  = dev_data[0]['device_count'] if dev_data else 0
        devices    = dev_data[0].get('devices', []) if dev_data else []
        user_name  = dev_data[0].get('user', username) if dev_data else username
        domain     = dev_data[0].get('domain', '') if dev_data else ''
        proc_count = proc_data[0]['count'] if proc_data else 0
        proc_names = proc_data[0].get('processes', []) if proc_data else []
        file_count = file_data[0]['count'] if file_data else 0
        file_exs   = file_data[0].get('examples', []) if file_data else []

        # Risk scoring
        score = 0
        if dev_count > 3:  score += 35
        elif dev_count > 1: score += 20
        if proc_count > 5:  score += 40
        elif proc_count > 0: score += 25
        if file_count > 3:  score += 20
        elif file_count > 0: score += 10

        level = ("CRITICAL" if score >= 70 else
                 "HIGH"     if score >= 45 else
                 "MEDIUM"   if score >= 20 else "LOW")

        lines = [
            f"USER RISK PROFILE: {user_name} ({domain})",
            f"  Risk Level     : {level} (score {score}/100)",
            f"  Devices ({dev_count})   : {', '.join(devices[:6]) or 'none'}" +
                (" ← LATERAL MOVEMENT" if dev_count > 1 else ""),
            f"  Susp. Procs    : {proc_count} — {', '.join(proc_names[:5]) or 'none'}" +
                (" ← LOLBin activity" if proc_count else ""),
            f"  Susp. Files    : {file_count} — {', '.join(file_exs) or 'none'}" +
                (" ← Script/dropper artifacts" if file_count else ""),
        ]
        return "\n".join(lines)
    except Exception as e:
        return f"Error building user risk profile: {str(e)}"


def get_process_anomalies() -> str:
    """Detect processes with known-malicious argument patterns (encoded commands, LOLBin abuse)."""
    try:
        data = GRAPH_DATABASE.query("""
        MATCH (p:PROCESS)
        WHERE
          (p.process_name = 'powershell.exe' AND (
            toLower(p.command_line) CONTAINS '-enc' OR
            toLower(p.command_line) CONTAINS 'encodedcommand' OR
            toLower(p.command_line) CONTAINS 'iex' OR
            toLower(p.command_line) CONTAINS 'invoke-expression' OR
            toLower(p.command_line) CONTAINS 'downloadstring' OR
            toLower(p.command_line) CONTAINS 'downloadfile' OR
            toLower(p.command_line) CONTAINS '-windowstyle hidden' OR
            toLower(p.command_line) CONTAINS 'bypass' OR
            toLower(p.command_line) CONTAINS 'noprofile'
          ))
          OR (p.process_name = 'certutil.exe' AND
              toLower(p.command_line) CONTAINS 'urlcache')
          OR (p.process_name = 'wmic.exe' AND
              toLower(p.command_line) CONTAINS 'process call create')
          OR (p.process_name = 'mshta.exe')
          OR (p.process_name = 'regsvcs.exe')
          OR (p.process_name = 'bitsadmin.exe' AND
              toLower(p.command_line) CONTAINS 'transfer')
          OR (p.process_name = 'rundll32.exe' AND (
              toLower(p.command_line) CONTAINS 'javascript' OR
              toLower(p.command_line) CONTAINS 'vbscript'))
          OR (p.process_name = 'cscript.exe' AND
              toLower(p.command_line) CONTAINS '.vbs')
          OR (p.process_name = 'secedit.exe')
        RETURN p.process_name as process, p.process_pid as pid,
               p.command_line as command, p.parent_name as parent
        ORDER BY p.process_pid DESC LIMIT 20
        """)
        if not data:
            return "No process anomalies detected — no LOLBin abuse signatures matched."
        results = [f"PROCESS ANOMALIES DETECTED ({len(data)} matches):"]
        for r in data:
            cmd = (r.get('command') or '')[:130]
            results.append(f"\n  ⚠ [{r.get('pid','?')}] {r.get('process','?')} ← parent: {r.get('parent','?')}")
            results.append(f"    CMD: {cmd}")
        return "\n".join(results)
    except Exception as e:
        return f"Error detecting process anomalies: {str(e)}"


def get_network_threat_map(devices: list[str] | None = None, os: str | None = None) -> str:
    """Map all connections to non-standard ports, grouped by destination, with connection counts.
    Pass `devices`/`os` to confine results to the analyst's active graph scope
    (joined via DEVICE.agent_ip, since NETWORK_CONNECTION carries no direct device link)."""
    try:
        scope = _scope_filter(devices, os)
        if scope:
            data = GRAPH_DATABASE.query(f"""
            MATCH (d:DEVICE)
            WHERE true{scope}
            WITH collect(d.agent_ip) as ips
            MATCH (nc:NETWORK_CONNECTION)
            WHERE nc.source_ip IN ips AND NOT nc.destination_port IN
                  [80, 443, 22, 53, 3389, 8080, 8443, 3306, 5432, 25, 110, 143, 389, 445,
                   123, 161, 636, 1433, 1521, 27017]
            RETURN nc.source_ip as src_ip, nc.destination_ip as dst_ip,
                   nc.destination_port as dst_port, nc.transport as protocol,
                   COUNT(*) as connection_count
            ORDER BY connection_count DESC LIMIT 20
            """)
        else:
            data = GRAPH_DATABASE.query("""
            MATCH (nc:NETWORK_CONNECTION)
            WHERE NOT nc.destination_port IN [80, 443, 22, 53, 3389, 8080, 8443,
                                               3306, 5432, 25, 110, 143, 389, 445,
                                               123, 161, 636, 1433, 1521, 27017]
            RETURN nc.source_ip as src_ip, nc.destination_ip as dst_ip,
                   nc.destination_port as dst_port, nc.transport as protocol,
                   COUNT(*) as connection_count
            ORDER BY connection_count DESC LIMIT 20
            """)
        if not data:
            return "No anomalous network connections found — all traffic uses standard ports."
        results = [f"NETWORK THREAT MAP — Non-Standard Port Connections ({len(data)} entries):"]
        results.append("  (Excluded: 80,443,22,53,3389,8080,8443,3306,5432,25,110,143,389,445...)")
        for r in data:
            results.append(
                f"  {r.get('src_ip','?')} → {r.get('dst_ip','?')}:{r.get('dst_port','?')}"
                f" ({r.get('protocol','?')}) — {r.get('connection_count',0)}x"
            )
        return "\n".join(results)
    except Exception as e:
        return f"Error building network threat map: {str(e)}"


def search_ioc_in_graph(ioc_value: str) -> str:
    """Search for an IOC value (IP, filename fragment, hash, domain, keyword) across all graph entities."""
    try:
        found = []

        # Network connections
        net = GRAPH_DATABASE.query(f"""
        MATCH (nc:NETWORK_CONNECTION)
        WHERE nc.source_ip = '{ioc_value}' OR nc.destination_ip = '{ioc_value}'
             OR toString(nc.destination_port) = '{ioc_value}'
        RETURN 'NETWORK' as entity,
               nc.source_ip + ' → ' + nc.destination_ip + ':' + toString(nc.destination_port) as detail,
               nc.transport as extra
        LIMIT 15
        """)
        if net:
            found.append(f"[NETWORK] {len(net)} connection(s) match '{ioc_value}':")
            for r in net:
                found.append(f"  {r.get('detail','?')} ({r.get('extra','?')})")

        # Files — name or path
        files = GRAPH_DATABASE.query(f"""
        MATCH (f:FILE)
        WHERE toLower(f.name) CONTAINS toLower('{ioc_value}')
           OR toLower(f.path) CONTAINS toLower('{ioc_value}')
        RETURN f.name as filename, f.path as path, f.extension as ext
        LIMIT 15
        """)
        if files:
            found.append(f"[FILES] {len(files)} file(s) match '{ioc_value}':")
            for r in files:
                found.append(f"  {r.get('filename','?')} ({r.get('ext','?')}) @ {r.get('path','?')}")

        # Processes — name or command line
        procs = GRAPH_DATABASE.query(f"""
        MATCH (p:PROCESS)
        WHERE toLower(p.process_name) CONTAINS toLower('{ioc_value}')
           OR toLower(p.command_line) CONTAINS toLower('{ioc_value}')
        RETURN p.process_name as process, p.process_pid as pid,
               p.command_line as cmd, p.parent_name as parent
        LIMIT 15
        """)
        if procs:
            found.append(f"[PROCESSES] {len(procs)} process(es) match '{ioc_value}':")
            for r in procs:
                found.append(f"  [{r.get('pid','?')}] {r.get('process','?')} ← {r.get('parent','?')}")
                found.append(f"       CMD: {(r.get('cmd') or '')[:100]}")

        # Users
        users = GRAPH_DATABASE.query(f"""
        MATCH (u:USER)
        WHERE toLower(u.full_name) CONTAINS toLower('{ioc_value}')
           OR toLower(u.username) CONTAINS toLower('{ioc_value}')
        RETURN u.full_name as user, u.username as username, u.domain as domain
        LIMIT 10
        """)
        if users:
            found.append(f"[USERS] {len(users)} user(s) match '{ioc_value}':")
            for r in users:
                found.append(f"  {r.get('user','?')} ({r.get('username','?')}@{r.get('domain','?')})")

        if not found:
            return f"IOC '{ioc_value}' not found in any graph entity (network, files, processes, users)."
        return "\n".join(found)
    except Exception as e:
        return f"Error searching IOC in graph: {str(e)}"


def get_high_risk_correlations() -> str:
    """Correlate users with LOLBin activity AND anomalous network — highest-priority targets."""
    try:
        results = ["=== HIGH-RISK CORRELATION ANALYSIS ==="]

        # Users + LOLBin processes
        lolbin_users = GRAPH_DATABASE.query("""
        MATCH (u:USER)-[:USES]->(d:DEVICE)-[:SPAWNS]->(p:PROCESS)
        WHERE p.process_name IN ['powershell.exe', 'cmd.exe', 'SecEdit.exe', 'wmic.exe',
                                  'rundll32.exe', 'certutil.exe', 'mshta.exe', 'cscript.exe',
                                  'wscript.exe', 'bitsadmin.exe', 'regsvr32.exe']
        RETURN DISTINCT u.full_name as user, d.agent_name as device, d.agent_ip as ip,
               COLLECT(DISTINCT p.process_name) as lolbins,
               COUNT(DISTINCT p) as lolbin_count
        ORDER BY lolbin_count DESC LIMIT 10
        """)

        # Anomalous outbound connections
        anom_net = GRAPH_DATABASE.query("""
        MATCH (nc:NETWORK_CONNECTION)
        WHERE NOT nc.destination_port IN [80, 443, 22, 53, 3389, 8080, 8443,
                                           3306, 5432, 25, 110, 143, 389, 445, 123, 161]
        RETURN DISTINCT nc.source_ip as src_ip, nc.destination_ip as dst_ip,
               nc.destination_port as dst_port, COUNT(*) as cnt
        ORDER BY cnt DESC LIMIT 15
        """)

        if lolbin_users:
            results.append(f"\n[USERS WITH LOLBin ACTIVITY — {len(lolbin_users)} target(s)]")
            for r in lolbin_users:
                results.append(f"  ⚠ {r.get('user','?')} on {r.get('device','?')} ({r.get('ip','?')})")
                results.append(f"    LOLBins: {', '.join(r.get('lolbins',[]))}")
                results.append(f"    Count  : {r.get('lolbin_count',0)} suspicious process executions")
        else:
            results.append("\n[USERS WITH LOLBin ACTIVITY] None detected.")

        if anom_net:
            results.append(f"\n[ANOMALOUS OUTBOUND CONNECTIONS — {len(anom_net)} destination(s)]")
            for r in anom_net:
                results.append(f"  {r.get('src_ip','?')} → {r.get('dst_ip','?')}:{r.get('dst_port','?')} (x{r.get('cnt',0)})")
        else:
            results.append("\n[ANOMALOUS OUTBOUND CONNECTIONS] None detected.")

        # Cross-correlation hint
        if lolbin_users and anom_net:
            lolbin_ips = {r.get('ip') for r in lolbin_users if r.get('ip')}
            anom_src   = {r.get('src_ip') for r in anom_net}
            overlap    = lolbin_ips & anom_src
            results.append(f"\n[CROSS-CORRELATION]")
            if overlap:
                results.append(f"  !! CONFIRMED HIGH-RISK — {len(overlap)} device(s) have BOTH LOLBin activity AND anomalous outbound: {overlap}")
            else:
                results.append(f"  No direct IP overlap between LOLBin devices and anomalous sources.")
                results.append(f"  Investigate device IPs manually: {lolbin_ips}")

        return "\n".join(results)
    except Exception as e:
        return f"Error getting high-risk correlations: {str(e)}"