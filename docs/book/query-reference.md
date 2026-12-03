# Graph tool reference

All 24 typed investigations. **Works with pipeline** states whether the query's relationship types and properties match what the ingestion workers write, judged from the source.

| Tool | Arguments | Answers | Works with pipeline |
| --- | --- | --- | --- |
| `get_users_on_device` | `device_name` | Users linked by `USES` | Yes |
| `get_active_devices` | `days` | Devices with recent `USES` edges | Yes, if `since` parses as a datetime |
| `get_device_details` | `device_name` | Agent ID, IP | Yes |
| `get_device_full_snapshot` | `device_name` | Users, processes, files, network | Yes |
| `get_user_devices` | `username` | Devices a user used | Yes |
| `get_user_activity` | `username`, `days` | Recent device use | Yes, same date condition |
| `get_privileged_users` | `devices?`, `os?` | SYSTEM and administrator accounts | Yes |
| `get_user_risk_profile` | `username` | Weighted risk score | Yes |
| `get_suspicious_processes` | `limit`, `devices?`, `os?` | Known living-off-the-land binaries | Yes |
| `get_process_chain` | `process_name` | Parent → child | Yes |
| `get_powershell_activity` | `limit` | PowerShell with flags | Yes |
| `get_process_anomalies` | none | Suspicious argument patterns | Yes |
| `search_command_patterns` | `pattern` | Command-line substring search | Yes |
| `get_network_connections` | `limit` | Connections, non-standard ports flagged | Yes |
| `get_connections_to_ip` | `ip` | Connections to or from an address, with process and device | Yes |
| `get_suspicious_ports` | none | Unusual destination ports | Yes |
| `get_network_threat_map` | `devices?`, `os?` | Non-standard ports by destination | Yes |
| `get_files_by_user` | `username` | Files on the user's devices | Yes (attributed per device) |
| `get_suspicious_files` | none | Scripts, executables, temp paths | Yes |
| `get_user_process_file_chain` | `username` | User → device → process → file | Yes (attributed per device) |
| `detect_lateral_movement` | `days`, `devices?`, `os?` | Users on several devices | Yes, same date condition |
| `get_threat_indicators` | `timeframe_hours`, `devices?`, `os?` | Combined summary | Yes; `timeframe_hours` is not applied |
| `search_ioc_in_graph` | `ioc_value` | Search connections, files, processes, users | Yes |
| `get_high_risk_correlations` | none | LOLBin use overlapping unusual traffic | Yes |

## How processes and files are reached

Queries walk `DEVICE-SPAWNS->PROCESS`, then `CREATED_FILE`, `EXECUTED` or `LOADED_DLL` to files. There is no direct user-to-process edge, so "a user's files" means files touched by processes on the devices that user uses. On a shared machine, confirm attribution separately.

> Graphs populated before the `SPAWNS` fix lack that edge for Windows processes seen only through non-creation events. Re-ingest those events to include them.

## From an address to its process

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py#L241-L268"><code>database_query.py</code> · lines 241–268</a></div>

**Verified** against a live Neo4j with the lab fixture:

```text
192.0.2.15:51000 → 198.51.100.24:443 (tcp) | process: sync.exe (PID 4120) | device: demo-workstation
```

## A representative query

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py#L624-L668"><code>database_query.py</code> · lines 624–668</a></div>

## Explainable risk scoring

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py#L596-L607"><code>database_query.py</code> · lines 596–607</a></div>

The score is a transparent heuristic, not a trained model.

## Scope filtering

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py#L14-L24"><code>database_query.py</code> · lines 14–24</a></div>

This builds Cypher as a string and strips single quotes. `get_connections_to_ip` uses query parameters; most other query functions still interpolate arguments without even stripping quotes. Moving every query to parameters is on the [roadmap](limitations.md).
