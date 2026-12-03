# Graph tool reference

The streaming analyst exposes tools by a model-facing name. Each graph query wrapper associates a typed argument schema with a Python function. Read this table from left to right when tracing a tool-call event into the database layer. The field column lists declared inputs, including fields with defaults. The schema definition supplies descriptions and defaults for individual inputs.

| Tool name in the model interface | Schema fields | Underlying function |
| --- | --- | --- |
| `get_users_on_device` | `device_name` | `get_users_on_device` |
| `get_active_devices` | `days` | `get_active_devices` |
| `get_device_details` | `device_name` | `get_device_details` |
| `get_device_full_snapshot` | `device_name` | `get_device_full_snapshot` |
| `get_user_devices` | `username` | `get_user_devices` |
| `get_user_activity` | `username`, `days` | `get_user_activity` |
| `get_privileged_users` | `devices`, `os` | `get_privileged_users` |
| `get_user_risk_profile` | `username` | `get_user_risk_profile` |
| `get_suspicious_processes` | `limit`, `devices`, `os` | `get_suspicious_processes` |
| `get_process_chain` | `process_name` | `get_process_chain` |
| `get_powershell_activity` | `limit` | `get_powershell_activity` |
| `get_process_anomalies` | None | `get_process_anomalies` |
| `search_command_patterns` | `pattern` | `search_command_patterns` |
| `get_network_connections` | `limit` | `get_network_connections` |
| `get_connections_to_ip` | `ip` | `get_connections_to_ip` |
| `get_suspicious_ports` | None | `get_suspicious_ports` |
| `get_network_threat_map` | `devices`, `os` | `get_network_threat_map` |
| `get_files_by_user` | `username` | `get_files_by_user` |
| `get_suspicious_files` | None | `get_suspicious_files` |
| `get_user_process_file_chain` | `username` | `get_user_process_file_chain` |
| `detect_lateral_movement` | `days`, `devices`, `os` | `detect_lateral_movement` |
| `get_threat_indicators` | `timeframe_hours`, `devices`, `os` | `get_threat_indicators` |
| `search_ioc_in_graph` | `ioc_value` | `search_ioc_in_graph` |
| `get_high_risk_correlations` | None | `get_high_risk_correlations` |

## Debug a device lookup

1. Inspect the tool-call event and identify the name and argument values. For `get_device_details`, the argument is `device_name`.
2. Open the wrapper and inspect its argument description. In this case the expected identifier is the device agent name. The synthetic lab value is `demo-workstation`.
3. Follow the function into the query module. Inspect the properties it matches, the result fields and any filters before interpreting an empty response.
4. Compare the result with the corresponding node in Neo4j Browser. If the query found the device but the chat response omits it, follow the result into the next model turn.

The API entry point also registers separate tools for general graph search, subgraph export, relationship traversal and indicator correlation. The table covers the typed wrappers declared in the graph query module. [Argument schemas](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/ReadQueryData.py) · [Database queries](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/llm_tools/database_query.py)
