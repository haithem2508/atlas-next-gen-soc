# Atlas Shuffle Workflow — Real App Node Reference

> **Source of truth**: All app names, action names, and params are pulled directly from the live
> Shuffle API at `http://192.0.2.122:5001`. Use these **exactly** in workflow YAML — no
> generic HTTP nodes.

---

## YAML Node Schema

Every workflow step follows this schema:

```yaml
- id: <unique_snake_case_id>
  name: "<Human readable label>"
  app: "<App Name as shown below>"
  action: "<action_name as shown below>"
  # authentication is auto-selected from Shuffle auth store
  # params only include what the action needs:
  params:
    <param_name>: "<value or $prev_step.#output_field>"
```

**Variable references — SHUFFLE SYNTAX (use EXACTLY as shown):**
- `$exec.field_name` — webhook trigger input field (e.g. `$exec.src_ip`, `$exec.agent_id`)
- `$step_id.#field` — output field from a previous step (e.g. `$create_case.#_id`)
- `$step_id.#data.nested.field` — nested JSON field from step output

**CRITICAL: NEVER use `{{variable}}` or `{{ variable }}` syntax — that is Jinja2/Ansible, NOT Shuffle.**
**ALWAYS use `$exec.field` for trigger data and `$step_id.#field` for step outputs.**

| Wrong (never use)       | Correct (always use)           |
|-------------------------|-------------------------------|
| `{{incident.ip}}`       | `$exec.src_ip`                |
| `{{trigger.payload.x}}` | `$exec.x`                     |
| `{{steps.1.result}}`    | `$step_id.#field`             |
| `{{incident.id}}`       | `$create_case.#_id`           |

**Conditions (for branching):**
```yaml
conditions:
  - condition: "==" | "!=" | ">" | "<" | ">=" | "<=" | "contains" | "startswith" | "endswith" | "is set" | "is not set"
    source: "$step_id.#field"
    value: "comparison_value"
```

---

## TheHive (app: `TheHive`, app_id: `e19dc7a88e84853d5839a7ef35aee533`)

### post_create_case
Create a new investigation case.
```yaml
app: TheHive
action: post_create_case
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {
      "title": "Suspicious Activity - $trigger.#hostname",
      "description": "Automated case from Atlas SOC",
      "severity": 2,
      "tags": ["atlas","automated"],
      "tlp": 2,
      "pap": 2,
      "status": "Open"
    }
```

### post_create_alert
Create a lightweight alert (use before a full case is warranted).
```yaml
app: TheHive
action: post_create_alert
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {
      "title": "Alert: $trigger.#description",
      "description": "Source: Atlas AI",
      "type": "external",
      "source": "Atlas",
      "sourceRef": "$trigger.#id",
      "severity": 2,
      "tags": ["atlas"]
    }
```

### post_create_observable_in_case
Add an observable (IOC) to an existing case.
```yaml
app: TheHive
action: post_create_observable_in_case
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  caseId: "$create_case.#_id"
  body: |
    {
      "dataType": "ip",
      "data": "$trigger.#src_ip",
      "message": "Suspicious source IP",
      "tags": ["network","ioc"],
      "tlp": 2,
      "ioc": true,
      "sighted": true
    }
```
> `dataType` options: `ip`, `domain`, `url`, `hash`, `filename`, `username`, `mail`, `other`

### post_create_task_in_case
Add a task to a case.
```yaml
app: TheHive
action: post_create_task_in_case
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  caseId: "$create_case.#_id"
  body: |
    {
      "title": "Investigate suspicious process",
      "status": "Waiting",
      "flag": false,
      "description": "Review process tree and parent chain"
    }
```

### patch_update_case
Update case fields (severity, status, resolution, tags).
```yaml
app: TheHive
action: patch_update_case
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  idOrName: "$create_case.#_id"
  body: |
    {
      "severity": 3,
      "status": "InProgress",
      "summary": "Confirmed malware activity",
      "tags": ["confirmed","malware"]
    }
```

### post_merge_alert_with_case
Merge an alert into an existing case.
```yaml
app: TheHive
action: post_merge_alert_with_case
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  alertId: "$create_alert.#id"
  caseId: "$create_case.#_id"
```

### post_query_api
Flexible query for TheHive v4+ API.
```yaml
app: TheHive
action: post_query_api
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {"query": [{"_name": "listCase", "range": "0-10"}]}
```

### post_create_cortex_job
Submit observable to Cortex for analysis.
```yaml
app: TheHive
action: post_create_cortex_job
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {
      "analyzerId": "AbuseIPDB_1_0",
      "cortexId": "local",
      "artifactId": "$create_observable.#id"
    }
```

---

## VirusTotal v3 (app: `Virustotal_v3`, app_id: `688498f2e8b8e6cf78ed5f90312f73a6`)

### get_an_ip_address_report
Full VT reputation for an IP.
```yaml
app: Virustotal_v3
action: get_an_ip_address_report
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ip: "$trigger.#src_ip"
```
> Output: `$vt_ip.#data.attributes.last_analysis_stats.malicious` (integer, threshold >= 3 = bad)

### get_a_domain_report
Full VT reputation for a domain.
```yaml
app: Virustotal_v3
action: get_a_domain_report
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  domain: "$trigger.#domain"
```

### get_a_hash_report_
File hash reputation lookup.
```yaml
app: Virustotal_v3
action: get_a_hash_report_
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  id: "$trigger.#file_hash"
```
> Output: `$vt_hash.#data.attributes.last_analysis_stats.malicious`

### get_a_url_analysis_report
URL reputation lookup.
```yaml
app: Virustotal_v3
action: get_a_url_analysis_report
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  id: "$trigger.#url_id"
```

---

## AbuseIPDB v2 (app: `AbuseIPDB_v2`, app_id: `21f5f5175930781b7aa173cb8f4ab6f4`)

### get_check_ip
Check an IP against AbuseIPDB.
```yaml
app: AbuseIPDB_v2
action: get_check_ip
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ipAddress: "$trigger.#src_ip"
  maxageindays: "90"
```
> Output: `$abuseipdb.#data.abuseConfidenceScore` (0-100, >= 50 = suspicious)

### get_blacklist_
Retrieve current AbuseIPDB blacklist.
```yaml
app: AbuseIPDB_v2
action: get_blacklist_
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  confidenceminimum: "90"
```

### get_report_new_ip
Report a malicious IP to AbuseIPDB.
```yaml
app: AbuseIPDB_v2
action: get_report_new_ip
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ip: "$trigger.#src_ip"
  comment: "Reported by Atlas SOC automation"
```

---

## GreyNoise (app: `GreyNoise`, app_id: `01442b88f16e2ca39257cb2de5b51e22`)

### get_ip_context
Full GreyNoise context for an IP (classification, tags, CVEs).
```yaml
app: GreyNoise
action: get_ip_context
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ip: "$trigger.#src_ip"
```
> Output: `$greynoise.#classification` -> `"malicious"` | `"benign"` | `"unknown"`

### get_ip_quick_check
Fast check if IP is in GreyNoise dataset.
```yaml
app: GreyNoise
action: get_ip_quick_check
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ip: "$trigger.#src_ip"
```

### get_riot_ip_lookup
Check if IP belongs to a known benign service (Google, Cloudflare, etc.).
```yaml
app: GreyNoise
action: get_riot_ip_lookup
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  ip: "$trigger.#src_ip"
```

### get_gnql_query
Advanced GNQL query (e.g. find all IPs scanning a specific port).
```yaml
app: GreyNoise
action: get_gnql_query
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
```

---

## MISP (app: `MISP`, app_id: `a2eea2f3fc535aab1339e20c47056e99`)

### post_restsearch_attributes
Search MISP for IOC attributes.
```yaml
app: MISP
action: post_restsearch_attributes
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {"returnFormat":"json","value":"$trigger.#src_ip","type":"ip-dst","limit":10}
```

### post_restsearch_events
Search MISP events.
```yaml
app: MISP
action: post_restsearch_events
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {"returnFormat":"json","value":"$trigger.#src_ip","limit":5}
```

### post_add_event
Create a new MISP event for a confirmed incident.
```yaml
app: MISP
action: post_add_event
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {
      "info": "Atlas SOC - Confirmed Incident: $trigger.#description",
      "distribution": 0,
      "threat_level_id": 2,
      "analysis": 1,
      "Attribute": [
        {"type":"ip-dst","value":"$trigger.#src_ip","category":"Network activity"}
      ]
    }
```

### post_search_events
Search events by keyword.
```yaml
app: MISP
action: post_search_events
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  body: |
    {"returnFormat":"json","searchall":"$trigger.#domain"}
```

---

## Wazuh (app: `Wazuh`, app_id: `69fb1e05d07bd1e7dc3abf92317e2d53`)

### get_list_agents
List all registered Wazuh agents.
```yaml
app: Wazuh
action: get_list_agents
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
```

### get_agents_overview
Summary of agent health and connectivity.
```yaml
app: Wazuh
action: get_agents_overview
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
```

### put_restart_agent
Restart a single Wazuh agent.
```yaml
app: Wazuh
action: put_restart_agent
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agent_id: "$trigger.#agent_id"
```

### get_agent_processes
List running processes on a Wazuh agent.
```yaml
app: Wazuh
action: get_agent_processes
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agent_id: "$trigger.#agent_id"
```

### get_vulnerabilities
Get vulnerability scan results for an agent.
```yaml
app: Wazuh
action: get_vulnerabilities
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agent_id: "$trigger.#agent_id"
```

### get_agent_packages
List installed packages on an agent.
```yaml
app: Wazuh
action: get_agent_packages
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agent_id: "$trigger.#agent_id"
```

### get_mitre_attacks
Retrieve MITRE ATT&CK information from Wazuh.
```yaml
app: Wazuh
action: get_mitre_attacks
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
```

### get_last_scan_datetime
Get date/time of last scan for an agent.
```yaml
app: Wazuh
action: get_last_scan_datetime
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agent_id: "$trigger.#agent_id"
```

### delete_agents
Remove/isolate compromised agents.
```yaml
app: Wazuh
action: delete_agents
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  agents_list: '["$trigger.#agent_id"]'
  status: "active"
```

---

## Cortex (app: `cortex`, app_id: `15c78415-dcf0-456c-bba9-6bef73728b57`)

### get_available_analyzers
List analyzers available for a data type.
```yaml
app: cortex
action: get_available_analyzers
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  datatype: "ip"
```

### run_analyzer
Run a specific Cortex analyzer.
```yaml
app: cortex
action: run_analyzer
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  analyzer_name: "AbuseIPDB_1_0"
  data: "$trigger.#src_ip"
  datatype: "ip"
  tlp: 2
```

### run_available_analyzers
Run all available analyzers for a data type automatically.
```yaml
app: cortex
action: run_available_analyzers
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  data: "$trigger.#src_ip"
  datatype: "ip"
  tlp: 2
```

### get_analyzer_result
Retrieve results from a completed Cortex job.
```yaml
app: cortex
action: get_analyzer_result
params:
  apikey: "$auth.apikey"
  url: "$auth.url"
  result_id: "$run_analyzer.#id"
```

---

## Discord (app: `Discord`, app_id: `368274c62b28039f34b775bc7f5a5da9`)

### post_send_a_message
Send a notification to a Discord channel via webhook.
```yaml
app: Discord
action: post_send_a_message
params:
  url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
  body: |
    {
      "content": "ALERT | Host: $trigger.#hostname | IP: $trigger.#src_ip | Case: $create_case.#_id"
    }
```

### post_send_json_data_as_webhook
Send rich embed notification to Discord.
```yaml
app: Discord
action: post_send_json_data_as_webhook
params:
  url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
  body: |
    {
      "embeds": [{
        "title": "Atlas SOC Alert",
        "color": 16711680,
        "fields": [
          {"name": "Hostname", "value": "$trigger.#hostname", "inline": true},
          {"name": "IP", "value": "$trigger.#src_ip", "inline": true},
          {"name": "Case ID", "value": "$create_case.#_id", "inline": false}
        ]
      }]
    }
```

---

## Checkpoint (app: `Checkpoint`, app_id: `322cf8dd-5454-4c7b-8a94-018650aa6aca`)

### add_host
Add a host object to Checkpoint.
```yaml
app: Checkpoint
action: add_host
params:
  ip_addr: "192.0.2.1"
  user: "$auth.user"
  password: "$auth.password"
  host_list: '[{"name":"blocked-host","ip":"$trigger.#src_ip"}]'
  ssl_verify: "false"
```

### add_access_rule
Create a blocking rule.
```yaml
app: Checkpoint
action: add_access_rule
params:
  ip_addr: "192.0.2.1"
  user: "$auth.user"
  password: "$auth.password"
  name: "Block-$trigger.#src_ip"
  layer: "Network"
  position: "top"
  ssl_verify: "false"
```

### install_policy
Push and activate firewall policy.
```yaml
app: Checkpoint
action: install_policy
params:
  ip_addr: "192.0.2.1"
  user: "$auth.user"
  password: "$auth.password"
  policy_package: "Standard"
  targets: '["Gateway1"]'
  ssl_verify: "false"
```

### delete_host
Remove a host object.
```yaml
app: Checkpoint
action: delete_host
params:
  ip_addr: "192.0.2.1"
  user: "$auth.user"
  password: "$auth.password"
  host_name: "blocked-host"
  ssl_verify: "false"
```

---

## Shuffle Tools (app: `Shuffle Tools`, app_id: `47cc5167-f494-483f-9ca2-a283f46484e5`)

### execute_python
Run arbitrary Python code and return output.
```yaml
app: Shuffle Tools
action: execute_python
params:
  code: |
    import json
    data = json.loads('$vt_ip.#data')
    score = data['attributes']['last_analysis_stats']['malicious']
    print(json.dumps({"score": score, "is_malicious": score >= 3}))
```

### execute_bash
Run bash commands.
```yaml
app: Shuffle Tools
action: execute_bash
params:
  code: "echo '$trigger.#src_ip'"
```

### parse_ioc
Extract IOCs from text.
```yaml
app: Shuffle Tools
action: parse_ioc
params:
  input_string: "$trigger.#log_data"
  input_type: "all"
```
> `input_type` options: `ip`, `domain`, `hash`, `url`, `all`

### regex_capture_group
Extract data with a regex.
```yaml
app: Shuffle Tools
action: regex_capture_group
params:
  input_data: "$trigger.#raw_log"
  regex: "src_ip=([0-9.]+)"
```

### filter_list
Filter a JSON array by field value.
```yaml
app: Shuffle Tools
action: filter_list
params:
  input_list: "$wazuh_agents.#data"
  field: "status"
  check: "=="
  value: "active"
  opposite: "false"
```

### set_json_key
Add/modify a field in a JSON object.
```yaml
app: Shuffle Tools
action: set_json_key
params:
  json_object: "$create_case"
  key: "severity"
  value: "3"
```

### get_hash_sum
Compute hash of a value.
```yaml
app: Shuffle Tools
action: get_hash_sum
params:
  value: "$trigger.#file_content"
```

### merge_incoming_branches
Wait for all parallel branches to complete before continuing.
```yaml
app: Shuffle Tools
action: merge_incoming_branches
params:
  input_type: "list"
```

### get_timestamp
Get current timestamp.
```yaml
app: Shuffle Tools
action: get_timestamp
params:
  time_format: "%Y-%m-%dT%H:%M:%SZ"
```

---

## Complete Workflow Examples

### Example 1 — Malware Alert Triage (10 nodes)

```yaml
name: "Atlas - Malware Alert Triage"
description: "Triggered on suspected malware. Checks VT, GreyNoise, AbuseIPDB, creates TheHive case with observables."
trigger: webhook

steps:
  - id: get_time
    name: "Get Timestamp"
    app: Shuffle Tools
    action: get_timestamp
    params:
      time_format: "%Y-%m-%dT%H:%M:%SZ"

  - id: vt_hash
    name: "VT Hash Lookup"
    app: Virustotal_v3
    action: get_a_hash_report_
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      id: "$trigger.#file_hash"

  - id: vt_ip
    name: "VT IP Lookup"
    app: Virustotal_v3
    action: get_an_ip_address_report
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ip: "$trigger.#src_ip"

  - id: greynoise
    name: "GreyNoise IP Context"
    app: GreyNoise
    action: get_ip_context
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ip: "$trigger.#src_ip"

  - id: abuseipdb
    name: "AbuseIPDB Check"
    app: AbuseIPDB_v2
    action: get_check_ip
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ipAddress: "$trigger.#src_ip"
      maxageindays: "90"

  - id: misp_lookup
    name: "MISP IOC Lookup"
    app: MISP
    action: post_restsearch_attributes
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: '{"returnFormat":"json","value":"$trigger.#src_ip","type":"ip-dst","limit":5}'

  - id: create_case
    name: "Create TheHive Case"
    app: TheHive
    action: post_create_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: |
        {
          "title": "Malware Alert - $trigger.#hostname - $get_time.#output",
          "description": "Hash: $trigger.#file_hash | IP: $trigger.#src_ip | VT Score: $vt_ip.#data.attributes.last_analysis_stats.malicious | AbuseScore: $abuseipdb.#data.abuseConfidenceScore",
          "severity": 3,
          "tags": ["malware","automated","atlas"],
          "tlp": 2,
          "status": "Open"
        }

  - id: add_observable
    name: "Add IP Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "ip",
          "data": "$trigger.#src_ip",
          "message": "C2 IP - VT malicious: $vt_ip.#data.attributes.last_analysis_stats.malicious, AbuseScore: $abuseipdb.#data.abuseConfidenceScore",
          "tags": ["c2","network"],
          "ioc": true,
          "sighted": true
        }

  - id: create_task
    name: "Create Investigation Task"
    app: TheHive
    action: post_create_task_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "title": "Malware Forensics",
          "status": "Waiting",
          "description": "1. Isolate host $trigger.#hostname\n2. Collect memory dump\n3. Analyze file $trigger.#file_hash\n4. Check lateral movement from $trigger.#src_ip"
        }

  - id: discord_alert
    name: "Discord Notification"
    app: Discord
    action: post_send_a_message
    params:
      url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
      body: |
        {
          "content": "MALWARE DETECTED | Host: $trigger.#hostname | IP: $trigger.#src_ip | VT: $vt_ip.#data.attributes.last_analysis_stats.malicious/90 | Case: $create_case.#_id"
        }
```

---

### Example 2 — Brute Force / Account Lockout (9 nodes)

```yaml
name: "Atlas - Brute Force Response"
description: "Triggered on repeated failed auth. Checks IP reputation, creates case, blocks IP."
trigger: webhook

steps:
  - id: get_time
    name: "Get Timestamp"
    app: Shuffle Tools
    action: get_timestamp
    params:
      time_format: "%Y-%m-%dT%H:%M:%SZ"

  - id: vt_ip
    name: "VT IP Check"
    app: Virustotal_v3
    action: get_an_ip_address_report
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ip: "$trigger.#src_ip"

  - id: abuseipdb
    name: "AbuseIPDB Check"
    app: AbuseIPDB_v2
    action: get_check_ip
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ipAddress: "$trigger.#src_ip"
      maxageindays: "30"

  - id: greynoise
    name: "GreyNoise Check"
    app: GreyNoise
    action: get_ip_quick_check
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ip: "$trigger.#src_ip"

  - id: create_case
    name: "Create TheHive Case"
    app: TheHive
    action: post_create_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: |
        {
          "title": "Brute Force Attack - $trigger.#target_user @ $trigger.#src_ip",
          "description": "Failed logins: $trigger.#fail_count | Account: $trigger.#target_user | Source: $trigger.#src_ip\nVT malicious: $vt_ip.#data.attributes.last_analysis_stats.malicious\nAbuseScore: $abuseipdb.#data.abuseConfidenceScore",
          "severity": 2,
          "tags": ["brute-force","authentication","atlas"],
          "status": "Open"
        }

  - id: add_ip_observable
    name: "Add IP as Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "ip",
          "data": "$trigger.#src_ip",
          "message": "Brute force source IP",
          "tags": ["brute-force","source"],
          "ioc": true,
          "sighted": true
        }

  - id: create_task
    name: "Create Response Task"
    app: TheHive
    action: post_create_task_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "title": "Brute Force Containment",
          "status": "Waiting",
          "description": "1. Reset $trigger.#target_user password\n2. Enable MFA\n3. Block $trigger.#src_ip at perimeter\n4. Review auth logs for lateral movement"
        }

  - id: misp_lookup
    name: "MISP Threat Intel"
    app: MISP
    action: post_restsearch_attributes
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: '{"returnFormat":"json","value":"$trigger.#src_ip","type":"ip-src","limit":5}'

  - id: discord_alert
    name: "Discord Notification"
    app: Discord
    action: post_send_a_message
    params:
      url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
      body: |
        {
          "content": "BRUTE FORCE | Target: $trigger.#target_user | Src: $trigger.#src_ip | Attempts: $trigger.#fail_count | AbuseScore: $abuseipdb.#data.abuseConfidenceScore | Case: $create_case.#_id"
        }
```

---

### Example 3 — Phishing Email / Suspicious URL (9 nodes)

```yaml
name: "Atlas - Phishing URL Investigation"
description: "Triggered on reported phishing. Checks URL/domain/IP with VT, MISP, GreyNoise. Creates TheHive case."
trigger: webhook

steps:
  - id: parse_iocs
    name: "Extract IOCs from Email"
    app: Shuffle Tools
    action: parse_ioc
    params:
      input_string: "$trigger.#email_body"
      input_type: "all"

  - id: vt_url
    name: "VT URL Analysis"
    app: Virustotal_v3
    action: get_a_url_analysis_report
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      id: "$trigger.#url_id"

  - id: vt_domain
    name: "VT Domain Report"
    app: Virustotal_v3
    action: get_a_domain_report
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      domain: "$trigger.#domain"

  - id: greynoise
    name: "GreyNoise IP Check"
    app: GreyNoise
    action: get_ip_context
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ip: "$trigger.#src_ip"

  - id: misp_lookup
    name: "MISP Domain Lookup"
    app: MISP
    action: post_restsearch_attributes
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: '{"returnFormat":"json","value":"$trigger.#domain","type":"domain","limit":5}'

  - id: create_case
    name: "Create TheHive Case"
    app: TheHive
    action: post_create_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: |
        {
          "title": "Phishing Report - $trigger.#sender_email -> $trigger.#recipient",
          "description": "Phishing URL: $trigger.#url\nDomain: $trigger.#domain\nSender: $trigger.#sender_email\nVT domain malicious: $vt_domain.#data.attributes.last_analysis_stats.malicious\nGreyNoise: $greynoise.#classification",
          "severity": 2,
          "tags": ["phishing","email","atlas"],
          "status": "Open"
        }

  - id: add_url_observable
    name: "Add URL Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "url",
          "data": "$trigger.#url",
          "message": "Phishing URL from email",
          "tags": ["phishing","url"],
          "ioc": true,
          "sighted": true
        }

  - id: add_domain_observable
    name: "Add Domain Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "domain",
          "data": "$trigger.#domain",
          "message": "Phishing domain",
          "tags": ["phishing","domain"],
          "ioc": true
        }

  - id: discord_alert
    name: "Discord Notification"
    app: Discord
    action: post_send_a_message
    params:
      url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
      body: |
        {
          "content": "PHISHING DETECTED | Domain: $trigger.#domain | Sender: $trigger.#sender_email | VT: $vt_domain.#data.attributes.last_analysis_stats.malicious/90 | Case: $create_case.#_id"
        }
```

---

### Example 4 — Wazuh Agent Threat Response (10 nodes)

```yaml
name: "Atlas - Wazuh Threat Response"
description: "Triggered by Wazuh critical alert. Gets agent info, checks VT, creates TheHive case and Cortex job."
trigger: webhook

steps:
  - id: get_agent_info
    name: "Get Wazuh Agent Processes"
    app: Wazuh
    action: get_agent_processes
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      agent_id: "$trigger.#agent_id"

  - id: get_vulnerabilities
    name: "Get Agent Vulnerabilities"
    app: Wazuh
    action: get_vulnerabilities
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      agent_id: "$trigger.#agent_id"

  - id: vt_hash
    name: "VT File Hash Check"
    app: Virustotal_v3
    action: get_a_hash_report_
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      id: "$trigger.#file_hash"

  - id: abuseipdb
    name: "AbuseIPDB C2 Check"
    app: AbuseIPDB_v2
    action: get_check_ip
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      ipAddress: "$trigger.#src_ip"
      maxageindays: "90"

  - id: misp_ioc
    name: "MISP Hash Lookup"
    app: MISP
    action: post_restsearch_attributes
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: '{"returnFormat":"json","value":"$trigger.#file_hash","type":"md5","limit":5}'

  - id: create_case
    name: "Create TheHive Case"
    app: TheHive
    action: post_create_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      body: |
        {
          "title": "Wazuh Critical Alert - Agent $trigger.#agent_id - $trigger.#hostname",
          "description": "Rule: $trigger.#rule_id | Severity: $trigger.#rule_level\nFile: $trigger.#file_hash | C2 IP: $trigger.#src_ip\nVT: $vt_hash.#data.attributes.last_analysis_stats.malicious | Abuse: $abuseipdb.#data.abuseConfidenceScore",
          "severity": 3,
          "tags": ["wazuh","endpoint","atlas"],
          "status": "Open"
        }

  - id: add_hash_observable
    name: "Add Hash Observable"
    app: TheHive
    action: post_create_observable_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "dataType": "hash",
          "data": "$trigger.#file_hash",
          "message": "Suspicious file detected by Wazuh on $trigger.#hostname",
          "tags": ["endpoint","file"],
          "ioc": true,
          "sighted": true
        }

  - id: cortex_analyze
    name: "Cortex Analysis"
    app: cortex
    action: run_available_analyzers
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      data: "$trigger.#src_ip"
      datatype: "ip"
      tlp: 2

  - id: create_task
    name: "Create Forensics Task"
    app: TheHive
    action: post_create_task_in_case
    params:
      apikey: "$auth.apikey"
      url: "$auth.url"
      caseId: "$create_case.#_id"
      body: |
        {
          "title": "Endpoint Forensics - $trigger.#hostname",
          "status": "Waiting",
          "description": "1. Isolate agent $trigger.#agent_id from network\n2. Collect memory dump\n3. Review process tree\n4. Check C2 IP $trigger.#src_ip for beacon patterns\n5. Correlate with Wazuh rule $trigger.#rule_id"
        }

  - id: discord_alert
    name: "Discord Alert"
    app: Discord
    action: post_send_a_message
    params:
      url: "https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/TOKEN"
      body: |
        {
          "content": "WAZUH CRITICAL | Agent: $trigger.#agent_id | Host: $trigger.#hostname | Rule: $trigger.#rule_id | VT: $vt_hash.#data.attributes.last_analysis_stats.malicious/90 | Case: $create_case.#_id"
        }
```

---

## Condition / Branching Examples

### Branch on VT malicious score
```yaml
conditions:
  - condition: ">="
    source: "$vt_ip.#data.attributes.last_analysis_stats.malicious"
    value: "3"
```

### Branch on AbuseIPDB confidence
```yaml
conditions:
  - condition: ">="
    source: "$abuseipdb.#data.abuseConfidenceScore"
    value: "50"
```

### Branch on GreyNoise classification
```yaml
conditions:
  - condition: "=="
    source: "$greynoise.#classification"
    value: "malicious"
```

### Branch on TheHive case creation success
```yaml
conditions:
  - condition: "is set"
    source: "$create_case.#_id"
    value: ""
```

### Branch on MISP hits found
```yaml
conditions:
  - condition: "!="
    source: "$misp_lookup.#response.Attribute"
    value: "[]"
```

---

## Quick App Reference Table

| App | Typical SOC Use | Key Actions |
|-----|----------------|-------------|
| `TheHive` | Case/alert/task management | `post_create_case`, `post_create_alert`, `post_create_observable_in_case`, `post_create_task_in_case`, `patch_update_case` |
| `Virustotal_v3` | IP/domain/hash/URL reputation | `get_an_ip_address_report`, `get_a_domain_report`, `get_a_hash_report_`, `get_a_url_analysis_report` |
| `AbuseIPDB_v2` | IP abuse scoring | `get_check_ip`, `get_report_new_ip`, `get_blacklist_` |
| `GreyNoise` | IP noise / threat context | `get_ip_context`, `get_ip_quick_check`, `get_riot_ip_lookup` |
| `MISP` | Threat intel / IOC database | `post_restsearch_attributes`, `post_restsearch_events`, `post_add_event` |
| `Wazuh` | Endpoint telemetry / response | `get_list_agents`, `get_agent_processes`, `get_vulnerabilities`, `put_restart_agent`, `delete_agents` |
| `cortex` | Deep analysis / analyzer orchestration | `run_analyzer`, `run_available_analyzers`, `get_analyzer_result` |
| `Discord` | SOC team notifications | `post_send_a_message`, `post_send_json_data_as_webhook` |
| `Checkpoint` | Firewall response / IP blocking | `add_host`, `add_access_rule`, `install_policy` |
| `Shuffle Tools` | Data manipulation / logic | `execute_python`, `parse_ioc`, `regex_capture_group`, `filter_list`, `merge_incoming_branches` |
