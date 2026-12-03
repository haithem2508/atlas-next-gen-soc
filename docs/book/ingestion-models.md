# Event routing and Sysmon parsing

## c1: classify once, route

```python
def callback(ch, method, properties, body):
    try:
        log_dict = json.loads(body.decode())

        if is_linux_log(log_dict):
            # Linux Wazuh alert — always create, c2 will dispatch by category
            log_dict['_event_id']  = None
            log_dict['_operation'] = 'create'
            log_dict['_os']        = 'linux'
            routing_key = 'create'
            queue_name  = 'node_create'
            # rule.id may be nested or flat depending on the log shipper
            rule_id = (log_dict.get("rule") or {}).get("id") or log_dict.get("rule.id", "n/a")
            print(f"→ {queue_name:15s} | event_id=linux | op=create | rule={rule_id}", flush=True)
        else:
            event_id  = get_event_id(log_dict)
            operation = get_operation(event_id)

            log_dict['_event_id']  = event_id
            log_dict['_operation'] = operation
            log_dict['_os']        = 'windows'

            if event_id in EDGE_ONLY_IDS:
                routing_key = 'link'
                queue_name  = 'link_queue'
            elif event_id in LIFECYCLE_IDS:
                routing_key = 'lifecycle'
                queue_name  = 'node_lifecycle'
            else:
                routing_key = 'create'
                queue_name  = 'node_create'

            print(f"→ {queue_name:15s} | event_id={event_id or 'n/a':>3} | op={operation}", flush=True)

        # c4 consumes an envelope; c2 and c3 consume the annotated event itself.
        message = log_dict
        if routing_key == 'link':
            message = {"raw_log": log_dict, "event_id": log_dict['_event_id'], "node_ids": {}}

        channel.basic_publish(
            exchange='node_operations',
            routing_key=routing_key,
            body=json.dumps(message),
            properties=pika.BasicProperties(delivery_mode=2),
        )
        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c1 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/c1-routing_to_update_or_create.py#L68-L121"><code>c1-routing_to_update_or_create.py</code> · lines 68–121</a></div>

1. Linux alerts are detected first and always go to creation.
2. Windows events are classified by event ID.
3. The decision is stamped onto the message (`_event_id`, `_operation`, `_os`) so later stages do not repeat it.

## Sysmon coverage

| ID | Sysmon event | Route | Graph effect intended |
| ---: | --- | --- | --- |
| 1 | Process create | create | Process, parent link |
| 2 | File creation time changed | lifecycle | Update file and process |
| 3 | Network connect | create | Process → connection |
| 4 | Sysmon service state | lifecycle | Parsed; device and user only |
| 5 | Process terminate | lifecycle | Delete process |
| 6 | Driver load | create | Device → driver file |
| 7 | Image load | create | Process → DLL |
| 8 | Remote thread | link | Process → process |
| 10 | Process access | link | Process → process |
| 11, 15 | File create, alternate stream | create | Process → file |
| 12 | Registry object create/delete | create | Process → registry key |
| 13 | Registry value set | lifecycle | Update registry key |
| 14 | Registry rename | lifecycle | Treated as deletion |
| 17 | Pipe created | create | Process → pipe |
| 18 | Pipe connected | link | Process → pipe |
| 19, 20, 21 | WMI filter, consumer, binding | create | Process → WMI subscription |
| 22 | DNS query | create | Process → DNS query |
| 23 | File delete | lifecycle | Delete file |
| 25 | Process tampering | lifecycle | Flag process |

The ID-to-behaviour mapping is the project's own. Compare it with Microsoft's Sysmon schema before relying on it: Sysmon defines event 14 as a registry rename, for instance, while the parser treats it as a deletion.

Anything without a recognised ID is treated as a generic Wazuh event.

## Tolerant field access

Log shippers disagree on field names, so each value is looked up under several keys: ECS-style first, then raw `data.win.*`, in both capitalizations.

```python
def _str(log, *keys, default=""):
    for k in keys:
        v = log.get(k)
        if v is not None and str(v).strip():
            return str(v).strip()
    return default
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/sysmon_parser.py#L58-L63"><code>sysmon_parser.py</code> · lines 58–63</a></div>

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/sysmon_parser.py#L111-L141"><code>sysmon_parser.py</code> · lines 111–141</a></div>

> **Input format.** The Sysmon parser reads **flat, dotted keys** such as `"data.win.eventdata.image"`. The same data as nested JSON is not read.

## One return shape for every event

`parse_event` always returns the same dictionary, with `None` for what an event does not contain. Workers never need to test for missing keys.

```python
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
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/graph-ingestion/neo4j_utils/constructors/sysmon_parser.py#L292-L317"><code>sysmon_parser.py</code> · lines 292–317</a></div>

## Worked parse

Input: [`examples/sysmon-network-connect.json`](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/examples/sysmon-network-connect.json). **Verified** output:

```text
event_id     = '3'
operation    = 'create'
timestamp    = None
device       = Device(id=101, name=demo-workstation, ip=192.0.2.15)
user         = User(DEMO\analyst)
process      = Process(name=sync.exe, pid=4120, guid={aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee})
network_conn = NC(192.0.2.15:51000 → 198.51.100.24:443)
```

`timestamp` is `None` because the parser reads `@timestamp` and the fixture uses `timestamp`.
