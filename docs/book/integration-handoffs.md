# TheHive, reputation and containment

```mermaid
flowchart LR
  G["graph evidence"] --> L["analyst model"]
  L --> R["check_ip_reputation<br/>AbuseIPDB"]
  L --> H["create_thehive_alert / case"]
  L --> B["block_ip<br/>firewall webhook"]
  H --> I["observables + PNG graph"]
```

## Cases and alerts

| | Alert | Case |
| --- | --- | --- |
| Intended for | Single or unconfirmed finding | Confirmed, multi-asset incident |
| Observables | In the creation request | Posted one by one |
| Graph PNG | Attached afterwards | Attached afterwards |

The adapters expect messy model output and normalize it:

```python
# ── Coerce model outputs that arrive in wrong types ───────────────────────
if isinstance(observables, str):
    try:    observables = json.loads(observables)
    except: observables = []
if isinstance(severity, str):
    severity = {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity.lower(), 2)
if not isinstance(severity, int) or severity not in (1, 2, 3, 4):
    severity = 2
if isinstance(tlp, str):
    tlp = int(tlp) if tlp.isdigit() else None
if isinstance(pap, str):
    pap = int(pap) if pap.isdigit() else None
# Strip <parameter ...> fragments that qwen3 occasionally injects
_param_re = re.compile(r'",?\s*\n?<parameter[^>]*>[^<]*', re.DOTALL)
description = _param_re.sub("", description or "").rstrip('"\n ,') or title
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/SuffleMicroTools.py#L535-L549"><code>SuffleMicroTools.py</code> · lines 535–549</a></div>

The description is built as structured Markdown: attack chain, IOC table, ATT&CK mapping, classification (severity, TLP, PAP) and a response checklist tailored to the observable types. A Graphviz image is rendered from the observables:

```python
# Incident node
dot.node(
    "__INC__",
    label=f"INCIDENT\\n{sev_label}",
    shape="diamond",
    fillcolor=sev_color,
    fontcolor="white",
    color=sev_color,
    fontsize="11",
    fontname="Helvetica-Bold",
    width="1.2",
)

# Observable nodes + edges
for i, obs in enumerate(observables):
    dtype = obs.get("dataType", "other")
    data  = obs.get("data", "")
    msg   = obs.get("message", "")
    cfg   = _TYPE_CFG.get(dtype, _DEFAULT_CFG)

    short_val = (data[:30] + "...") if len(data) > 30 else data
    node_label = f"{cfg['label']}\\n{short_val}"

    fill   = _TYPE_DOT_COLOR.get(dtype, "#f2f3f4")
    border = _TYPE_DOT_BORDER.get(dtype, "#626567")

    nid = f"obs_{i}"
    dot.node(nid, label=node_label, fillcolor=fill, color=border, fontcolor="#1a1a1a")

    edge_label = msg[:22] if msg else dtype
    dot.edge("__INC__", nid, label=edge_label, color=border, fontcolor="#555555")
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/SuffleMicroTools.py#L163-L193"><code>SuffleMicroTools.py</code> · lines 163–193</a></div>

The image draws what was **submitted**. It is not queried from Neo4j.

### Confirm success

Check the returned case ID, each entry in `observables_added` and `graph_attached`. A case can exist while an observable or image upload failed, so look it up before retrying.

## Reputation

```python
confidence    = report.get("abuseConfidenceScore", "N/A")
total_reports = report.get("totalReports", "N/A")
country       = report.get("countryCode", "N/A")
domain        = report.get("domain", "N/A")
is_tor        = report.get("isTor", False)
whitelisted   = report.get("isWhitelisted", False)
last_reported = report.get("lastReportedAt", "N/A")
isp           = report.get("isp", "N/A")
usage_type    = report.get("usageType", "N/A")

if confidence == "N/A":
    verdict = "Unknown"
elif confidence <= 25:
    verdict = "Likely Clean"
elif confidence <= 50:
    verdict = "Suspicious"
elif confidence <= 75:
    verdict = "Likely Malicious"
else:
    verdict = "Malicious"
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/scanIp.py#L50-L69"><code>scanIp.py</code> · lines 50–69</a></div>

## Containment

```python
url = os.getenv("FIREWALL_BLOCK_URL")
if not url:
    raise RuntimeError("FIREWALL_BLOCK_URL is required to block an IP")

payload = {"ip": ip}

headers = {"Content-Type": "application/json"}
response = requests.post(url, data=json.dumps(payload), headers=headers, verify=False)
response.raise_for_status()
return response.json()
```
<div class="src"><a href="https://github.com/haithem2508/atlas-next-gen-soc/blob/main/services/analyst/AtlasTooling/BlockIP.py#L35-L44"><code>BlockIP.py</code> · lines 35–44</a></div>

> **Safety.** `block_ip` changes real network state, is offered to the model on every turn, asks for no confirmation and disables TLS verification. Leave `FIREWALL_BLOCK_URL` unset unless a human approval step sits behind it. TheHive and Shuffle clients also skip certificate verification.
