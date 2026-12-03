"""
Suricata EVE event parser.

Handles both ECS-mapped fields (from Filebeat Suricata module → Logstash)
and raw EVE JSON field paths as fallback.

Only "alert" event_type events create Alert nodes.  Other event types
(flow, dns, http, tls, stats) are silently skipped — return None.
"""

from typing import Optional, Dict, Any
from .models import IpAddress, Host, Port, Protocol, Flow, Alert


def _get(d: dict, *keys, default=None):
    """
    Try multiple key paths, return first non-None value.
    Handles both:
    - Flat dot-notation keys (Logstash output): {"source.ip": "1.2.3.4"}
    - Nested dicts: {"source": {"ip": "1.2.3.4"}}
    """
    for key in keys:
        # Try flat key first (Logstash flattens everything)
        val = d.get(key)
        if val is not None:
            return val
        # Try nested traversal
        parts = key.split(".")
        if len(parts) > 1:
            val = d
            for p in parts:
                if not isinstance(val, dict):
                    val = None
                    break
                val = val.get(p)
            if val is not None:
                return val
    return default


def _int(v, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def is_alert_event(log: dict) -> bool:
    event_type = _get(log,
                      "suricata.eve.event_type",
                      "event.type",
                      "data.suricata.event_type")
    if event_type is None:
        return False
    if isinstance(event_type, list):
        return "alert" in event_type
    return str(event_type).lower() == "alert"


def parse_suricata_event(log: dict) -> Optional[Dict[str, Any]]:
    """
    Parse a flattened Logstash/ECS Suricata event dict.

    Returns a structured dict with typed model objects, or None if the
    event is not an alert type.

    Returned keys:
        timestamp, alert, src_ip, dst_ip, src_port_obj, dst_port_obj,
        transport_proto, app_proto, flow, host
    """
    if not is_alert_event(log):
        return None

    timestamp = _get(log, "@timestamp", "timestamp")

    # ── Source / Destination ─────────────────────────────────────────────
    src_ip_str = _get(log, "source.ip",      "data.suricata.src_ip",  "src_ip")
    dst_ip_str = _get(log, "destination.ip", "data.suricata.dest_ip", "dest_ip")
    src_port   = _int(_get(log, "source.port",      "data.suricata.src_port"))
    dst_port   = _int(_get(log, "destination.port", "data.suricata.dest_port"))

    if not src_ip_str or not dst_ip_str:
        return None

    src_ip = IpAddress(src_ip_str)
    dst_ip = IpAddress(dst_ip_str)

    # ── Protocols ────────────────────────────────────────────────────────
    transport_str = _get(log, "network.transport",
                         "data.suricata.proto", "proto", default="tcp")
    app_proto_str = _get(log, "network.protocol",
                         "data.suricata.app_proto", "app_proto")

    transport_proto = Protocol(transport_str, layer="transport")
    app_proto       = Protocol(app_proto_str, layer="application") if app_proto_str else None

    src_port_obj = Port(src_port, transport_str) if src_port else None
    dst_port_obj = Port(dst_port, transport_str) if dst_port else None

    # ── Alert ────────────────────────────────────────────────────────────
    signature    = _get(log,
                        "suricata.eve.alert.signature",
                        "data.suricata.alert.signature",
                        "rule.name",
                        default="Unknown Signature")
    signature_id = _int(_get(log,
                             "suricata.eve.alert.signature_id",
                             "data.suricata.alert.signature_id",
                             "rule.id"))
    severity     = _int(_get(log,
                             "suricata.eve.alert.severity",
                             "data.suricata.alert.severity",
                             "event.severity"), default=3)
    category     = _get(log,
                        "suricata.eve.alert.category",
                        "data.suricata.alert.category",
                        "rule.category")
    action       = _get(log,
                        "suricata.eve.alert.action",
                        "data.suricata.alert.action",
                        "event.action", default="allowed")

    flow_id_raw  = _get(log,
                        "suricata.eve.flow_id",
                        "data.suricata.flow_id",
                        "flow.id")
    flow_id      = str(flow_id_raw) if flow_id_raw else f"{src_ip_str}:{src_port}-{dst_ip_str}:{dst_port}"
    alert_id     = f"{flow_id}:{signature_id}" if signature_id else f"{flow_id}:{signature[:40]}"

    alert = Alert(
        alert_id     = alert_id,
        signature    = signature,
        severity     = severity,
        category     = category,
        action       = str(action).lower(),
        timestamp    = timestamp,
        signature_id = signature_id or None,
    )

    # ── Flow ─────────────────────────────────────────────────────────────
    flow = Flow(
        flow_id        = flow_id,
        start_ts       = _get(log, "suricata.eve.flow.start",
                               "data.suricata.flow.start"),
        state          = _get(log, "suricata.eve.flow.state",
                               "data.suricata.flow.state"),
        pkts_toserver  = _int(_get(log, "suricata.eve.flow.pkts_toserver",
                                   "data.suricata.flow.pkts_toserver")),
        pkts_toclient  = _int(_get(log, "suricata.eve.flow.pkts_toclient",
                                   "data.suricata.flow.pkts_toclient")),
        bytes_toserver = _int(_get(log, "suricata.eve.flow.bytes_toserver",
                                   "data.suricata.flow.bytes_toserver")),
        bytes_toclient = _int(_get(log, "suricata.eve.flow.bytes_toclient",
                                   "data.suricata.flow.bytes_toclient")),
    )

    # ── Host ─────────────────────────────────────────────────────────────
    agent_id = _get(log, "agent.id", "host.id")
    hostname = _get(log, "agent.name", "host.name", "hostname")
    host     = Host(agent_id=agent_id, hostname=hostname or "unknown") if agent_id else None

    return {
        "timestamp":       timestamp,
        "alert":           alert,
        "src_ip":          src_ip,
        "dst_ip":          dst_ip,
        "src_port":        src_port,
        "dst_port":        dst_port,
        "src_port_obj":    src_port_obj,
        "dst_port_obj":    dst_port_obj,
        "transport_proto": transport_proto,
        "app_proto":       app_proto,
        "flow":            flow,
        "host":            host,
    }
