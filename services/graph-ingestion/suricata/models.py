"""
Suricata graph node models.

Node labels and their merge keys:
  IP_Address   → address
  Host         → agent_id
  Port         → (number, transport)
  Protocol     → proto_name
  Flow         → flow_id
  Alert        → alert_id  (= flow_id + ":" + signature_id)
  IOC          → value
  Campaign     → campaign_name
"""

import ipaddress
from typing import Optional


def _ip_version(ip_str: str) -> int:
    try:
        return ipaddress.ip_address(ip_str).version
    except Exception:
        return 4


def _is_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except Exception:
        return False


class IpAddress:
    """Represents a unique IP seen in Suricata traffic."""

    def __init__(self, address: str, asn: Optional[str] = None,
                 reputation_score: float = 0.0):
        self.address          = address          # merge key
        self.name             = address          # Neo4j Browser caption
        self.version          = _ip_version(address)
        self.is_private       = _is_private(address)
        self.asn              = asn
        self.reputation_score = reputation_score

    def __repr__(self):
        return f"IpAddress({self.address})"


class Host:
    """Maps to an asset in the network (Wazuh agent or static inventory)."""

    def __init__(self, agent_id: str, hostname: str):
        self.agent_id = agent_id   # merge key
        self.hostname = hostname
        self.name     = hostname   # Neo4j Browser caption

    def __repr__(self):
        return f"Host({self.hostname})"


class Port:
    """A transport port number with its protocol."""

    def __init__(self, number: int, transport: str):
        self.number    = number
        self.transport = (transport or "tcp").lower()
        self.name      = f"{number}/{self.transport}"  # e.g. "443/tcp"

    def __repr__(self):
        return f"Port({self.name})"


class Protocol:
    """Network or application protocol node."""

    def __init__(self, proto_name: str, layer: Optional[str] = None):
        self.proto_name = (proto_name or "unknown").lower()  # merge key
        self.layer      = layer   # "transport" | "application"
        self.name       = self.proto_name  # Neo4j Browser caption

    def __repr__(self):
        return f"Protocol({self.proto_name})"


class Flow:
    """Network flow telemetry from Suricata."""

    def __init__(self, flow_id: str,
                 start_ts: Optional[str] = None,
                 state: Optional[str] = None,
                 pkts_toserver: int = 0, pkts_toclient: int = 0,
                 bytes_toserver: int = 0, bytes_toclient: int = 0):
        self.flow_id       = flow_id   # merge key
        self.start_ts      = start_ts
        self.state         = state
        self.pkts_toserver  = pkts_toserver
        self.pkts_toclient  = pkts_toclient
        self.bytes_toserver = bytes_toserver
        self.bytes_toclient = bytes_toclient
        self.name           = flow_id  # Neo4j Browser caption

    def __repr__(self):
        return f"Flow({self.flow_id})"


class Alert:
    """A Suricata IDS/IPS alert (one per signature trigger per flow)."""

    def __init__(self, alert_id: str, signature: str, severity: int,
                 category: Optional[str] = None,
                 action: str = "allowed",
                 timestamp: Optional[str] = None,
                 signature_id: Optional[int] = None):
        self.alert_id     = alert_id     # merge key  (flow_id + ":" + signature_id)
        self.signature    = signature
        self.severity     = severity     # 1 (high) – 3 (low)
        self.category     = category or "unknown"
        self.action       = action       # "allowed" | "blocked"
        self.timestamp    = timestamp
        self.signature_id = signature_id
        self.name         = signature    # Neo4j Browser caption

    def __repr__(self):
        return f"Alert(sig={self.signature}, sev={self.severity})"


class IOC:
    """Threat intelligence indicator of compromise."""

    def __init__(self, value: str, ioc_type: str,
                 feed_name: Optional[str] = None):
        self.value     = value       # merge key
        self.ioc_type  = ioc_type    # "ip" | "domain" | "hash"
        self.feed_name = feed_name
        self.name      = value       # Neo4j Browser caption

    def __repr__(self):
        return f"IOC({self.ioc_type}:{self.value})"


class Campaign:
    """A named threat actor / MITRE tactic cluster grouping IOCs."""

    def __init__(self, campaign_name: str,
                 actor: Optional[str] = None,
                 tactic: Optional[str] = None):
        self.campaign_name = campaign_name  # merge key
        self.actor         = actor
        self.tactic        = tactic
        self.name          = campaign_name  # Neo4j Browser caption

    def __repr__(self):
        return f"Campaign({self.campaign_name})"
