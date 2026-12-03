"""
Neo4j operations for the Suricata graph pipeline.

Uses MERGE everywhere to ensure the same IP / flow / signature is a single node
regardless of how many alerts reference it.  ON MATCH SET increments counters so
node degree alone becomes a hot-spot signal for the LLM.

Relationship semantics:
  (IP_Address)-[:GENERATED   {src_port, timestamp}]->(Alert)
  (IP_Address)-[:TARGETED_BY {dst_port, timestamp}]->(Alert)
  (Alert)     -[:OVER]       ->(Protocol)
  (Alert)     -[:CONTAINS]   ->(Flow)
  (Alert)     -[:TRIGGERED_ON]->(Host)
  (Alert)     -[:MATCHES     {score}]->(IOC)
  (IOC)       -[:PART_OF]    ->(Campaign)
"""

import sys
import os
from datetime import datetime

# Allow importing the shared Neo4j driver from the parent package
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from neo4j_utils.neo4j_search import get_driver


# ─────────────────────────────────────────────────────────────────────────────
# Generic helpers
# ─────────────────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.utcnow().isoformat() + "Z"


def _merge(obj, label: str, merge_keys: list) -> str:
    """
    MERGE a node from any Python object.
    merge_keys: attribute names used to identify the node.
    All non-None attributes are written via SET n += props.
    Returns elementId on success, None on failure.
    """
    props = {k: v for k, v in vars(obj).items() if v is not None}
    merge_props = {k: props[k] for k in merge_keys if k in props and props[k] is not None}

    if len(merge_props) < len(merge_keys):
        print(f"⚠️  suricata._merge: null merge key for {label} — skipping")
        return None

    pattern = ", ".join(f"{k}: ${k}" for k in merge_props)
    query = (
        f"MERGE (n:{label} {{{pattern}}}) "
        f"SET n += $set_props "
        f"RETURN elementId(n)"
    )
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **merge_props, set_props=props)
            for rec in result:
                return rec[0]
        except Exception as e:
            print(f"❌ suricata._merge {label}: {e}")
            return None


def _rel(from_id: str, to_id: str, rel: str, props: dict = None) -> bool:
    """MERGE a relationship; set properties only on CREATE."""
    if not from_id or not to_id:
        return False
    props = props or {}
    on_create = ""
    if props:
        parts = ", ".join(f"r.{k} = ${k}" for k in props)
        on_create = f" ON CREATE SET {parts}"
    query = (
        f"MATCH (a) WHERE elementId(a) = $from_id "
        f"MATCH (b) WHERE elementId(b) = $to_id "
        f"MERGE (a)-[r:{rel}]->(b)"
        f"{on_create} "
        f"RETURN elementId(r)"
    )
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, from_id=from_id, to_id=to_id, **props)
            return bool(result.records)
        except Exception as e:
            print(f"❌ suricata._rel {rel}: {e}")
            return False


# ─────────────────────────────────────────────────────────────────────────────
# IP_Address — custom MERGE that increments alert_count on every match
# ─────────────────────────────────────────────────────────────────────────────

def merge_ip(ip_obj, timestamp: str = None) -> str:
    """
    MERGE IP_Address node.
    ON MATCH: increments alert_count, updates last_seen.
    ON CREATE: sets all static properties.
    Returns elementId.
    """
    ts = timestamp or _now()
    static = {k: v for k, v in vars(ip_obj).items() if v is not None}

    query = """
    MERGE (ip:IP_Address {address: $address})
    ON CREATE SET ip += $static, ip.alert_count = 1,  ip.last_seen = $ts
    ON MATCH  SET ip.alert_count = ip.alert_count + 1, ip.last_seen = $ts
    RETURN elementId(ip)
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, address=ip_obj.address,
                                          static=static, ts=ts)
            for rec in result:
                return rec[0]
        except Exception as e:
            print(f"❌ merge_ip({ip_obj.address}): {e}")
            return None


# ─────────────────────────────────────────────────────────────────────────────
# Simple node merges (delegate to generic helper)
# ─────────────────────────────────────────────────────────────────────────────

def merge_host(host_obj) -> str:
    return _merge(host_obj, "Host", ["agent_id"])


def merge_port(port_obj) -> str:
    return _merge(port_obj, "Port", ["number", "transport"])


def merge_protocol(proto_obj) -> str:
    return _merge(proto_obj, "Protocol", ["proto_name"])


def merge_flow(flow_obj) -> str:
    return _merge(flow_obj, "Flow", ["flow_id"])


def merge_alert(alert_obj) -> str:
    return _merge(alert_obj, "Alert", ["alert_id"])


def merge_ioc(ioc_obj) -> str:
    return _merge(ioc_obj, "IOC", ["value"])


def merge_campaign(campaign_obj) -> str:
    return _merge(campaign_obj, "Campaign", ["campaign_name"])


# ─────────────────────────────────────────────────────────────────────────────
# Relationship creators
# ─────────────────────────────────────────────────────────────────────────────

def link_ip_generated(src_ip_id: str, alert_id: str,
                      src_port: int, timestamp: str = None) -> bool:
    """(IP_Address)-[:GENERATED {src_port, timestamp}]->(Alert)"""
    return _rel(src_ip_id, alert_id, "GENERATED",
                {"src_port": src_port, "timestamp": timestamp or _now()})


def link_ip_targeted_by(dst_ip_id: str, alert_id: str,
                        dst_port: int, timestamp: str = None) -> bool:
    """(IP_Address)-[:TARGETED_BY {dst_port, timestamp}]->(Alert)"""
    return _rel(dst_ip_id, alert_id, "TARGETED_BY",
                {"dst_port": dst_port, "timestamp": timestamp or _now()})


def link_alert_over(alert_id: str, proto_id: str) -> bool:
    """(Alert)-[:OVER]->(Protocol)"""
    return _rel(alert_id, proto_id, "OVER")


def link_alert_contains(alert_id: str, flow_id: str) -> bool:
    """(Alert)-[:CONTAINS]->(Flow)"""
    return _rel(alert_id, flow_id, "CONTAINS")


def link_alert_host(alert_id: str, host_id: str) -> bool:
    """(Alert)-[:TRIGGERED_ON]->(Host)"""
    return _rel(alert_id, host_id, "TRIGGERED_ON")


def link_alert_ioc(alert_id: str, ioc_id: str, score: float = 1.0) -> bool:
    """(Alert)-[:MATCHES {score}]->(IOC)"""
    return _rel(alert_id, ioc_id, "MATCHES", {"score": score})


def link_ioc_campaign(ioc_id: str, campaign_id: str) -> bool:
    """(IOC)-[:PART_OF]->(Campaign)"""
    return _rel(ioc_id, campaign_id, "PART_OF")
