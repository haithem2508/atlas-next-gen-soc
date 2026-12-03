"""
c4 — Relationship (Link) Creator
Consumes from link_queue. Uses the Sysmon event_id to create the precise set
of relationships for each event type, building the network fingerprint graph.

Relationship schema:
  Event 1  ProcessCreate:
      USER          -[USES]->              DEVICE
      DEVICE        -[SPAWNS]->            PROCESS
      PROCESS(parent) -[SPAWNED]->         PROCESS(child)   (if parent resolves)

  Event 3  NetworkConnect:
      PROCESS       -[INITIATES]->         NETWORK_CONNECTION
      DEVICE        -[HAS_CONNECTION]->    NETWORK_CONNECTION
      NETWORK_CONNECTION -[CONNECTS_TO]->  other NETWORK_CONNECTIONs (shared IP)

  Event 6  DriverLoad:
      DEVICE        -[LOADED_DRIVER]->     FILE

  Event 7  ImageLoad (DLL):
      PROCESS       -[LOADED_DLL]->        FILE

  Event 8  CreateRemoteThread:
      PROCESS(src)  -[INJECTED_INTO]->     PROCESS(tgt)

  Event 10 ProcessAccess:
      PROCESS(src)  -[ACCESSED_PROCESS]->  PROCESS(tgt)

  Event 11/15 FileCreate / ADS:
      PROCESS       -[CREATED_FILE]->      FILE

  Event 12 RegistryCreate:
      PROCESS       -[CREATED_REGISTRY]->  REGISTRY_KEY
      DEVICE        -[HAS_REGISTRY]->      REGISTRY_KEY

  Event 13 RegistrySetValue:
      PROCESS       -[MODIFIED_REGISTRY]-> REGISTRY_KEY

  Event 17 PipeCreate:
      PROCESS       -[CREATED_PIPE]->      PIPE

  Event 18 PipeConnect:
      PROCESS(src)  -[CONNECTED_PIPE]->    PIPE

  Event 19/20/21 WMI:
      PROCESS       -[REGISTERED_WMI]->    WMI_SUBSCRIPTION
      DEVICE        -[HAS_WMI]->           WMI_SUBSCRIPTION

  Event 22 DNSQuery:
      PROCESS       -[QUERIED_DNS]->       DNS_QUERY
      DEVICE        -[HAS_DNS]->           DNS_QUERY

  Non-Sysmon Wazuh:
      USER          -[USES]->              DEVICE
      DEVICE        -[SPAWNS]->            PROCESS
      PROCESS       -[INITIATES]->         NETWORK_CONNECTION
      DEVICE        -[HAS_CONNECTION]->    NETWORK_CONNECTION
      NETWORK_CONNECTION -[CONNECTS_TO]->  other NCs
"""

import os

import pika
import json
import time
from neo4j_utils.neo4j_search import (
    merge_link_nodes, find_node_by_guid, merge_node,
    link_user_device, link_device_process, link_parent_child_process,
    link_device_network, link_tied_networks,
)
from neo4j_utils.constructors.sysmon_parser import parse_event
from neo4j_utils.constructors.linux_parser import parse_linux_event, is_linux_log, get_linux_category, best_event_time
from neo4j_utils.neo4j_search import get_driver
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')


def _backfill_linux_rels():
    """
    Idempotent MERGE pass: create relationships for Linux nodes that were
    created before c4 had the Linux-aware dispatch (safe to re-run).
    """
    queries = [
        ("USER-USES-DEVICE",
         "MATCH (u:USER {os:'linux'}) MATCH (d:DEVICE {os:'linux'}) "
         "WHERE u.agent_id = d.agent_id MERGE (u)-[:USES]->(d) RETURN count(*) AS n"),
        ("DEVICE-SPAWNS-PROCESS",
         "MATCH (d:DEVICE {os:'linux'}) MATCH (p:PROCESS {os:'linux'}) "
         "WHERE p.agent_id = d.agent_id MERGE (d)-[:SPAWNS]->(p) RETURN count(*) AS n"),
        ("DEVICE-HAS_CONNECTION-NC",
         "MATCH (d:DEVICE {os:'linux'}) MATCH (n:NETWORK_CONNECTION {os:'linux'}) "
         "WHERE n.agent_id = d.agent_id MERGE (d)-[:HAS_CONNECTION]->(n) RETURN count(*) AS n"),
    ]
    try:
        with get_driver() as driver:
            for label, q in queries:
                result = driver.execute_query(q)
                n = result.records[0]["n"] if result.records else 0
                print(f"   🔗 backfill {label}: {n} rel(s) merged", flush=True)
    except Exception as e:
        print(f"⚠️  backfill_linux_rels error: {e}", flush=True)


def create_connection():
    max_retries = 5
    for attempt in range(max_retries):
        try:
            return pika.BlockingConnection(
                pika.ConnectionParameters(
                    host=os.getenv("RABBITMQ_HOST", "localhost"), port=int(os.getenv("RABBITMQ_PORT", "5672")),
                    credentials=pika.PlainCredentials(os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASSWORD", "guest")),
                    connection_attempts=3, retry_delay=2, heartbeat=600,
                )
            )
        except Exception as e:
            print(f"❌ Connection attempt {attempt + 1}/{max_retries} failed: {e}")
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)
    raise Exception("Failed to connect to RabbitMQ after max retries")


connection = create_connection()
channel    = connection.channel()

channel.exchange_declare(exchange='node_operations', exchange_type='direct', durable=True)
for q, rk in [
    ('link_queue',     'link'),
    ('snapshot_queue', 'snapshot'),
]:
    channel.queue_declare(queue=q, durable=True)
    channel.queue_bind(queue=q, exchange='node_operations', routing_key=rk)


def _link(a, b, rel, props, counter):
    """elementId-based MERGE for relationships where attribute-based lookup doesn't apply."""
    if a and b:
        if merge_link_nodes(a, b, rel, props):
            print(f"   🔗 {rel}")
            counter[0] += 1


def _merge_device(device):
    """Merge the event's DEVICE node and return its element ID."""
    if device and device.agent_id:
        return merge_node(device, "DEVICE", ["agent_id"])
    return None


def _attr_links(fn, counter, *args, **kwargs):
    """Call an attribute-based link function and accumulate its count."""
    cnt = fn(*args, **kwargs)
    counter[0] += cnt


def callback(ch, method, properties, body):
    try:
        message  = json.loads(body.decode())
        log_dict = message.get("raw_log", {})
        node_ids = message.get("node_ids", {})
        event_id = message.get("event_id", "") or log_dict.get("_event_id", "")

        timestamp = log_dict.get("@timestamp")
        rp        = {"since": timestamp} if timestamp else {}
        links     = [0]   # mutable counter

        is_linux = (
            log_dict.get("_os") == "linux"
            or str(event_id).startswith("linux_")
            or is_linux_log(log_dict)
        )

        print(f"🔗 [c4] event_id={event_id or 'wazuh'} os={'linux' if is_linux else 'windows'}")

        # ── Linux Wazuh events ────────────────────────────────────────────────
        if is_linux:
            device_id  = node_ids.get("device_id")
            user_id    = node_ids.get("user_id")
            process_id = node_ids.get("process_id")
            network_id = node_ids.get("network_id")
            file_id    = node_ids.get("file_id")

            # Relationship time = real event time (not ES index time)
            ev_ts = best_event_time(log_dict)
            rp    = {"since": ev_ts} if ev_ts else rp

            # An exec event means the process *ran* the file (EXECUTED); other
            # categories (file-access, etc.) mean it touched/created it.
            category = get_linux_category(log_dict)
            file_rel = "EXECUTED" if category == "exec" else "CREATED_FILE"

            # Element-ID links (direct, no attribute lookup needed)
            _link(user_id,    device_id,  "USES",          rp, links)
            _link(device_id,  process_id, "SPAWNS",        rp, links)
            _link(device_id,  network_id, "HAS_CONNECTION",rp, links)
            _link(process_id, network_id, "INITIATES",     rp, links)
            _link(process_id, file_id,    file_rel,        rp, links)
            if not process_id and file_id:
                _link(device_id, file_id, "HAS_FILE",      rp, links)

            # Attribute-based fallback: ensures USER→DEVICE wired even across restarts
            agent_id_linux = log_dict.get("agent", {}).get("id") or log_dict.get("agent.id")
            if agent_id_linux:
                _attr_links(link_user_device, links, agent_id_linux, timestamp)

            print(f"   ✅ {links[0]} linux relationship(s) created/merged")
            channel.basic_publish(
                exchange='node_operations',
                routing_key='snapshot',
                body=json.dumps({
                    "trigger_timestamp": timestamp,
                    "event_id":          event_id,
                    "node_ids":          node_ids,
                    "links_created":     links[0],
                }),
                properties=pika.BasicProperties(delivery_mode=2),
            )
            ch.basic_ack(delivery_tag=method.delivery_tag)
            return

        # ── Windows / Sysmon events ────────────────────────────────────────
        # Parse the event to get typed objects with agent_id stamped
        evt        = parse_event(log_dict)
        device     = evt["device"]
        process    = evt["process"]
        network    = evt["network_conn"]
        agent_id   = device.agent_id if device else None

        process_id = node_ids.get("process_id")
        file_id    = node_ids.get("file_id")
        reg_id     = node_ids.get("registry_id")
        dns_id     = node_ids.get("dns_id")
        pipe_id    = node_ids.get("pipe_id")
        wmi_id     = node_ids.get("wmi_id")

        # Every process observed on a device hangs off that device, whichever
        # event revealed it. The analyst queries rely on this edge.
        _link(node_ids.get("device_id"), process_id, "SPAWNS", rp, links)

        # ── Event 1: ProcessCreate ────────────────────────────────────────
        if event_id == "1":
            # Attribute-based: USER-[USES]->DEVICE, DEVICE-[SPAWNS]->PROCESS
            _attr_links(link_user_device, links, agent_id, timestamp)
            _attr_links(link_device_process, links, agent_id,
                        process_guid=process.process_guid if process else None,
                        process_name=process.process_name if process else None,
                        process_pid=process.process_pid if process else None,
                        timestamp=timestamp)
            # Parent → Child: attribute-based within same device tree
            if process and process.parent_name and process.process_name:
                _attr_links(link_parent_child_process, links, agent_id,
                            parent_name=process.parent_name,
                            child_name=process.process_name,
                            child_pid=process.process_pid,
                            timestamp=timestamp)

        # ── Event 3: NetworkConnect ───────────────────────────────────────
        elif event_id == "3":
            # Attribute-based: USER-[USES]->DEVICE, DEVICE-[CONNECT]->NC, CONN_TIED
            _attr_links(link_user_device, links, agent_id, timestamp)
            if network and network.source_ip and network.destination_ip:
                _attr_links(link_device_network, links, agent_id,
                            source_ip=network.source_ip,
                            destination_ip=network.destination_ip,
                            source_port=network.source_port,
                            destination_port=network.destination_port,
                            timestamp=timestamp)
                _attr_links(link_tied_networks, links,
                            network.source_ip, network.destination_ip,
                            network.source_port, network.destination_port,
                            timestamp)
            # PROCESS-[CONNECT]->NC uses elementIds (process+nc from same event)
            network_id = node_ids.get("network_id")
            _link(process_id, network_id, "CONNECT", rp, links)

        # ── Event 6: DriverLoad ───────────────────────────────────────────
        elif event_id == "6":
            _attr_links(link_user_device, links, agent_id, timestamp)
            _attr_links(link_device_process, links, agent_id,
                        process_guid=process.process_guid if process else None,
                        process_name=process.process_name if process else None,
                        process_pid=process.process_pid if process else None,
                        timestamp=timestamp)
            _link(node_ids.get("device_id"), file_id, "LOADED_DRIVER", rp, links)

        # ── Event 7: ImageLoad (DLL) ──────────────────────────────────────
        elif event_id == "7":
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, file_id, "LOADED_DLL", rp, links)

        # ── Events 8/10: RemoteThread / ProcessAccess (edge-only) ─────────
        elif event_id in ("8", "10"):
            src = evt.get("source_process")
            tgt = evt.get("target_process")
            src_id = find_node_by_guid(src.process_guid) if (src and src.process_guid) else None
            tgt_id = find_node_by_guid(tgt.process_guid) if (tgt and tgt.process_guid) else None

            if not src_id and src and src.process_name:
                src.agent_id = agent_id
                mk = ["process_guid"] if src.process_guid else ["agent_id", "process_name", "process_pid"]
                src_id = merge_node(src, "PROCESS", mk)
            if not tgt_id and tgt and tgt.process_name:
                tgt.agent_id = agent_id
                mk = ["process_guid"] if tgt.process_guid else ["agent_id", "process_name", "process_pid"]
                tgt_id = merge_node(tgt, "PROCESS", mk)

            rel = "INJECTED_INTO" if event_id == "8" else "ACCESSED_PROCESS"
            _link(src_id, tgt_id, rel, rp, links)
            # Edge-only events skip c2, so make sure the device exists here
            device_id = _merge_device(device)
            _link(device_id, src_id, "SPAWNS", rp, links)
            _link(device_id, tgt_id, "SPAWNS", rp, links)
            _attr_links(link_user_device, links, agent_id, timestamp)

        # ── Events 11/15: FileCreate / ADS ────────────────────────────────
        elif event_id in ("11", "15"):
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, file_id, "CREATED_FILE", rp, links)

        # ── Event 12: RegistryCreate ──────────────────────────────────────
        elif event_id == "12":
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, reg_id, "CREATED_REGISTRY", rp, links)
            _link(node_ids.get("device_id"), reg_id, "HAS_REGISTRY", rp, links)

        # ── Event 13: RegistrySetValue ────────────────────────────────────
        elif event_id == "13":
            _link(process_id, reg_id, "MODIFIED_REGISTRY", rp, links)

        # ── Event 17: PipeCreate ──────────────────────────────────────────
        elif event_id == "17":
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, pipe_id, "CREATED_PIPE", rp, links)

        # ── Event 18: PipeConnect (edge-only from c1) ─────────────────────
        elif event_id == "18":
            src    = evt.get("source_process")
            src_id = find_node_by_guid(src.process_guid) if (src and src.process_guid) else None
            if not src_id and src and src.process_name:
                src.agent_id = agent_id
                mk     = ["process_guid"] if src.process_guid else ["agent_id", "process_name", "process_pid"]
                src_id = merge_node(src, "PROCESS", mk)
            p_obj = evt.get("pipe")
            p_id  = None
            if p_obj and p_obj.pipe_name:
                p_id = merge_node(p_obj, "PIPE", ["pipe_name"])
            _link(src_id, p_id, "CONNECTED_PIPE", rp, links)
            _link(_merge_device(device), src_id, "SPAWNS", rp, links)
            _attr_links(link_user_device, links, agent_id, timestamp)

        # ── Events 19/20/21: WMI ─────────────────────────────────────────
        elif event_id in ("19", "20", "21"):
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, wmi_id, "REGISTERED_WMI", rp, links)
            _link(node_ids.get("device_id"), wmi_id, "HAS_WMI", rp, links)

        # ── Event 22: DNSQuery ────────────────────────────────────────────
        elif event_id == "22":
            _attr_links(link_user_device, links, agent_id, timestamp)
            _link(process_id, dns_id, "QUERIED_DNS", rp, links)
            _link(node_ids.get("device_id"), dns_id, "HAS_DNS", rp, links)

        # ── Non-Sysmon Wazuh ──────────────────────────────────────────────
        else:
            _attr_links(link_user_device, links, agent_id, timestamp)
            _attr_links(link_device_process, links, agent_id,
                        process_name=process.process_name if process else None,
                        process_pid=process.process_pid if process else None,
                        timestamp=timestamp)
            if network and network.source_ip and network.destination_ip:
                _attr_links(link_device_network, links, agent_id,
                            source_ip=network.source_ip,
                            destination_ip=network.destination_ip,
                            source_port=network.source_port,
                            destination_port=network.destination_port,
                            timestamp=timestamp)
                _attr_links(link_tied_networks, links,
                            network.source_ip, network.destination_ip,
                            network.source_port, network.destination_port,
                            timestamp)
            network_id = node_ids.get("network_id")
            _link(process_id, network_id, "CONNECT", rp, links)

        print(f"   ✅ {links[0]} relationship(s) created/merged")

        # Trigger snapshot
        channel.basic_publish(
            exchange='node_operations',
            routing_key='snapshot',
            body=json.dumps({
                "trigger_timestamp": timestamp,
                "event_id":          event_id,
                "node_ids":          node_ids,
                "links_created":     links[0],
            }),
            properties=pika.BasicProperties(delivery_mode=2),
        )

        ch.basic_ack(delivery_tag=method.delivery_tag)

    except Exception as e:
        print(f"❌ c4 error: {e}")
        import traceback; traceback.print_exc()
        try:
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
        except Exception:
            pass


channel.basic_qos(prefetch_count=1)
channel.basic_consume(queue='link_queue', on_message_callback=callback)

print("🔧 [c4-link] Running Linux relationship backfill...", flush=True)
_backfill_linux_rels()
print("🎯 [c4-link] Waiting for link_queue messages... (Ctrl+C to stop)")
try:
    channel.start_consuming()
except KeyboardInterrupt:
    print("\n⏹️ Shutting down c4...")
    channel.stop_consuming()
    connection.close()
except Exception as e:
    print(f"❌ Consumer error: {e}")
    connection.close()
