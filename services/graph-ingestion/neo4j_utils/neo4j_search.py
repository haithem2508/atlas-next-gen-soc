
import os
from neo4j import GraphDatabase
from contextlib import contextmanager
from datetime import datetime


URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
AUTH = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", ""))

@contextmanager
def get_driver():
    """Context manager to open a Neo4j driver and close it automatically."""
    driver = GraphDatabase.driver(URI, auth=AUTH)
    try:
        driver.verify_connectivity()
        yield driver
    finally:
        driver.close()

def is_connected():
    """Check Neo4j connectivity by running a simple query."""
    with get_driver() as driver:
        try:
            result = driver.execute_query("RETURN 1 AS test")
            records = list(result)  # convert EagerResult to a list
            # Each record is tuple-like, access by index
            print("Connection successful, test value:", records[0][0])
        except Exception as e:
            print("Connection failed:", e)

def create_node(obj, label: str)->str:
    """
    Create a Neo4j node from any Python object.
    Works with Neo4j 5 driver.
    """
    properties = vars(obj)  # convert object attributes to dict

    query = f"CREATE (n:{label} $props) RETURN elementId(n) "

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, props=properties)
            if result.records:
                return result.records[0][0]
        except Exception as e:
            print(f"Failed to create node: {e}")

def is_node_found(obj, label: str, search_keys: list) -> str:



    """
    Check if a node exists in Neo4j based on specific attributes of a Python object.

    Args:
        obj: Python object with attributes.
        label: Node label to search for.
        search_keys: List of attribute names to use for the search.

    Returns:
        Element ID (string) if node exists, otherwise None.
    """
    # Build a dict with only the keys used for search
    search_props = {key: getattr(obj, key) for key in search_keys}

    # Build dynamic WHERE clause
    where_clauses = [f"n.{key} = ${key}" for key in search_props]
    where_str = " AND ".join(where_clauses)

    query = f"MATCH (n:{label}) WHERE {where_str} RETURN elementId(n) AS element_id LIMIT 1"

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **search_props)
            records = result.records  # Get records from EagerResult
            
            if records:  # If any records found
                element_id = records[0]["element_id"]
                print(f"Node found with element_id: {element_id}")
                return element_id  # Return the element ID
            else:
                print(f"Node not found")
                return None
            
        except Exception as e:
            print(f"❌ Couldn't execute the query: {e}")
            return None
         
def update_node_by_id(element_id: str, updates: dict) -> bool:
    """
    Update a Neo4j node by its element ID.
    
    Args:
        element_id: The Neo4j element ID of the node to update.
        updates: Dictionary of property keys and values to update.
    
    Returns:
        True if update successful, False otherwise.
    """
    if not updates:
        print("No updates provided")
        return False
    
    # Build SET clause dynamically
    set_clauses = [f"n.{key} = ${key}" for key in updates.keys()]
    set_str = ", ".join(set_clauses)
    
    query = f"MATCH (n) WHERE elementId(n) = $element_id SET {set_str} RETURN elementId(n)"
    
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, element_id=element_id, **updates)
            records = result.records
            
            if records:
                print(f"Node updated successfully: {element_id}")
                return True
            else:
                print(f"Node not found with element_id: {element_id}")
                return False
                
        except Exception as e:
            print(f"❌ Failed to update node: {e}")
            return False

def update_node_by_ip(ip_value: str, ip_type: str, updates: dict) -> bool:
    """
    Update a Neo4j node by IP address (source or destination).
    
    Args:
        ip_value: The IP address to search for.
        ip_type: Either "source" or "destination" to specify which IP property to match.
        updates: Dictionary of property keys and values to update.
    
    Returns:
        True if update successful, False otherwise.
    """
    if ip_type not in ["source", "destination"]:
        print("ip_type must be 'source' or 'destination'")
        return False
    
    if not updates:
        print("No updates provided")
        return False
    
    # Build SET clause dynamically
    set_clauses = [f"n.{key} = ${key}" for key in updates.keys()]
    set_str = ", ".join(set_clauses)
    
    ip_property = f"ip_{ip_type}"
    query = f"MATCH (n) WHERE n.{ip_property} = $ip_value SET {set_str} RETURN elementId(n)"
    
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, ip_value=ip_value, **updates)
            records = result.records
            
            if records:
                print(f"Node(s) updated successfully for {ip_type} IP: {ip_value}")
                return True
            else:
                print(f"No node found with {ip_type} IP: {ip_value}")
                return False
                
        except Exception as e:
            print(f"❌ Failed to update node by IP: {e}")
            return False

def link_nodes(from_node_id: str, to_node_id: str, relationship: str, rel_properties: dict = None) -> bool:
    """
    Create a relationship between two nodes in Neo4j.
    
    Args:
        from_node_id: Element ID of the source node.
        to_node_id: Element ID of the target node.
        relationship: The relationship type/name (e.g., "CONNECTED_TO", "OWNS").
        rel_properties: Optional dictionary of relationship properties/attributes.
    
    Returns:
        True if relationship created successfully, False otherwise.
    """
    if not from_node_id or not to_node_id or not relationship:
        print("Missing required parameters: from_node_id, to_node_id, or relationship")
        return False
    
    rel_properties = rel_properties or {}
    
    # Build SET clause for relationship properties if any
    set_clause = ""
    if rel_properties:
        set_clauses = [f"r.{key} = ${key}" for key in rel_properties.keys()]
        set_clause = f" SET {', '.join(set_clauses)}"
    
    query = f"MATCH (from_n) WHERE elementId(from_n) = $from_node_id MATCH (to_n) WHERE elementId(to_n) = $to_node_id CREATE (from_n)-[r:{relationship}]->(to_n){set_clause} RETURN elementId(r)"
    
    with get_driver() as driver:
        try:
            params = {
                "from_node_id": from_node_id,
                "to_node_id": to_node_id,
                **rel_properties
            }
            result = driver.execute_query(query, **params)
            records = result.records
            
            if records:
                print(f"✓ Relationship '{relationship}' created: {from_node_id} -> {to_node_id}")
                return True
            else:
                print(f"Failed to create relationship between nodes")
                return False
                
        except Exception as e:
            print(f"❌ Failed to link nodes: {e}")
            return False

def get_graph_snapshot(limit: int = 1000) -> dict:
    """
    Get a snapshot of the entire graph in JSON format without being harsh on the database.
    Uses efficient pagination and limits to maintain performance.
    
    Args:
        limit: Maximum number of nodes to retrieve (default 1000 for performance).
    
    Returns:
        Dictionary containing nodes and relationships in JSON format, or None on error.
    """
    with get_driver() as driver:
        try:
            # Fetch nodes efficiently with limit
            node_query = f"""
            MATCH (n)
            RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS properties
            LIMIT {limit}
            """
            
            nodes_result = driver.execute_query(node_query)
            nodes_list = []
            node_ids = set()
            
            for record in nodes_result.records:
                node_id = record["id"]
                node_ids.add(node_id)
                node_data = {
                    "id": node_id,
                    "labels": record["labels"],
                    "properties": record["properties"]
                }
                nodes_list.append(node_data)
            
            # Fetch relationships between the nodes
            rel_query = """
            MATCH (from_n)-[r]->(to_n)
            WHERE elementId(from_n) IN $node_ids AND elementId(to_n) IN $node_ids
            RETURN elementId(r) AS id, type(r) AS type, 
                   elementId(from_n) AS from_id, elementId(to_n) AS to_id,
                   properties(r) AS properties
            """
            
            rel_result = driver.execute_query(rel_query, node_ids=list(node_ids))
            relationships_list = []
            
            for record in rel_result.records:
                rel_data = {
                    "id": record["id"],
                    "type": record["type"],
                    "from": record["from_id"],
                    "to": record["to_id"],
                    "properties": record["properties"]
                }
                relationships_list.append(rel_data)
            
            # Return as JSON structure
            graph_snapshot = {
                "nodes": nodes_list,
                "relationships": relationships_list,
                "metadata": {
                    "total_nodes": len(nodes_list),
                    "total_relationships": len(relationships_list),
                    "snapshot_timestamp": str(__import__('datetime').datetime.now())
                }
            }
            
            print(f"✓ Graph snapshot retrieved: {len(nodes_list)} nodes, {len(relationships_list)} relationships")
            return graph_snapshot
            
        except Exception as e:
            print(f"❌ Failed to retrieve graph snapshot: {e}")
            return None

def export_graph_to_json(filename: str = "graph_snapshot.json", limit: int = 1000) -> bool:
    """
    Export the graph snapshot to a JSON file.
    
    Args:
        filename: Output JSON filename (default: graph_snapshot.json).
        limit: Maximum number of nodes to retrieve (default 1000).
    
    Returns:
        True if export successful, False otherwise.
    """
    import json
    
    try:
        snapshot = get_graph_snapshot(limit=limit)
        
        if snapshot is None:
            return False
        
        with open(filename, 'w') as f:
            json.dump(snapshot, f, indent=2, default=str)
        
        print(f"✓ Graph exported to {filename}")
        return True
        
    except Exception as e:
        print(f"❌ Failed to export graph: {e}")
        return False


def merge_node(obj, label: str, merge_keys: list) -> str:
    """
    MERGE a Neo4j node — create if not exists, update in place if found.
    merge_keys: attributes used to identify the node uniquely (must not be None).
    All other non-None attributes are written via SET n += props.
    Returns element ID on success, None on failure.
    """
    properties = vars(obj)

    merge_props = {k: properties[k] for k in merge_keys
                   if k in properties and properties[k] is not None}

    if len(merge_props) < len(merge_keys):
        print(f"⚠️  merge_node: one or more merge keys are None for {label} — skipping")
        return None

    # All non-None properties (including merge keys) for the SET clause
    set_props = {k: v for k, v in properties.items() if v is not None}

    merge_pattern = ", ".join(f"{k}: ${k}" for k in merge_props)
    query = (
        f"MERGE (n:{label} {{{merge_pattern}}}) "
        f"ON CREATE SET n += $set_props, n.created_at = datetime() "
        f"ON MATCH SET n += $set_props "
        f"RETURN elementId(n)"
    )

    params = {**merge_props, "set_props": set_props}

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            if result.records:
                return result.records[0][0]
        except Exception as e:
            print(f"❌ Failed to merge {label} node: {e}")
            return None


def merge_link_nodes(from_node_id: str, to_node_id: str,
                     relationship: str, rel_properties: dict = None) -> bool:
    """
    MERGE a relationship between two nodes (avoids duplicates).
    rel_properties are set only on CREATE (preserves original timestamps on re-encounter).
    Returns True if relationship exists/was created, False on failure.
    """
    if not from_node_id or not to_node_id or not relationship:
        print("merge_link_nodes: missing from_node_id, to_node_id, or relationship")
        return False

    rel_properties = rel_properties or {}

    on_create_clause = ""
    if rel_properties:
        set_parts = ", ".join(f"r.{k} = ${k}" for k in rel_properties)
        on_create_clause = f" ON CREATE SET {set_parts}"

    query = (
        f"MATCH (a) WHERE elementId(a) = $from_node_id "
        f"MATCH (b) WHERE elementId(b) = $to_node_id "
        f"MERGE (a)-[r:{relationship}]->(b)"
        f"{on_create_clause} "
        f"RETURN elementId(r)"
    )

    with get_driver() as driver:
        try:
            params = {"from_node_id": from_node_id, "to_node_id": to_node_id,
                      **rel_properties}
            result = driver.execute_query(query, **params)
            return bool(result.records)
        except Exception as e:
            print(f"❌ Failed to merge {relationship} relationship: {e}")
            return False


def link_related_networks(network_id: str) -> int:
    """
    Link a NETWORK_CONNECTION node to all existing NETWORK_CONNECTION nodes
    that share a source or destination IP (any direction).
    Uses MERGE to avoid duplicate CONNECTS_TO relationships.
    Returns count of relationships created or matched.
    """
    query = """
    MATCH (a:NETWORK_CONNECTION) WHERE elementId(a) = $network_id
    MATCH (b:NETWORK_CONNECTION)
    WHERE elementId(b) <> $network_id
      AND (b.source_ip = a.source_ip
           OR b.destination_ip = a.destination_ip
           OR b.source_ip = a.destination_ip
           OR b.destination_ip = a.source_ip)
    MERGE (a)-[r:CONNECTS_TO]->(b)
    RETURN count(r) AS cnt
    """

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, network_id=network_id)
            records = result.records
            cnt = records[0]["cnt"] if records else 0
            if cnt > 0:
                print(f"✓ Linked {cnt} related NETWORK_CONNECTION(s) to {network_id}")
            return cnt
        except Exception as e:
            print(f"❌ Failed to link related networks: {e}")
            return 0


def delete_node(element_id: str) -> bool:
    """
    DETACH DELETE a node and all its relationships by element ID.
    Used for process termination, file deletion, registry deletion, etc.
    Returns True if a node was deleted, False if not found or on error.
    """
    if not element_id:
        return False

    query = (
        "MATCH (n) WHERE elementId(n) = $element_id "
        "DETACH DELETE n "
        "RETURN count(*) AS deleted"
    )

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, element_id=element_id)
            records = result.records
            deleted = records[0]["deleted"] if records else 0
            if deleted:
                print(f"🗑  Node deleted: {element_id}")
            else:
                print(f"⚠️  Node not found for deletion: {element_id}")
            return bool(deleted)
        except Exception as e:
            print(f"❌ Failed to delete node {element_id}: {e}")
            return False


def find_node_by_guid(process_guid: str) -> str:
    """
    Find a PROCESS node by its Sysmon process_guid.
    Returns element ID string if found, None otherwise.
    Used by terminate (event 5) and edge-only events (8, 10).
    """
    if not process_guid:
        return None

    query = (
        "MATCH (n:PROCESS {process_guid: $guid}) "
        "RETURN elementId(n) AS id LIMIT 1"
    )

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, guid=process_guid)
            records = result.records
            if records:
                return records[0]["id"]
            return None
        except Exception as e:
            print(f"❌ Failed to find process by guid {process_guid}: {e}")
            return None


def find_node_by_key(label: str, key: str, value) -> str:
    """
    Generic single-key lookup. Returns element ID or None.
    Examples:
        find_node_by_key("FILE", "path", "C:\\Windows\\system32\\cmd.exe")
        find_node_by_key("REGISTRY_KEY", "key_path", "HKLM\\Software\\...")
    """
    if value is None:
        return None

    query = (
        f"MATCH (n:{label} {{{key}: $value}}) "
        f"RETURN elementId(n) AS id LIMIT 1"
    )

    with get_driver() as driver:
        try:
            result = driver.execute_query(query, value=value)
            records = result.records
            return records[0]["id"] if records else None
        except Exception as e:
            print(f"❌ find_node_by_key({label}.{key}={value}): {e}")
            return None


def link_user_device(agent_id: str, timestamp=None) -> int:
    """
    MERGE USER-[USES]->DEVICE for all users sharing the same agent_id as the device.
    Returns count of relationships created/matched.
    """
    if not agent_id:
        return 0
    ts = timestamp or str(datetime.now())
    query = """
    MATCH (u:USER {agent_id: $agent_id})
    MATCH (d:DEVICE {agent_id: $agent_id})
    MERGE (u)-[r:USES]->(d)
    ON CREATE SET r.since = $ts
    RETURN count(r) AS cnt
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, agent_id=agent_id, ts=ts)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ USER-[USES]->DEVICE (agent_id={agent_id}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_user_device: {e}")
            return 0


def link_device_process(agent_id: str, process_guid=None, process_name=None,
                        process_pid=None, timestamp=None) -> int:
    """
    MERGE DEVICE-[SPAWNS]->PROCESS for nodes sharing the same agent_id.
    Uses process_guid for precision when available, falls back to name+pid, then agent_id only.
    Returns count of relationships created/matched.
    """
    if not agent_id:
        return 0
    ts = timestamp or str(datetime.now())
    if process_guid:
        query = """
        MATCH (d:DEVICE {agent_id: $agent_id})
        MATCH (p:PROCESS {process_guid: $process_guid})
        MERGE (d)-[r:SPAWNS]->(p)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, process_guid=process_guid, ts=ts)
    elif process_name is not None and process_pid is not None:
        query = """
        MATCH (d:DEVICE {agent_id: $agent_id})
        MATCH (p:PROCESS {agent_id: $agent_id, process_name: $process_name, process_pid: $process_pid})
        MERGE (d)-[r:SPAWNS]->(p)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, process_name=process_name,
                      process_pid=process_pid, ts=ts)
    else:
        query = """
        MATCH (d:DEVICE {agent_id: $agent_id})
        MATCH (p:PROCESS {agent_id: $agent_id})
        MERGE (d)-[r:SPAWNS]->(p)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, ts=ts)
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ DEVICE-[SPAWNS]->PROCESS (agent_id={agent_id}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_device_process: {e}")
            return 0


def link_parent_child_process(agent_id: str, parent_name: str, child_name: str,
                               child_pid=None, timestamp=None) -> int:
    """
    MERGE PROCESS(parent)-[SPAWNS]->PROCESS(child) within the same device tree.
    parent_name must match a PROCESS node with same agent_id.
    child must also have parent_name attribute set to parent_name.
    Returns count of relationships created/matched.
    """
    if not agent_id or not parent_name or not child_name:
        return 0
    ts = timestamp or str(datetime.now())
    if child_pid is not None:
        query = """
        MATCH (parent:PROCESS {agent_id: $agent_id, process_name: $parent_name})
        MATCH (child:PROCESS {agent_id: $agent_id, process_name: $child_name,
                              process_pid: $child_pid})
        WHERE elementId(parent) <> elementId(child)
        MERGE (parent)-[r:SPAWNS]->(child)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, parent_name=parent_name,
                      child_name=child_name, child_pid=child_pid, ts=ts)
    else:
        query = """
        MATCH (parent:PROCESS {agent_id: $agent_id, process_name: $parent_name})
        MATCH (child:PROCESS {agent_id: $agent_id, process_name: $child_name})
        WHERE child.parent_name = $parent_name
          AND elementId(parent) <> elementId(child)
        MERGE (parent)-[r:SPAWNS]->(child)
        ON CREATE SET r.since = $ts
        RETURN count(r) AS cnt
        """
        params = dict(agent_id=agent_id, parent_name=parent_name,
                      child_name=child_name, ts=ts)
    with get_driver() as driver:
        try:
            result = driver.execute_query(query, **params)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ PROCESS-[SPAWNS]->PROCESS ({parent_name}->{child_name}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_parent_child_process: {e}")
            return 0


def link_device_network(agent_id: str, source_ip: str, destination_ip: str,
                        source_port: int = 0, destination_port: int = 0,
                        timestamp=None) -> int:
    """
    MERGE DEVICE-[CONNECT]->NETWORK_CONNECTION for nodes sharing the same agent_id.
    Used for Sysmon event 3 (NetworkConnect).
    Returns count of relationships created/matched.
    """
    if not agent_id or not source_ip or not destination_ip:
        return 0
    ts = timestamp or str(datetime.now())
    query = """
    MATCH (d:DEVICE {agent_id: $agent_id})
    MATCH (nc:NETWORK_CONNECTION {agent_id: $agent_id,
                                  source_ip: $src_ip, destination_ip: $dst_ip,
                                  source_port: $src_port, destination_port: $dst_port})
    MERGE (d)-[r:CONNECT]->(nc)
    ON CREATE SET r.since = $ts
    RETURN count(r) AS cnt
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(
                query, agent_id=agent_id, src_ip=source_ip, dst_ip=destination_ip,
                src_port=source_port, dst_port=destination_port, ts=ts)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ DEVICE-[CONNECT]->NC (agent_id={agent_id}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_device_network: {e}")
            return 0


def link_tied_networks(source_ip: str, destination_ip: str,
                       source_port: int, destination_port: int,
                       timestamp=None) -> int:
    """
    MERGE CONN_TIED between two NETWORK_CONNECTION nodes whose src/dst IPs and ports
    are the reverse of each other (bidirectional connection pair).
    Returns count of relationships created/matched.
    """
    if not source_ip or not destination_ip:
        return 0
    ts = timestamp or str(datetime.now())
    query = """
    MATCH (nc1:NETWORK_CONNECTION {source_ip: $src, destination_ip: $dst,
                                   source_port: $sp, destination_port: $dp})
    MATCH (nc2:NETWORK_CONNECTION {source_ip: $dst, destination_ip: $src,
                                   source_port: $dp, destination_port: $sp})
    WHERE elementId(nc1) <> elementId(nc2)
    MERGE (nc1)-[r1:CONN_TIED]->(nc2)
    MERGE (nc2)-[r2:CONN_TIED]->(nc1)
    ON CREATE SET r1.since = $ts, r2.since = $ts
    RETURN count(r1) + count(r2) AS cnt
    """
    with get_driver() as driver:
        try:
            result = driver.execute_query(
                query, src=source_ip, dst=destination_ip,
                sp=source_port, dp=destination_port, ts=ts)
            cnt = result.records[0]["cnt"] if result.records else 0
            if cnt:
                print(f"✓ NC-[CONN_TIED]->NC "
                      f"({source_ip}:{source_port} <-> {destination_ip}:{destination_port}): {cnt}")
            return cnt
        except Exception as e:
            print(f"❌ link_tied_networks: {e}")
            return 0


## TESTS
#is_connected()
""""class ProcessEvent:
    def __init__(self):
        self.process_name = "ssh.exe"
        self.process_pid = 5716


proc_event = ProcessEvent()

#create_node(proc_event,"PROCESS")

class deivceConnected:
    def __init__(self):
        self.device_name="LTS-intelbroker"

dev = deivceConnected()
is_node_found(dev,label="DEVICE",search_keys=["device_name"])

update_node_by_id("4:7ab47596-1084-40ca-9c68-208441c01d7c:12",{"domain":"G15_domain"})
link_nodes("4:7ab47596-1084-40ca-9c68-208441c01d7c:15","4:7ab47596-1084-40ca-9c68-208441c01d7c:12","USES",{"connected":datetime.now()})
"""
# Example usage

