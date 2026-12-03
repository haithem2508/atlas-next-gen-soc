
import os
from langchain.tools import tool
import requests
import json

@tool
def block_ip(ip: str) -> dict:
    """
    Blocks a malicious IP address via EasyRule in the firewall.

    Use this tool when you need to immediately block a suspicious or malicious IP
    address at the network perimeter. This is typically triggered when:
    - A brute force attack source IP is identified
    - A C2 (Command & Control) IP is detected
    - A threat intelligence feed flags an IP as malicious
    - An intrusion detection alert identifies an attacking IP
    - An analyst decides an IP must be blocked immediately

    REQUIRED PARAMETERS:
    - ip (str): The IP address to block.
                Example: "192.0.2.100", "10.0.0.55", "203.0.113.42"

    RETURNS:
        dict: The webhook response confirming the block rule was triggered.

    USAGE EXAMPLES:

    Block a single IP:
        block_ip_mgmtzone(ip="203.0.113.42")

    Block an attacker IP from a brute force alert:
        block_ip_mgmtzone(ip="192.0.2.100")
    """
    url = os.getenv("FIREWALL_BLOCK_URL")
    if not url:
        raise RuntimeError("FIREWALL_BLOCK_URL is required to block an IP")

    payload = {"ip": ip}

    headers = {"Content-Type": "application/json"}
    response = requests.post(url, data=json.dumps(payload), headers=headers, verify=False)
    response.raise_for_status()
    return response.json()