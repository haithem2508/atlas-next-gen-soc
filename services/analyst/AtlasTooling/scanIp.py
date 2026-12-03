
import os
from langchain.tools import tool
import requests

@tool
def check_ip_reputation(ip: str) -> str:
    """
    Checks the reputation of an IP address against AbuseIPDB to determine
    if it is malicious, suspicious, or clean.

    Use this tool when you need to investigate a suspicious IP address before
    deciding on a response action. This is typically triggered when:
    - An IP is flagged in a security alert
    - You need to verify if an IP is malicious before blocking it
    - A brute force or C2 IP needs threat intelligence enrichment
    - An analyst wants to know the abuse confidence score of an IP
    - You want to check how many times an IP has been reported

    REQUIRED PARAMETERS:
    - ip (str): The IP address to check.
                Example: "203.0.113.42"

    DECISION GUIDE:
        score 0-25   → Likely clean, monitor only
        score 26-50  → Suspicious, investigate further
        score 51-75  → Likely malicious, consider blocking
        score 76-100 → Malicious, block immediately
    """
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True
    }

    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers=headers,
        params=params
    )
    response.raise_for_status()
    report = response.json().get("data", {})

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

    return (
        f"IP Reputation Report for {ip}:\n"
        f"Confidence Level is {confidence}/100\n"
        f"Verdict is {verdict}\n"
        f"Total Reports is {total_reports}\n"
        f"Country is {country}\n"
        f"ISP is {isp}\n"
        f"Usage Type is {usage_type}\n"
        f"Domain is {domain}\n"
        f"Tor Exit Node is {is_tor}\n"
        f"Whitelisted is {whitelisted}\n"
        f"Last Reported at {last_reported}"
    )