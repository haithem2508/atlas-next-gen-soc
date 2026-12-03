# Follow a synthetic network event

[The fixture](sysmon-network-connect.json) describes one synthetic Sysmon event 3. A process on **demo-workstation** connects to **198.51.100.24:443**. The IP addresses are reserved for documentation.

1. With a local stack running, publish the JSON body to the RabbitMQ exchange **new_logs_from_siem** with routing key **new_logs**.
2. In Neo4j, look for a **PROCESS** representing **sync.exe** connected by a **CONNECT** relationship to the corresponding **NETWORK_CONNECTION**. The fixture includes a process GUID so the workers can associate the connection with that process.
3. In the analyst API or CLI, ask “Which process on demo-workstation connected to 198.51.100.24, and which port did it use?”

The expected finding is **sync.exe** connecting to destination port **443** over TCP. A single connection is insufficient to establish whether the activity was malicious. The finding is derived from the fixture and illustrates the intended investigation flow.
