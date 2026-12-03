# Worked investigation

Use the [synthetic Sysmon fixture](https://github.com/haithem2508/atlas-next-gen-soc/blob/main/examples/sysmon-network-connect.json). It represents a process named `sync.exe` on `demo-workstation` making a TCP connection to `198.51.100.24:443`.

1. Publish the JSON body to `new_logs_from_siem` with routing key `new_logs`.
2. Follow the queue flow in [Telemetry pipeline](pipeline.md) and verify the resulting process-to-connection edge with the query in [Neo4j graph model](graph.md).
3. Ask the analyst which process connected to the address and which destination port it used. Compare the explanation with the Neo4j result.

The expected result is `sync.exe`, TCP, destination port `443`. This is one synthetic event. It demonstrates telemetry correlation and does not by itself establish malicious activity.
