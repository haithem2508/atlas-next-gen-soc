class NetworkEvent:
    def __init__(
        self,
        event_category: str,
        event_type: str,
        source_ip: str,
        destination_ip: str,
        network_transport: str,
        source_port: int,
        destination_port: int
    ):
        self.event_category = event_category
        self.event_type = event_type
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.network_transport = network_transport
        self.source_port = source_port
        self.destination_port = destination_port


net_test_event = NetworkEvent(
    event_category="network",
    event_type="connection",
    source_ip="192.0.2.79",
    destination_ip="192.0.2.136",
    network_transport="tcp",
    source_port=58161,
    destination_port=22
)