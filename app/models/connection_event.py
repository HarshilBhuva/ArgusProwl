"""Connection event data model.

Extends standard Event model with structured fields extracted from Zeek conn.log.
"""

from dataclasses import dataclass

from app.models.event import Event


@dataclass(slots=True)
class ConnectionEvent(Event):
    """Event representing a Zeek network connection record.

    .. deprecated:: 3.3
       Use :class:`~app.models.normalized_event.NormalizedEvent` instead.

    Attributes:
        source: Log source identifier (default: ``"zeek.conn"``).
        event_type: Classification label (default: ``"connection"``).
        raw_data: Original unparsed log line.
        uid: Zeek unique connection identifier string (e.g. ``"C12345"``).
        src_ip: Originating source IP address.
        src_port: Originating source port number.
        dst_ip: Responding destination IP address.
        dst_port: Responding destination port number.
        proto: Transport protocol (e.g. ``"tcp"``, ``"udp"``, ``"icmp"``).
        service: Application layer protocol/service (e.g. ``"http"``, ``"dns"``).
        duration: Connection duration in seconds.
        orig_bytes: Number of payload bytes sent by originator.
        resp_bytes: Number of payload bytes sent by responder.
        conn_state: Connection state string (e.g. ``"SF"``, ``"S0"``, ``"REJ"``).
        history: Connection history string representing TCP flags.
        orig_pkts: Number of packets sent by originator.
        resp_pkts: Number of packets sent by responder.
    """

    source: str = "zeek.conn"
    event_type: str = "connection"
    raw_data: str = ""
    uid: str = ""
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    proto: str = ""
    service: str = "-"
    duration: float = 0.0
    orig_bytes: int = 0
    resp_bytes: int = 0
    conn_state: str = ""
    history: str = ""
    orig_pkts: int = 0
    resp_pkts: int = 0
