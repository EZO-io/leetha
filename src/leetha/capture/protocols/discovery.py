"""Discovery protocol parsers (mDNS, SSDP, LLMNR/NetBIOS)."""
from __future__ import annotations

from leetha.capture.packets import CapturedPacket


def parse_mdns(packet) -> CapturedPacket | None:
    """Parse an mDNS packet (UDP 5353) into a full record model.

    The complete :class:`~leetha.mdns.message.MdnsMessage` and its stateless
    analysis ride on the packet as non-persisted attributes. ``fields`` holds
    a small summary of what the *sender* owns, plus what it browses.
    """
    try:
        from scapy.layers.inet import IP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.dns import DNS
    except ImportError:
        return None

    if not packet.haslayer(DNS) or not packet.haslayer(UDP):
        return None

    udp = packet[UDP]
    if udp.dport != 5353 and udp.sport != 5353:
        return None

    from leetha.mdns.message import from_scapy
    from leetha.mdns.analysis import analyze
    from leetha.mdns.txt import interpret

    if packet.haslayer(IP):
        src_ip, dst_ip = packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        src_ip, dst_ip = packet[IPv6].src, packet[IPv6].dst
    else:
        src_ip, dst_ip = "0.0.0.0", None

    msg = from_scapy(packet[DNS], src_ip=src_ip, src_port=int(udp.sport),
                     dst_port=int(udp.dport))
    if msg.opcode != 0 or msg.rcode != 0:
        return None
    if not msg.questions and not msg.records:
        return None
    sender = (packet.src or "").lower()
    analysis = analyze(msg, sender)

    fields: dict = {"mdns_qr": msg.qr}
    owned = analysis.self_claims()
    first = next((c for c in owned if c.service_type), None) or (owned[0] if owned else None)
    if first is not None:
        fields["service_type"] = first.service_type
        name = first.label or first.host
        if name:
            fields["name"] = name
        if first.host:
            fields["srv_target"] = first.host
        if first.port:
            fields["srv_port"] = first.port
        if first.txt:
            fields["txt_records"] = dict(first.txt)
            facts = interpret(first.service_type, first.txt)
            if facts.model:
                fields["model"] = facts.model
            if facts.apple_model:
                fields["apple_model"] = facts.apple_model
            if facts.friendly_name:
                fields["friendly_name"] = facts.friendly_name
            if facts.vendor:
                fields["txt_manufacturer"] = facts.vendor
    else:
        fields["service_type"] = None
        fields["name"] = None
    owned_services = analysis.owned_service_types()
    if owned_services:
        fields["owned_services"] = owned_services[:16]
    if analysis.browse_services:
        fields["browse_services"] = analysis.browse_services[:16]
    if analysis.roles:
        fields["roles"] = sorted(analysis.roles)
    if analysis.probe_hostnames:
        fields["probe_hostnames"] = analysis.probe_hostnames[:4]
    fields["record_count"] = len(analysis.claims)

    out = CapturedPacket(
        protocol="mdns",
        hw_addr=packet.src,
        ip_addr=src_ip,
        target_ip=dst_ip or "224.0.0.251",
        fields=fields,
        raw=bytes(packet) if hasattr(packet, '__bytes__') else None,
    )
    out.mdns = msg
    out.mdns_analysis = analysis
    return out


def parse_ssdp(packet) -> CapturedPacket | None:
    """Extract SSDP/UPnP fields from UDP port 1900 packets."""
    try:
        from scapy.layers.inet import IP, UDP
    except ImportError:
        return None
    if not packet.haslayer(UDP) or not packet.haslayer(IP):
        return None
    udp = packet[UDP]
    if udp.dport != 1900 and udp.sport != 1900:
        return None
    try:
        payload = bytes(udp.payload).decode("utf-8", errors="ignore")
    except Exception:
        return None
    if not payload:
        return None
    headers: dict[str, str] = {}
    lines = payload.split("\r\n")
    for line in lines[1:]:  # Skip HTTP method/status line
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().upper()] = value.strip()
    ssdp_type = None
    if payload.startswith("NOTIFY"):
        ssdp_type = "notify"
    elif payload.startswith("HTTP/"):
        ssdp_type = "response"
    elif payload.startswith("M-SEARCH"):
        ssdp_type = "m-search"
    if ssdp_type is None:
        return None
    server = headers.get("SERVER") or headers.get("USER-AGENT")
    st = headers.get("ST") or headers.get("NT")
    usn = headers.get("USN")
    location = headers.get("LOCATION")
    if not server and not st:
        return None
    return CapturedPacket(
        protocol="ssdp",
        hw_addr=packet.src,
        ip_addr=packet[IP].src,
        target_ip=packet[IP].dst,
        fields={"ssdp_type": ssdp_type, "server": server, "st": st, "usn": usn, "location": location},
        raw=bytes(packet) if hasattr(packet, '__bytes__') else None,
    )


def parse_llmnr_netbios(packet) -> CapturedPacket | None:
    """Extract LLMNR (UDP 5355) or NetBIOS Name Service (UDP 137) data."""
    try:
        from scapy.layers.inet import IP, UDP
    except ImportError:
        return None
    if not packet.haslayer(UDP) or not packet.haslayer(IP):
        return None
    udp = packet[UDP]
    ip = packet[IP]
    if udp.dport == 5355 or udp.sport == 5355:
        try:
            from scapy.layers.dns import DNS
        except ImportError:
            return None
        if not packet.haslayer(DNS):
            return None
        dns = packet[DNS]
        query_name = None
        if dns.qd:
            try:
                qname = dns.qd[0].qname
                query_name = qname.decode().rstrip(".") if isinstance(qname, bytes) else str(qname).rstrip(".")
            except (AttributeError, UnicodeDecodeError):
                pass
        if not query_name:
            return None
        return CapturedPacket(
            protocol="netbios", hw_addr=packet.src, ip_addr=ip.src, target_ip=ip.dst,
            fields={"query_name": query_name, "query_type": "llmnr"},
            raw=bytes(packet) if hasattr(packet, '__bytes__') else None,
        )
    elif udp.dport == 137 or udp.sport == 137:
        try:
            payload = bytes(udp.payload)
        except Exception:
            return None
        if len(payload) < 12:
            return None
        query_name = None
        netbios_suffix = None
        try:
            name_start = 12 + 1
            if name_start + 32 <= len(payload):
                encoded = payload[name_start:name_start + 32]
                decoded_chars = []
                for j in range(0, 32, 2):
                    ch = ((encoded[j] - 0x41) << 4) | (encoded[j + 1] - 0x41)
                    decoded_chars.append(ch)
                netbios_suffix = decoded_chars[-1]
                query_name = bytes(decoded_chars[:15]).decode("ascii", errors="ignore").rstrip()
        except (IndexError, ValueError):
            pass
        if not query_name:
            return None
        fields = {"query_name": query_name, "query_type": "netbios"}
        if netbios_suffix is not None:
            fields["netbios_suffix"] = netbios_suffix
        return CapturedPacket(
            protocol="netbios", hw_addr=packet.src, ip_addr=ip.src, target_ip=ip.dst,
            fields=fields, raw=bytes(packet) if hasattr(packet, '__bytes__') else None,
        )
    return None


def parse_upnp(packet) -> CapturedPacket | None:
    """Detect UPnP device description requests on common ports."""
    try:
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw
    except ImportError:
        return None

    if not packet.haslayer(TCP) or not packet.haslayer(IP):
        return None

    tcp = packet[TCP]
    upnp_ports = {2869, 5000, 49152, 49153, 49154, 49155, 8008, 8443, 8080}
    if tcp.dport not in upnp_ports and tcp.sport not in upnp_ports:
        return None

    # Look for UPnP HTTP requests/responses
    if not packet.haslayer(Raw):
        return None
    try:
        payload = bytes(packet[Raw]).decode('utf-8', errors='replace')[:500]
    except Exception:
        return None

    # Check for UPnP XML or HTTP headers
    upnp_indicators = ("upnp", "urn:schemas-upnp-org", "rootdevice",
                       "WANIPConnection", "WANPPPConnection", "InternetGateway",
                       "MediaRenderer", "MediaServer", "ContentDirectory")
    if not any(ind.lower() in payload.lower() for ind in upnp_indicators):
        return None

    return CapturedPacket(
        protocol="upnp",
        hw_addr=packet.src,
        ip_addr=packet[IP].src,
        target_ip=packet[IP].dst,
        fields={
            "dst_port": tcp.dport,
            "payload_preview": payload[:200],
        },
    )
