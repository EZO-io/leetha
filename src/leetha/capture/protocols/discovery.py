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


_NB_OWN_NAME_OPCODES = frozenset({5, 8, 9, 15})  # registration, refresh (8/9), multi-homed reg.
_NB_TYPE_NB = 0x20
_NB_TYPE_NBSTAT = 0x21


def _nb_decode(encoded: bytes) -> tuple[str, int] | None:
    """First-level NetBIOS name decode.

    Returns ``(name, suffix)``, or None for names that can never be a
    hostname: invalid encodings, ``*`` (node-status wildcard) and names with
    control bytes such as ``\\x01\\x02__MSBROWSE__\\x02``.
    """
    if len(encoded) != 32 or any(b < 0x41 or b > 0x50 for b in encoded):
        return None
    chars = [((encoded[j] - 0x41) << 4) | (encoded[j + 1] - 0x41) for j in range(0, 32, 2)]
    raw = bytes(chars[:15]).rstrip(b" ")
    if not raw or raw == b"*" or any(b < 0x21 or b > 0x7E for b in raw):
        return None
    return raw.decode("ascii"), chars[15]


def _nb_flags_offset(payload: bytes, is_response: bool, opcode: int) -> int | None:
    """Offset of NB_FLAGS in the record that carries the owner's flags."""
    if is_response:
        # Answer RR: name(34) type(2) class(2) ttl(4) rdlength(2) -> rdata.
        return 12 + 34 + 2 + 2 + 4 + 2
    if opcode in _NB_OWN_NAME_OPCODES and len(payload) > 50:
        # Additional RR after the question (12 + 34 + 4 = 50). Its name is a
        # 0xC00C compression pointer (2 bytes) or a full encoded name (34).
        name_len = 2 if payload[50] & 0xC0 == 0xC0 else 34
        return 50 + name_len + 2 + 2 + 4 + 2
    return None


def _parse_node_status(payload: bytes) -> list[dict]:
    """NBSTAT answer rdata: num_names(1) then 18 bytes per name."""
    out: list[dict] = []
    if len(payload) < 57:
        return out
    count, off = payload[56], 57
    for _ in range(count):
        if off + 18 > len(payload):
            break
        raw = payload[off:off + 15].rstrip(b" \x00")
        suffix = payload[off + 15]
        group = bool(int.from_bytes(payload[off + 16:off + 18], "big") & 0x8000)
        if raw and all(0x21 <= b <= 0x7E for b in raw):
            out.append({"name": raw.decode("ascii"), "suffix": suffix, "group": group})
        off += 18
    return out


def parse_nbns(payload: bytes, src_ip: str) -> dict | None:
    """Parse an NBNS packet and classify whose name it carries.

    ``nbns_kind`` is one of:

    * ``own_name``: the sender claims the name (registration, refresh, or a
      positive name-query response whose address is the sender's own);
    * ``node_status``: an NBSTAT response; ``query_name`` is the sender's
      unique workstation/server name from its name table;
    * ``group``: a group name (workgroup/domain), never a hostname;
    * ``query``: anything else -- the name belongs to someone else.
    """
    if len(payload) < 50 or payload[12] != 0x20:
        return None
    flags = int.from_bytes(payload[2:4], "big")
    is_response = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x0F
    ancount = int.from_bytes(payload[6:8], "big")
    arcount = int.from_bytes(payload[10:12], "big")
    rr_type = int.from_bytes(payload[46:48], "big")
    decoded = _nb_decode(payload[13:45])

    fields: dict = {"query_type": "netbios", "nbns_kind": "query"}
    if decoded:
        fields["query_name"], fields["netbios_suffix"] = decoded

    if is_response and rcode == 0 and ancount and rr_type == _NB_TYPE_NBSTAT:
        names = _parse_node_status(payload)
        own = next((n for n in names
                    if not n["group"] and n["suffix"] in (0x00, 0x20)), None)
        fields["nbns_kind"] = "node_status"
        fields["node_names"] = names
        fields.pop("query_name", None)
        fields.pop("netbios_suffix", None)
        if own:
            fields["query_name"], fields["netbios_suffix"] = own["name"], own["suffix"]
        return fields

    if not decoded:
        return fields  # a NetBIOS speaker, but no usable name

    off = _nb_flags_offset(payload, is_response, opcode)
    owner_ok = (
        (is_response and rcode == 0 and ancount and rr_type == _NB_TYPE_NB)
        or (not is_response and opcode in _NB_OWN_NAME_OPCODES and arcount)
    )
    if owner_ok and off is not None and len(payload) >= off + 6:
        group = bool(int.from_bytes(payload[off:off + 2], "big") & 0x8000)
        addr = ".".join(str(b) for b in payload[off + 2:off + 6])
        if group:
            fields["nbns_kind"] = "group"
        elif addr == src_ip:
            # A WINS server answers for other hosts: only the sender's own
            # address proves ownership.
            fields["nbns_kind"] = "own_name"
    return fields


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
    raw_bytes = bytes(packet) if hasattr(packet, '__bytes__') else None
    if udp.dport == 5355 or udp.sport == 5355:
        try:
            # scapy's LLMNR classes do not subclass DNS, so haslayer(DNS) is
            # False for LLMNR; and haslayer(LLMNRQuery) is False for responses.
            from scapy.layers.llmnr import LLMNRQuery, LLMNRResponse
        except ImportError:
            return None
        msg = packet.getlayer(LLMNRResponse) or packet.getlayer(LLMNRQuery)
        if msg is None:
            return None
        # A query is the name being looked up, not the sender's own name.
        # Only a response (QR=1) with an answer is the sender claiming it.
        if not getattr(msg, "qr", 0) or not getattr(msg, "an", None):
            return CapturedPacket(
                protocol="netbios", hw_addr=packet.src, ip_addr=ip.src, target_ip=ip.dst,
                fields={"query_type": "llmnr", "nbns_kind": "query"}, raw=raw_bytes,
            )
        query_name = None
        try:
            rrname = msg.an[0].rrname
            query_name = (rrname.decode() if isinstance(rrname, bytes) else str(rrname)).rstrip(".")
        except (AttributeError, IndexError, UnicodeDecodeError):
            pass
        if not query_name:
            return None
        return CapturedPacket(
            protocol="netbios", hw_addr=packet.src, ip_addr=ip.src, target_ip=ip.dst,
            fields={"query_name": query_name, "query_type": "llmnr", "nbns_kind": "own_name"},
            raw=raw_bytes,
        )
    elif udp.dport == 137 or udp.sport == 137:
        try:
            payload = bytes(udp.payload)
        except Exception:
            return None
        fields = parse_nbns(payload, src_ip=ip.src)
        if fields is None:
            return None
        return CapturedPacket(
            protocol="netbios", hw_addr=packet.src, ip_addr=ip.src, target_ip=ip.dst,
            fields=fields, raw=raw_bytes,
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
