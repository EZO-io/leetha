"""MdnsMessage model (plan §2.1)."""
from __future__ import annotations

from leetha.capture.protocols.discovery import parse_mdns
from leetha.mdns.message import from_scapy

from mdns_frames import mdns_frame


def test_all_sections_and_flags():
    f = mdns_frame("80:a9:97:19:b9:4e", "192.168.0.28", qr=0,
                   qd=[("Box.local", 255)], ns=[("A", "Box.local", "192.168.0.28")])
    from scapy.layers.dns import DNS
    msg = from_scapy(f[DNS], "192.168.0.28")
    assert msg.qr == 0 and msg.questions[0].qtype == 255
    assert [r.section for r in msg.records] == ["ns"]


def test_response_with_cache_flush_and_ttl():
    f = mdns_frame("ca:6d:3c:cd:3a:f8", "192.168.0.101", qr=1,
                   an=[("A", "Zaids-iPhone.local", "192.168.0.101", 120, True)])
    pkt = parse_mdns(f)
    r = pkt.mdns.records[0]
    assert r.cache_flush and r.ttl == 120 and r.value == "192.168.0.101"


def test_ipv6_source():
    f = mdns_frame("ca:6d:3c:cd:3a:f8", "fe80::c86d:3cff:fecd:3af8", qr=1,
                   an=[("AAAA", "Zaids-iPhone.local", "fe80::c86d:3cff:fecd:3af8", 120)])
    pkt = parse_mdns(f)
    assert pkt.ip_addr == "fe80::c86d:3cff:fecd:3af8"
    assert pkt.mdns_analysis.claims[0].path_hint == "self_proven"


def test_edns0_owner_option():
    from scapy.all import Ether, IP, UDP
    from scapy.layers.dns import DNS, DNSQR, DNSRROPT, EDNS0TLV
    opt = DNSRROPT(rdata=[EDNS0TLV(optcode=4, optdata=bytes([0, 1]) + bytes.fromhex("a483e7112233"))])
    f = Ether(bytes(Ether(src="ca:6d:3c:cd:3a:f8") / IP(src="192.168.0.101", dst="224.0.0.251") /
                    UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname="_rfb._tcp.local", qtype=12), ar=opt)))
    pkt = parse_mdns(f)
    assert pkt.mdns.edns_owner_mac == "a4:83:e7:11:22:33"


def test_per_service_owned_list():
    inst1, inst2 = "Mac._smb._tcp.local", "Mac._rfb._tcp.local"
    f = mdns_frame("80:a9:97:19:b9:4e", "192.168.0.28", qr=1, an=[
        ("SRV", inst1, ("mac.local", 445)), ("SRV", inst2, ("mac.local", 5900)),
        ("A", "mac.local", "192.168.0.28")])
    pkt = parse_mdns(f)
    assert pkt.fields["owned_services"] == ["_smb._tcp", "_rfb._tcp"]
