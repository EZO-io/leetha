"""mDNS through the parser chain (plan §10.1, §10.4)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from scapy.all import rdpcap

from leetha.import_pcap import _classify_frame

PCAP = Path(__file__).resolve().parent.parent / "fixtures" / "mdns" / "mdns_cases.pcap"


def _frames():
    return rdpcap(str(PCAP))


def test_mdns_responses_are_mdns_not_dns_answer():
    frames = _frames()
    for idx in (2, 6, 12):
        pkt = _classify_frame(frames[idx - 1], "t")
        assert not isinstance(pkt, list), f"packet {idx} became dns_answer"
        assert pkt.protocol == "mdns"


def test_probe_is_mdns_with_probe_claim():
    pkt = _classify_frame(_frames()[12], "t")
    assert pkt.protocol == "mdns"
    assert pkt.mdns_analysis.is_probe
    assert pkt.fields["probe_hostnames"] == ["Zaids-MacBook-Pro-M3"]


def test_captured_at_is_frame_time():
    f = _frames()[0]
    pkt = _classify_frame(f, "t")
    assert pkt.captured_at == datetime.fromtimestamp(float(f.time))


def test_unicast_dns_answers_unchanged():
    from scapy.all import Ether, IP, UDP
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    f = Ether(bytes(Ether(src="00:11:22:33:44:55") / IP(src="8.8.8.8", dst="192.168.0.5") /
                    UDP(sport=53, dport=40000) /
                    DNS(qr=1, qd=DNSQR(qname="example.com"),
                        an=DNSRR(rrname="example.com", type="A", rdata="93.184.216.34"))))
    out = _classify_frame(f, "t")
    pkts = out if isinstance(out, list) else [out]
    assert all(p.protocol in ("dns", "dns_answer", "dns_server") for p in pkts)


def test_message_is_not_persisted_in_fields():
    pkt = _classify_frame(_frames()[1], "t")
    import json
    json.dumps(pkt.fields)          # serialisable summary only
    assert "mdns" not in pkt.fields and pkt.mdns is not None
