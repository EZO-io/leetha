"""scapy frame builder for the mDNS specs (importable from spec/<pkg>/ tests)."""
from __future__ import annotations

from datetime import datetime

T0 = datetime(2026, 12, 18, 23, 50, 0)   # close to a UTC day boundary


def _rr(kind, name, value=None, ttl=120, flush=False):
    from scapy.layers.dns import DNSRR, DNSRRSRV
    if kind == "SRV":
        target, port = value
        return DNSRRSRV(rrname=name, target=target, port=port, ttl=ttl,
                        cacheflush=int(flush))
    if kind == "TXT":
        items = [f"{k}={v}".encode() for k, v in (value or {}).items()]
        return DNSRR(rrname=name, type="TXT", rdata=items or [b""], ttl=ttl,
                     cacheflush=int(flush))
    return DNSRR(rrname=name, type=kind, rdata=value, ttl=ttl, cacheflush=int(flush))


def mdns_frame(src_mac, src_ip, *, qr=0, qd=(), an=(), ns=(), ar=(),
               sport=5353, dport=5353, t: datetime | None = None, rcode=0):
    """Build a re-dissected mDNS frame. Records are (kind, name, value[, ttl])."""
    from scapy.all import Ether, IP, IPv6, UDP
    from scapy.layers.dns import DNS, DNSQR

    def rrs(items):
        return [_rr(*it) for it in items] or None

    dns = DNS(
        id=0, qr=qr, aa=qr, rcode=rcode,
        qd=[DNSQR(qname=n, qtype=qt) for n, qt in qd] or None,
        an=rrs(an), ns=rrs(ns), ar=rrs(ar),
    )
    l3 = IPv6(src=src_ip, dst="ff02::fb") if ":" in src_ip else IP(src=src_ip, dst="224.0.0.251")
    frame = Ether(src=src_mac, dst="01:00:5e:00:00:fb") / l3 / UDP(sport=sport, dport=dport) / dns
    frame = Ether(bytes(frame))
    frame.time = (t or T0).timestamp()
    return frame
