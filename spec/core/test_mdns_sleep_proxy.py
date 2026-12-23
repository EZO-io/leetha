"""A Bonjour Sleep Proxy answering for a sleeping Mac (plan §6.1, packet 12)."""
from __future__ import annotations

MAC = "80:a9:97:19:b9:4e"
PROXY = "f0:b3:ec:11:22:33"
SMB = "Zaid’s MacBook Pro M3._smb._tcp.local"


def _proxy_answer():
    return dict(qr=1, an=[
        ("PTR", "_smb._tcp.local", SMB, 4500),
        ("SRV", SMB, ("Zaids-MacBook-Pro-M3.local", 445)),
        ("A", "Zaids-MacBook-Pro-M3.local", "192.168.0.28"),
    ])


async def _announce_proxy(kit, t):
    sp = "70-35-60-63.1 Living Room._sleep-proxy._udp.local"
    await kit.mdns(PROXY, "192.168.0.20", t=t, qr=1, an=[
        ("PTR", "_sleep-proxy._udp.local", sp, 4500),
        ("SRV", sp, ("Living-Room.local", 59000)),
        ("A", "Living-Room.local", "192.168.0.20"),
    ])


async def test_proxy_arp_takeover_still_resolves_to_the_mac(kit, ns):
    await kit.arp(MAC, "192.168.0.28", t=0)
    await kit.arp(PROXY, "192.168.0.20", t=0)
    await _announce_proxy(kit, t=5)
    assert (ns.LINK, PROXY) in kit.pipeline._mdns.sleep_proxies
    # The proxy takes the Mac's IP over with a gratuitous ARP
    await kit.arp(PROXY, "192.168.0.28", t=60)
    # 16 minutes later the proxy answers for the sleeping Mac
    p = await kit.mdns(PROXY, "192.168.0.20", t=60 + 16 * 60, **_proxy_answer())
    assert p.fields["ownership"] == {"rekey_address": 1}

    v = await kit.verdict(MAC)
    assert v.hostname == "Zaids-MacBook-Pro-M3"
    proxy_ev = await kit.mdns_evidence(PROXY)
    assert not any(e.hostname == "Zaids-MacBook-Pro-M3" for e in proxy_ev)


async def test_rule5_never_resolves_to_the_sender(kit):
    """An unknown proxy that ARPs for the Mac's IP must not get its records."""
    await kit.arp(PROXY, "192.168.0.20", t=0)
    await kit.arp(PROXY, "192.168.0.28", t=1)     # proxy-ARP, not yet known as proxy
    p = await kit.mdns(PROXY, "192.168.0.20", t=10, **_proxy_answer())
    assert p.fields["ownership"] == {"pending": 1}
    ev = await kit.mdns_evidence(PROXY)
    assert not any(e.hostname for e in ev)
    assert kit.pipeline._mdns.stats["rule5_self_refused"] >= 1


async def test_proxy_records_parked_until_the_mac_arps(kit):
    await kit.arp(PROXY, "192.168.0.20", t=0)
    p = await kit.mdns(PROXY, "192.168.0.20", t=10, **_proxy_answer())
    assert p.fields["ownership"] == {"pending": 1}
    # The Mac appears and ARPs for .28 -> the parked records are released
    await kit.arp(MAC, "192.168.0.28", t=30)
    v = await kit.verdict(MAC)
    assert v is not None and v.hostname == "Zaids-MacBook-Pro-M3"


async def test_pending_expires_after_ten_minutes(kit):
    await kit.arp(PROXY, "192.168.0.20", t=0)
    await kit.mdns(PROXY, "192.168.0.20", t=10, **_proxy_answer())
    await kit.arp(MAC, "192.168.0.28", t=10 + 11 * 60)
    v = await kit.verdict(MAC)
    assert v is None or v.hostname != "Zaids-MacBook-Pro-M3"
    assert kit.pipeline._mdns.pending.expired >= 1
