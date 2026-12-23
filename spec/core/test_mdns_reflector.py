"""Reflector detection (plan §7.3)."""
from __future__ import annotations

MAC_BROWSER = "80:a9:97:19:b9:4e"
REFLECTOR = "00:15:6d:aa:bb:cc"
OWNERS = [("3c:22:fb:00:00:%02x" % i, f"192.168.0.{100 + i}") for i in range(1, 5)]


async def test_known_answer_heavy_browser_is_not_a_reflector(kit, ns):
    await kit.arp(MAC_BROWSER, "192.168.0.28")
    for mac, ip in OWNERS:
        await kit.arp(mac, ip)
    for i, (mac, ip) in enumerate(OWNERS):
        inst = f"Mac {i}._rfb._tcp.local"
        await kit.mdns(MAC_BROWSER, "192.168.0.28", t=10 + i, qd=[("_rfb._tcp.local", 12)],
                       an=[("PTR", "_rfb._tcp.local", inst, 4500)])
    assert (ns.LINK, MAC_BROWSER) not in kit.pipeline._mdns.reflectors


async def test_avahi_reflector_detected_and_not_a_gateway(kit, ns):
    await kit.arp(REFLECTOR, "192.168.0.2")
    for mac, ip in OWNERS:
        await kit.arp(mac, ip)
    for i, (mac, ip) in enumerate(OWNERS):
        inst = f"Host {i}._ssh._tcp.local"
        await kit.mdns(REFLECTOR, "192.168.0.2", t=10 + i, qr=1, an=[
            ("PTR", "_ssh._tcp.local", inst, 4500),
            ("SRV", inst, (f"host{i}.local", 22)),
            ("A", f"host{i}.local", ip),
        ])
    attr = kit.pipeline._mdns
    assert (ns.LINK, REFLECTOR) in attr.reflectors
    assert REFLECTOR not in kit.pipeline._gateway_macs
    # Each record went to its owner
    for i, (mac, _ip) in enumerate(OWNERS):
        v = await kit.verdict(mac)
        assert v.hostname == f"host{i}"
    # Once flagged, rule 8 is off: an unprovable record is not the reflector's
    p = await kit.mdns(REFLECTOR, "192.168.0.2", t=60, qr=1, an=[
        ("TXT", "Printer X._ipp._tcp.local", {"ty": "HP LaserJet"}, 4500)])
    assert p.fields["ownership"] == {"pending": 1}


async def test_sleep_proxy_is_not_a_reflector(kit, ns):
    await kit.arp(REFLECTOR, "192.168.0.2")
    sp = "70-35-60-63.1 Proxy._sleep-proxy._udp.local"
    await kit.mdns(REFLECTOR, "192.168.0.2", t=1, qr=1, an=[
        ("PTR", "_sleep-proxy._udp.local", sp, 4500),
        ("SRV", sp, ("proxy.local", 59000)), ("A", "proxy.local", "192.168.0.2")])
    for mac, ip in OWNERS:
        await kit.arp(mac, ip)
    for i, (mac, ip) in enumerate(OWNERS):
        inst = f"Host {i}._smb._tcp.local"
        await kit.mdns(REFLECTOR, "192.168.0.2", t=10 + i, qr=1, an=[
            ("SRV", inst, (f"host{i}.local", 445)), ("A", f"host{i}.local", ip)])
    assert (ns.LINK, REFLECTOR) not in kit.pipeline._mdns.reflectors
