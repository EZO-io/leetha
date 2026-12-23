"""Synthetic (scapy-built) attribution cases (plan §12)."""
from __future__ import annotations

from leetha.mdns.analysis import mac_from_eui64

PRIVATE_IPHONE = "ca:6d:3c:cd:3a:f8"      # locally administered
HW_MAC = "a4:83:e7:11:22:33"              # Apple hardware MAC


def test_eui64_derivation():
    assert mac_from_eui64("fe80::c86d:3cff:fecd:3af8") == "ca:6d:3c:cd:3a:f8"
    assert mac_from_eui64("fe80::1234:5678:9abc:def0") is None   # stable-privacy IID


async def test_eui64_owner_from_aaaa(kit):
    owner = "00:1b:63:84:45:e6"
    sender = "80:a9:97:19:b9:4e"
    await kit.arp(owner, "192.168.0.50")
    await kit.arp(sender, "192.168.0.28")
    p = await kit.mdns(sender, "192.168.0.28", t=1, qd=[("box.local", 28)],
                       an=[("AAAA", "box.local", "fe80::21b:63ff:fe84:45e6", 120)])
    assert p.fields["ownership"] == {"rekey_embedded": 1}


async def test_avahi_workstation_mac(kit):
    mac = "00:0c:29:aa:bb:cc"
    await kit.arp(mac, "192.168.0.40")
    inst = f"build01 [{mac}]._workstation._tcp.local"
    p = await kit.mdns(mac, "192.168.0.40", t=1, qr=1, an=[
        ("PTR", "_workstation._tcp.local", inst, 4500)])
    assert p.fields["ownership"] == {"self_embedded": 1}


async def test_private_mac_iphone_proven_keeps_identity_and_links_hw_mac(kit):
    await kit.arp(PRIVATE_IPHONE, "192.168.0.101")
    inst = "Zaid's iPhone._airplay._tcp.local"
    await kit.mdns(PRIVATE_IPHONE, "192.168.0.101", t=1, qr=1, an=[
        ("PTR", "_airplay._tcp.local", inst, 4500),
        ("SRV", inst, ("Zaids-iPhone.local", 7000)),
        ("TXT", inst, {"deviceid": HW_MAC.upper(), "model": "iPhone15,2"}),
        ("A", "Zaids-iPhone.local", "192.168.0.101")])
    v = await kit.verdict(PRIVATE_IPHONE)
    assert v.vendor == "Apple" and v.category == "phone"
    assert v.hostname == "Zaids-iPhone"
    host = await kit.store.hosts.find_by_addr(PRIVATE_IPHONE)
    assert host.real_hw_addr == HW_MAC


async def test_private_mac_unproven_record_is_not_the_sender(kit):
    await kit.arp(PRIVATE_IPHONE, "192.168.0.101")
    p = await kit.mdns(PRIVATE_IPHONE, "192.168.0.101", t=1, qr=1, an=[
        ("TXT", "Kitchen._hap._tcp.local", {"md": "Bulb", "ci": "5"}, 4500)])
    assert p.fields["ownership"] == {"pending": 1}
    assert not any(e.category for e in await kit.mdns_evidence(PRIVATE_IPHONE))


async def test_hap_id_is_never_a_mac(kit):
    mac = "00:17:88:01:02:03"
    other = "3c:4a:00:00:00:01"
    await kit.arp(mac, "192.168.0.70")
    await kit.arp(other, "192.168.0.71")
    inst = "Hue Bridge._hap._tcp.local"
    p = await kit.mdns(mac, "192.168.0.70", t=1, qr=1, an=[
        ("TXT", inst, {"id": other.upper(), "md": "BSB002", "ci": "2"}),
        ("SRV", inst, ("hue.local", 8080)), ("A", "hue.local", "192.168.0.70")])
    assert p.fields["ownership"] == {"self_proven": 1}


async def test_legacy_unicast_echo_is_not_a_browse(kit):
    mac = "00:17:88:01:02:04"
    await kit.arp(mac, "192.168.0.72")
    p = await kit.mdns(mac, "192.168.0.72", t=1, qr=1, dport=53000,
                       qd=[("_ipp._tcp.local", 12)], an=[
                           ("PTR", "_ipp._tcp.local", "P._ipp._tcp.local", 10)])
    assert "roles" not in p.fields and "browse_services" not in p.fields


def test_rcode_nonzero_is_skipped(ns):
    from leetha.capture.protocols.discovery import parse_mdns
    f = ns.mdns_frame("00:17:88:01:02:05", "192.168.0.73", qr=1, rcode=3, an=[
        ("A", "x.local", "192.168.0.73")])
    assert parse_mdns(f) is None


async def test_mac_nat_repeater_is_not_self_proven(kit):
    """Rule 1b: the source IP is bound to a different MAC (MAC-NAT repeater)."""
    real = "00:17:88:01:02:06"
    repeater = "00:17:88:01:02:07"
    await kit.arp(real, "192.168.0.74")
    await kit.arp(repeater, "192.168.0.75")
    inst = "Speaker._raop._tcp.local"
    p = await kit.mdns(repeater, "192.168.0.74", t=1, qr=1, an=[
        ("SRV", inst, ("speaker.local", 7000)), ("A", "speaker.local", "192.168.0.74")])
    assert p.fields["ownership"] == {"conflict": 1}
    assert not any(e.hostname for e in await kit.mdns_evidence(repeater))


async def test_truncated_known_answer_lists_are_each_attributed(kit):
    """TC=1 continuation packets: every known answer still reaches its owner."""
    sender = "80:a9:97:19:b9:4e"
    iphones = ["ca:6d:3c:cd:3a:f1", "ca:6d:3c:cd:3a:f2"]
    await kit.arp(sender, "192.168.0.28")
    for i, m in enumerate(iphones):
        await kit.arp(m, f"192.168.0.{110 + i}")
    for i, m in enumerate(iphones):
        inst = f"{m}@fe80::1-supportsRP-26._apple-mobdev2._tcp.local"
        p = await kit.mdns(sender, "192.168.0.28", t=1 + i,
                           qd=[("_apple-mobdev2._tcp.local", 12)] if i == 0 else [],
                           an=[("PTR", "_apple-mobdev2._tcp.local", inst, 4500)])
        assert p.fields["ownership"] == {"rekey_embedded": 1}
    for m in iphones:
        assert (await kit.verdict(m)).category == "phone"


async def test_ipv6_sourced_foreign_a_record_is_rekeyed(kit):
    """An IPv6-sourced response can't use 'A != source IPv4'; the book can."""
    owner = "00:17:88:01:02:08"
    sender = "00:17:88:01:02:09"
    await kit.arp(owner, "192.168.0.80")
    await kit.arp(sender, "192.168.0.81")
    inst = "NAS._smb._tcp.local"
    p = await kit.mdns(sender, "fe80::1234:5678:9abc:def0", t=1, qr=1, an=[
        ("SRV", inst, ("nas.local", 445)), ("A", "nas.local", "192.168.0.80")])
    assert p.fields["ownership"] == {"rekey_address": 1}
    assert (await kit.verdict(owner)).hostname == "nas"
