"""MdnsDirectory and link scoping (plan §6.2, §2.3 scope)."""
from __future__ import annotations

from leetha.mdns.analysis import Claim
from leetha.mdns.attributor import Directory

A, B = "aa:00:00:00:00:01", "aa:00:00:00:00:02"


def _inst(label, svc="_rfb._tcp", host=None):
    key = f"{label}.{svc}.local".lower()
    return Claim(kind="instance", key=key, label=label, service_type=svc, host=host,
                 instance=f"{label}.{svc}.local")


def test_generic_host_names_are_never_used():
    d = Directory()
    for host in ("Android", "iPhone", "localhost"):
        c = _inst("x", host=host)
        d.bind("l", c, A, 0)
        assert d.host_owner("l", host.lower(), 1) is None
        assert d.resolve("l", _inst("y", host=host), 1) is None


def test_host_bound_to_two_macs_is_ambiguous():
    d = Directory()
    d.bind("l", _inst("a", host="shared-name"), A, 0)
    d.bind("l", _inst("b", host="shared-name"), B, 1)
    assert d.host_owner("l", "shared-name", 2) is None


def test_cache_flush_replaces_and_goodbye_removes():
    d = Directory()
    d.bind("l", _inst("a", host="box"), A, 0)
    d.bind("l", _inst("b", host="box"), B, 1, replace=True)
    assert d.host_owner("l", "box", 2) == B
    c = _inst("a", host="box")
    d.bind("l", c, A, 3)
    d.remove("l", c)
    assert d.resolve("l", c, 4) in (None, B)


def test_entries_expire():
    d = Directory()
    d.bind("l", _inst("a", host="box"), A, 0, ttl=120)
    assert d.host_owner("l", "box", 60) == A
    assert d.host_owner("l", "box", 200) is None


async def test_no_cross_link_rekeying(kit):
    """Same IP and names on two links: a record on link 2 is never given to
    the device that owns the address on link 1."""
    owner1 = "aa:00:00:00:00:10"
    sender2 = "aa:00:00:00:00:20"
    await kit.arp(owner1, "192.168.0.28", link="eth0")
    await kit.arp(sender2, "192.168.0.20", link="remote:site2")
    smb = "Box._smb._tcp.local"
    p = await kit.mdns(sender2, "192.168.0.20", t=5, link="remote:site2", qr=1, an=[
        ("SRV", smb, ("box.local", 445)), ("A", "box.local", "192.168.0.28")])
    assert p.fields["ownership"] == {"pending": 1}
    v = await kit.verdict(owner1)
    assert v is None or v.hostname != "box"


async def test_goodbye_creates_no_identity(kit, ns):
    mac = "aa:00:00:00:00:30"
    await kit.arp(mac, "192.168.0.30")
    inst = "Box._ipp._tcp.local"
    p = await kit.mdns(mac, "192.168.0.30", t=5, qr=1, an=[
        ("PTR", "_ipp._tcp.local", inst, 0), ("SRV", inst, ("box.local", 631), 0),
        ("A", "box.local", "192.168.0.30", 0)])
    assert p.fields["ownership"] == {"goodbye": 1}
    assert not any(e.category == "printer" for e in await kit.mdns_evidence(mac))
