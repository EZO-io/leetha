"""Applying re-keyed evidence to another MAC (plan §6.3)."""
from __future__ import annotations

import leetha.rules.drift  # noqa: F401  (register IdentityShiftRule)
from leetha.core.pipeline import Pipeline
from leetha.evidence.models import Evidence, Verdict

MAC = "80:a9:97:19:b9:4e"
PROXY = "f0:b3:ec:11:22:33"
SMB = "Zaid’s MacBook Pro M3._smb._tcp.local"


async def _proxy_answer(kit, t):
    return await kit.mdns(PROXY, "192.168.0.20", t=t, qr=1, an=[
        ("PTR", "_smb._tcp.local", SMB, 4500),
        ("SRV", SMB, ("Zaids-MacBook-Pro-M3.local", 445)),
        ("A", "Zaids-MacBook-Pro-M3.local", "192.168.0.28")])


async def _seed_stored_verdict(kit):
    """A verdict that existed before a restart: laptop / macOS from DHCP etc."""
    chain = [
        Evidence(source="dhcpv4", method="exact", certainty=0.9, vendor="Apple",
                 category="laptop", platform="macOS", hostname="Zaids-MBP-M3"),
        Evidence(source="mdns_apple_model", method="exact", certainty=0.92, vendor="Apple",
                 category="laptop", platform="macOS", model="MacBook Pro (14-inch)"),
    ]
    await kit.store.verdicts.upsert(Verdict(
        hw_addr=MAC, category="laptop", vendor="Apple", platform="macOS",
        model="MacBook Pro (14-inch)", hostname="Zaids-MBP-M3", certainty=0.9,
        evidence_chain=chain))


async def test_rekey_after_restart_does_not_regress_the_verdict(kit):
    await kit.arp(PROXY, "192.168.0.20")
    await kit.arp(MAC, "192.168.0.28")
    await _seed_stored_verdict(kit)
    # Simulate a restart: fresh pipeline, same store
    kit.pipeline = Pipeline(kit.store)
    await kit.arp(MAC, "192.168.0.28", t=1)
    await kit.arp(PROXY, "192.168.0.20", t=1)
    await _proxy_answer(kit, t=5)
    v = await kit.verdict(MAC)
    assert v.category == "laptop"
    assert v.model == "MacBook Pro (14-inch)"
    assert any(e.source == "dhcpv4" for e in v.evidence_chain)


async def test_sender_path_warm_loads_too(kit):
    await _seed_stored_verdict(kit)
    kit.pipeline = Pipeline(kit.store)
    await kit.arp(MAC, "192.168.0.28", t=1)
    v = await kit.store.verdicts.find_by_addr(MAC)
    assert v.category == "laptop" and v.model == "MacBook Pro (14-inch)"


async def test_rekey_only_change_raises_no_identity_shift(kit):
    await kit.arp(PROXY, "192.168.0.20")
    await kit.arp(MAC, "192.168.0.28")
    await kit.verdict(MAC)
    await _proxy_answer(kit, t=5)
    await kit.verdict(MAC)
    findings = await kit.store.findings.list_active() if hasattr(
        kit.store.findings, "list_active") else []
    cur = await kit.store.connection.execute("SELECT rule FROM findings WHERE hw_addr = ?", (MAC,))
    rules = {r[0] for r in await cur.fetchall()} | {f.rule for f in findings}
    assert "identity_shift" not in rules


async def test_owner_appears_in_flushed_set(kit):
    await kit.arp(PROXY, "192.168.0.20")
    await kit.arp(MAC, "192.168.0.28")
    await _proxy_answer(kit, t=5)
    changed = await kit.pipeline.flush_mdns(force=True)
    assert MAC in [m for m, _ in changed]
    assert MAC in [m for m, _ in kit.pipeline.take_flushed()]


async def test_flush_runs_on_packet_time(kit):
    await kit.arp(PROXY, "192.168.0.20")
    await kit.arp(MAC, "192.168.0.28")
    await _proxy_answer(kit, t=5)
    assert MAC in kit.pipeline._mdns_dirty
    await kit.arp("aa:00:00:00:00:99", "192.168.0.99", t=40)
    assert MAC not in kit.pipeline._mdns_dirty


async def test_rekeyed_evidence_is_excluded_from_correlation(kit):
    await kit.arp(PROXY, "192.168.0.20")
    await kit.arp(MAC, "192.168.0.28")
    await _proxy_answer(kit, t=5)
    sig = kit.pipeline._build_correlation_signals(MAC)
    assert "zaids-macbook-pro-m3" not in sig.values()


async def test_vmware_owner_caps_apple_rekey(kit):
    vm = "00:0c:29:f2:dd:10"
    await kit.arp(vm, "192.168.0.45")
    await kit.arp(PROXY, "192.168.0.20")
    inst = "Some Mac._companion-link._tcp.local"
    await kit.mdns(PROXY, "192.168.0.20", t=5, qr=1, an=[
        ("PTR", "_companion-link._tcp.local", inst, 4500),
        ("SRV", inst, ("vmhost.local", 49152)), ("A", "vmhost.local", "192.168.0.45")])
    ev = await kit.mdns_evidence(vm)
    for e in ev:
        if e.vendor == "Apple":
            assert e.certainty <= 0.30 and e.category is None
    v = await kit.verdict(vm)
    assert v.vendor != "Apple"


async def test_never_creates_a_host_from_third_party_data(kit):
    stranger = "ca:6d:3c:cd:3a:f8"
    mac = "80:a9:97:19:b9:4e"
    await kit.arp(mac, "192.168.0.28")
    p = await kit.mdns(mac, "192.168.0.28", t=1, qd=[("_apple-mobdev2._tcp.local", 12)], an=[
        ("PTR", "_apple-mobdev2._tcp.local",
         f"{stranger}@fe80::c86d:3cff:fecd:3af8-supportsRP-26._apple-mobdev2._tcp.local", 4500)])
    assert p.fields["ownership"] == {"pending": 1}
    assert await kit.store.hosts.find_by_addr(stranger) is None
    # The iPhone's own first packet releases the parked record
    await kit.arp(stranger, "192.168.0.101", t=2)
    v = await kit.verdict(stranger)
    assert v.category == "phone"
