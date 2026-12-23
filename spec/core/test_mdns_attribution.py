"""MDNS_ATTRIBUTION_PLAN §9: every sample packet, through the real chain.

The book is pre-seeded the way the live network does it: each sender ARPs
for its own IP (the MacBook for .28) and DHCP ACKs .101 to the iPhone.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from leetha.capture.packets import CapturedPacket
from leetha.import_pcap import _classify_frame

LINK = "pcap:mdns_cases.pcap"
MACBOOK = "80:a9:97:19:b9:4e"
IPHONE = "ca:6d:3c:cd:3a:f8"
ASSET654 = "08:f8:bc:73:d3:c6"
REDMI = "ca:f0:50:70:94:82"
WINDOWS = "40:1a:58:80:47:70"
VM = "00:0c:29:f2:dd:10"
JUNAID = "80:a9:97:10:32:84"
APPLETV = "f0:b3:ec:11:22:33"

SEEDS = [(MACBOOK, "192.168.0.28"), (ASSET654, "192.168.0.88"),
         (REDMI, "192.168.0.152"), (WINDOWS, "192.168.0.47"), (VM, "192.168.0.45"),
         (JUNAID, "192.168.0.71"), (APPLETV, "192.168.0.20")]


async def _replay(kit, frames, path_of):
    t0 = datetime.fromtimestamp(float(frames[0].time)) - timedelta(seconds=60)
    pl = kit.pipeline
    for mac, ip in SEEDS:
        await pl.process(CapturedPacket(protocol="arp", hw_addr=mac, ip_addr=ip,
                                        fields={"op": 1}, interface=LINK, captured_at=t0))
    await pl.process(CapturedPacket(
        protocol="dhcp_server", hw_addr="00:11:22:33:44:01", ip_addr="192.168.0.1",
        fields={"message_type": 5, "client_mac": IPHONE, "offered_ip": "192.168.0.101"},
        interface=LINK, captured_at=t0))
    await pl.process(CapturedPacket(protocol="arp", hw_addr=IPHONE, ip_addr="192.168.0.101",
                                    fields={"op": 1}, interface=LINK, captured_at=t0))
    out = {}
    for i, f in enumerate(frames, 1):
        pkt = _classify_frame(f, LINK)
        assert pkt is not None and not isinstance(pkt, list), f"packet {i} not parsed"
        assert pkt.protocol == "mdns"
        await pl.process(pkt)
        out[i] = pkt
    await pl.flush_mdns(force=True)
    return out


async def _ev(kit, mac):
    v = await kit.store.verdicts.find_by_addr(mac)
    return v, [e for e in (v.evidence_chain if v else []) if e.source.startswith("mdns")]


async def test_sample_packets_go_to_their_owners(kit, frames, ns):
    pkts = await _replay(kit, frames, ns.path_of)

    # 1 / 3: the Macs' known answers feed the iPhone, re-keyed via its embedded MAC
    assert pkts[1].fields["ownership"] == {"rekey_embedded": 1}
    assert "apple_device_sync_host" in pkts[1].fields["roles"]
    assert pkts[1].fields.get("owned_services") is None

    # 2: the iPhone's own response is proven by A = source IP
    assert pkts[2].fields["ownership"] == {"self_proven": 1}
    v, ev = await _ev(kit, IPHONE)
    assert (v.category, v.vendor, v.platform) == ("phone", "Apple", "iOS")
    assert v.hostname == "Zaids-iPhone"
    assert any(ns.path_of(e) == "rekey_embedded" for e in ev)

    # 3: a browsing Mac is not a reflector
    assert kit.pipeline._mdns.reflectors == set()

    # 12: the Sleep Proxy's records go to the sleeping MacBook, not the Apple TV
    assert pkts[12].fields["ownership"] == {"rekey_address": 1}
    v_tv, ev_tv = await _ev(kit, APPLETV)
    assert not any(e.hostname for e in ev_tv)
    # (The OUI registry may still call an Apple OUI a "phone" -- review §5.2,
    # out of scope here. No *mDNS* evidence may give the proxy a category.)
    assert not any(e.category for e in ev_tv)

    # Headline device: the MacBook
    v, ev = await _ev(kit, MACBOOK)
    assert v.category == "laptop"
    assert v.vendor == "Apple"
    assert v.platform == "macOS"
    assert v.hostname == "Zaids-MacBook-Pro-M3"
    assert v.hostname != "Android"
    assert any(e.source == "mdns_apple_model" for e in ev)
    assert any(e.source == "mdns_probe" and e.hostname == "Zaids-MacBook-Pro-M3" for e in ev)
    assert any(ns.path_of(e) == "rekey_address" for e in ev)
    # The iPhone record it carried is not its identity
    assert not any(e.category == "phone" for e in ev)


async def test_browsers_get_roles_not_identity(kit, frames, ns):
    pkts = await _replay(kit, frames, ns.path_of)
    # 7: Cast browse is not a Cast device
    assert pkts[7].fields["roles"] == ["cast_sender"]
    _, ev = await _ev(kit, REDMI)
    assert not any(e.category == "smart_speaker" for e in ev)
    # 8: print/scan browse is not a printer
    assert pkts[8].fields["browse_services"] == [
        "_ipp._tcp", "_ipps._tcp", "_uscan._tcp", "_uscans._tcp"]
    _, ev = await _ev(kit, WINDOWS)
    assert not any(e.category in ("printer", "scanner") for e in ev)
    # 9 / 10: the VM gets no Apple vendor and no hostname from others' records
    v, ev = await _ev(kit, VM)
    assert v.vendor != "Apple"
    assert not any(e.hostname for e in ev)
    assert not any(e.vendor == "Apple" for e in ev)
    # 11: Junaid's Mac does not take Hamza's model
    _, ev = await _ev(kit, JUNAID)
    assert not any(e.model for e in ev)
    # 5: adb known answer never becomes a hostname
    _, ev = await _ev(kit, MACBOOK)
    assert not any((e.hostname or "").lower() == "android" for e in ev)
    for e in ev:
        if e.source == "mdns_browse" and not (e.raw or {}).get("combination"):
            assert e.vendor is None and e.category is None and e.platform is None


async def test_directory_resolves_known_answers_after_the_owner_speaks(kit, ns):
    """Packet 3 / 11 style: a known answer is parked until the owner's own
    response teaches the directory, then delivered via rekey_directory."""
    hamza = "3c:22:fb:00:00:01"
    await kit.arp(hamza, "192.168.0.60", t=0)
    await kit.arp(JUNAID, "192.168.0.71", t=0)
    inst = "Hamza’s MacBook Air._device-info._tcp.local"
    # Junaid's Mac queries with Hamza's TXT as a known answer -> pending
    p = await kit.mdns(JUNAID, "192.168.0.71", t=10,
                       qd=[(inst, 16)], an=[("TXT", inst, {"model": "MacBookAir10,1"}, 4500)])
    assert p.fields["ownership"] == {"pending": 1}
    # Hamza's Mac announces its _smb with SRV/A (proven) and _device-info
    smb = "Hamza’s MacBook Air._smb._tcp.local"
    await kit.mdns(hamza, "192.168.0.60", t=20, qr=1,
                   an=[("PTR", "_smb._tcp.local", smb, 4500),
                       ("SRV", smb, ("Hamzas-MBA.local", 445)),
                       ("A", "Hamzas-MBA.local", "192.168.0.60")])
    # A later known answer for the same instance now resolves via the directory
    p = await kit.mdns(JUNAID, "192.168.0.71", t=30,
                       qd=[("_smb._tcp.local", 12)], an=[("PTR", "_smb._tcp.local", smb, 4500)])
    assert p.fields["ownership"] == {"rekey_directory": 1}
    v = await kit.verdict(hamza)
    assert v.hostname == "Hamzas-MBA"
    # The parked _device-info known answer was released by the label proof
    ev = await kit.mdns_evidence(hamza)
    assert any(e.source == "mdns_apple_model" and ns.path_of(e) == "rekey_directory"
               for e in ev)
    assert v.category == "laptop"
    assert not any(e.model for e in await kit.mdns_evidence(JUNAID))
