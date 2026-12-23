"""Shared helpers for the mDNS attribution specs.

Frames are built with scapy, serialised and re-dissected, then sent through
the production chain: ``import_pcap._classify_frame`` -> processor ->
``Pipeline.process``.
"""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from mdns_frames import T0, mdns_frame

FIXTURE_PCAP = Path(__file__).resolve().parent.parent / "fixtures" / "mdns" / "mdns_cases.pcap"
LINK = "eth-test"


class Kit:
    def __init__(self, store, pipeline):
        self.store = store
        self.pipeline = pipeline
        self.t = T0

    def at(self, seconds: float) -> datetime:
        return T0 + timedelta(seconds=seconds)

    async def arp(self, mac, ip, t=0, link=LINK):
        from leetha.capture.packets import CapturedPacket
        await self.pipeline.process(CapturedPacket(
            protocol="arp", hw_addr=mac, ip_addr=ip, fields={"op": 1},
            interface=link, captured_at=self.at(t)))

    async def dhcp_ack(self, server_mac, client_mac, ip, t=0, msg_type=5, link=LINK):
        from leetha.capture.packets import CapturedPacket
        await self.pipeline.process(CapturedPacket(
            protocol="dhcp_server", hw_addr=server_mac, ip_addr="192.168.0.1",
            fields={"message_type": msg_type, "client_mac": client_mac,
                    "offered_ip": ip, "role": "dhcp_server"},
            interface=link, captured_at=self.at(t)))

    async def frame(self, frame, link=LINK):
        from leetha.import_pcap import _classify_frame
        pkt = _classify_frame(frame, link)
        pkts = pkt if isinstance(pkt, list) else [pkt]
        for p in pkts:
            if p is not None:
                await self.pipeline.process(p)
        return pkts[0]

    async def mdns(self, src_mac, src_ip, t=0, link=LINK, **kw):
        return await self.frame(mdns_frame(src_mac, src_ip, t=self.at(t), **kw), link=link)

    async def verdict(self, mac):
        await self.pipeline.flush_mdns(force=True)
        return await self.store.verdicts.find_by_addr(mac)

    async def mdns_evidence(self, mac):
        v = await self.verdict(mac)
        return [e for e in (v.evidence_chain if v else []) if e.source.startswith("mdns")]


@pytest.fixture
async def kit():
    import leetha.processors  # noqa: F401
    import leetha.rules.discovery  # noqa: F401
    from leetha.core.pipeline import Pipeline
    from leetha.store.store import Store

    store = Store(":memory:")
    await store.initialize()
    pipeline = Pipeline(store)
    yield Kit(store, pipeline)
    await store.close()


@pytest.fixture
def frames():
    from scapy.all import rdpcap
    return rdpcap(str(FIXTURE_PCAP))


def path_of(ev) -> str | None:
    return ((ev.raw or {}).get("attribution") or {}).get("path")


@pytest.fixture
def ns():
    return SimpleNamespace(LINK=LINK, T0=T0, path_of=path_of, mdns_frame=mdns_frame)
