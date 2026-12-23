"""Per-packet cost with a 30-known-answer query (plan §10.5)."""
from __future__ import annotations

import time


async def test_thirty_known_answers_under_budget(kit, ns):
    sender = "80:a9:97:19:b9:4e"
    await kit.arp(sender, "192.168.0.28")
    owners = [f"3c:22:fb:00:01:{i:02x}" for i in range(30)]
    for i, m in enumerate(owners):
        await kit.arp(m, f"192.168.1.{i + 1}")
    an = [("PTR", "_apple-mobdev2._tcp.local",
           f"{m}@fe80::1-supportsRP-26._apple-mobdev2._tcp.local", 4500) for m in owners]
    frames = [ns.mdns_frame(sender, "192.168.0.28", qd=[("_apple-mobdev2._tcp.local", 12)],
                            an=an, t=kit.at(10 + i)) for i in range(20)]
    from leetha.import_pcap import _classify_frame
    pkts = [_classify_frame(f, ns.LINK) for f in frames]
    await kit.pipeline.process(pkts[0])          # warm
    start = time.perf_counter()
    for p in pkts[1:]:
        await kit.pipeline._mdns.attribute(p, p.mdns_analysis)
    per_packet = (time.perf_counter() - start) / (len(pkts) - 1)
    # Attribution with warm in-memory state (dedup hits after the first packet)
    print(f"attribution: {per_packet * 1000:.3f} ms per packet")
    assert per_packet < 0.0005, f"{per_packet * 1000:.2f} ms per packet"
