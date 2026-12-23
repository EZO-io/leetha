"""Engine mDNS dedup keyed on the full message (plan §10.1)."""
from __future__ import annotations

import queue

from leetha.capture.engine import PacketCapture
from leetha.capture.protocols.discovery import parse_mdns


def _frame(**kw):
    from mdns_frames import mdns_frame
    return mdns_frame("80:a9:97:19:b9:4e", "192.168.0.28", **kw)


def _engine():
    eng = PacketCapture.__new__(PacketCapture)
    PacketCapture.__init__(eng, interface=None)
    eng._output = queue.Queue()
    return eng


def _push(eng, frame):
    pkt = parse_mdns(frame)
    pkt.interface = "eth0"
    eng._enqueue(pkt)


def test_distinct_messages_kept_repeats_dropped():
    eng = _engine()
    browse = dict(qd=[("_rfb._tcp.local", 12)])
    _push(eng, _frame(**browse))
    _push(eng, _frame(**browse))                                     # exact repeat
    _push(eng, _frame(qd=[("_rfb._tcp.local", 12)],
                      an=[("PTR", "_rfb._tcp.local", "A._rfb._tcp.local", 4500)]))  # KA list
    _push(eng, _frame(qd=[("Box.local", 255)], ns=[("A", "Box.local", "192.168.0.28")]))  # probe
    _push(eng, _frame(qr=1, an=[("A", "Box.local", "192.168.0.28", 0)]))                  # goodbye
    _push(eng, _frame(qr=1, an=[("A", "Box.local", "192.168.0.28", 120)]))                # announce
    assert eng._output.qsize() == 5
