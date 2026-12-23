"""NetBIOS / LLMNR: only names a device claims for itself become hostnames.

Covers WRONG_VALUES rows 1-2: browse queries (WORKGROUP<1D>, __MSBROWSE__),
nmblookup node-status wildcards and LLMNR queries used to be stored as the
sender's hostname, and any NetBIOS suffix claimed "Windows" at 0.8.
"""
from __future__ import annotations

import struct

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.layers.llmnr import LLMNRQuery, LLMNRResponse
from scapy.layers.dns import DNSQR, DNSRR
from scapy.packet import Raw

from leetha.capture.packets import CapturedPacket
from leetha.capture.protocols.discovery import parse_llmnr_netbios, parse_nbns
from leetha.fingerprint.lookup import SignatureMatcher
from leetha.processors.names import NameResolutionProcessor
from leetha.evidence.hostname import is_valid_hostname

SRC = "192.168.0.93"


def _encode(name: bytes, suffix: int) -> bytes:
    raw = name.ljust(15, b" ")[:15] + bytes([suffix])
    out = bytearray()
    for b in raw:
        out += bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)])
    return b"\x20" + bytes(out) + b"\x00"


def _header(flags: int, qd=0, an=0, ns=0, ar=0) -> bytes:
    return struct.pack("!HHHHHH", 0x1234, flags, qd, an, ns, ar)


def _query(name: bytes, suffix: int) -> bytes:
    # Broadcast name query (opcode 0, B flag)
    return _header(0x0110, qd=1) + _encode(name, suffix) + b"\x00\x20\x00\x01"


def _registration(name: bytes, suffix: int, ip: str, group=False, pointer=True) -> bytes:
    flags = (5 << 11) | 0x0110
    rr_name = b"\xc0\x0c" if pointer else _encode(name, suffix)
    nb_flags = 0x8000 if group else 0x0000
    rdata = struct.pack("!H", nb_flags) + bytes(int(x) for x in ip.split("."))
    return (_header(flags, qd=1, ar=1) + _encode(name, suffix) + b"\x00\x20\x00\x01"
            + rr_name + b"\x00\x20\x00\x01" + struct.pack("!IH", 300000, 6) + rdata)


def _positive_response(name: bytes, suffix: int, ip: str) -> bytes:
    rdata = struct.pack("!H", 0) + bytes(int(x) for x in ip.split("."))
    return (_header(0x8500, an=1) + _encode(name, suffix) + b"\x00\x20\x00\x01"
            + struct.pack("!IH", 300000, 6) + rdata)


def _node_status_response(entries: list[tuple[bytes, int, bool]]) -> bytes:
    body = bytes([len(entries)])
    for name, suffix, group in entries:
        body += name.ljust(15, b" ")[:15] + bytes([suffix]) + struct.pack(
            "!H", 0x8400 if group else 0x0400)
    body += b"\x00" * 46  # statistics
    return (_header(0x8400, an=1) + _encode(b"*", 0x00) + b"\x00\x21\x00\x01"
            + struct.pack("!IH", 0, len(body)) + body)


def _evidence(fields: dict):
    pkt = CapturedPacket(protocol="netbios", hw_addr="aa:bb:cc:00:00:01",
                         ip_addr=SRC, fields=fields)
    return NameResolutionProcessor().analyze(pkt)


def _hostnames(fields: dict) -> list[str]:
    return [e.hostname for e in _evidence(fields) if e.hostname]


# --------------------------------------------------------------- classification

def test_workgroup_browse_query_is_not_a_hostname():
    f = parse_nbns(_query(b"WORKGROUP", 0x1D), SRC)
    assert f["nbns_kind"] == "query"
    assert _hostnames(f) == []


def test_msbrowse_name_is_rejected():
    f = parse_nbns(_query(b"\x01\x02__MSBROWSE__\x02", 0x01), SRC)
    assert "query_name" not in f
    assert _hostnames(f) == []


def test_node_status_request_wildcard_is_not_a_hostname():
    f = parse_nbns(_header(0x0000, qd=1) + _encode(b"*", 0x00) + b"\x00\x21\x00\x01", SRC)
    assert "query_name" not in f
    assert _hostnames(f) == []


def test_registration_with_pointer_is_own_name():
    f = parse_nbns(_registration(b"ZAIN-PC", 0x00, SRC), SRC)
    assert f["nbns_kind"] == "own_name"
    assert _hostnames(f) == ["ZAIN-PC"]


def test_registration_with_full_name_is_own_name():
    f = parse_nbns(_registration(b"ZAIN-PC", 0x20, SRC, pointer=False), SRC)
    assert f["nbns_kind"] == "own_name"


def test_group_registration_is_never_a_hostname():
    f = parse_nbns(_registration(b"7VALS", 0x00, SRC, group=True), SRC)
    assert f["nbns_kind"] == "group"
    assert _hostnames(f) == []


def test_unique_master_browser_name_is_the_workgroup_not_the_host():
    # A local master browser registers the *workgroup* as a unique <1D> name.
    f = parse_nbns(_registration(b"7VALS", 0x1D, SRC), SRC)
    assert f["nbns_kind"] == "own_name"
    assert _hostnames(f) == []


def test_wins_answer_for_another_host_is_not_own_name():
    f = parse_nbns(_positive_response(b"OTHER-PC", 0x00, "192.168.0.50"), SRC)
    assert f["nbns_kind"] == "query"


def test_positive_response_from_owner_is_own_name():
    f = parse_nbns(_positive_response(b"ZAIN-PC", 0x00, SRC), SRC)
    assert f["nbns_kind"] == "own_name"


def test_node_status_response_gives_unique_workstation_name():
    f = parse_nbns(_node_status_response([
        (b"WORKGROUP", 0x00, True), (b"FILESRV", 0x20, False),
        (b"FILESRV", 0x00, False)]), SRC)
    assert f["nbns_kind"] == "node_status"
    assert f["query_name"] == "FILESRV"
    assert _hostnames(f) == ["FILESRV"]


# ------------------------------------------------------------- platform claims

def test_query_gives_no_server_or_suffix_claim():
    m = SignatureMatcher().match_netbios("WORKGROUP", "netbios", 0x1D, nbns_kind="query")
    assert m is None or (m.device_type is None and m.confidence <= 0.30)


def test_file_server_suffix_does_not_claim_windows_or_server():
    # Samba on macOS/Linux registers <20> exactly like Windows.
    m = SignatureMatcher().match_netbios("ZAIN-MAC", "netbios", 0x20, nbns_kind="own_name")
    assert m is None or (m.device_type is None and m.confidence <= 0.30)


def test_llmnr_hint_is_weak_but_present():
    m = SignatureMatcher().match_netbios("", "llmnr", None, nbns_kind="query")
    assert m is not None and m.os_family == "Windows" and m.confidence <= 0.30


# ----------------------------------------------------------------------- LLMNR

def _llmnr(payload):
    return (Ether(src="aa:bb:cc:00:00:01") / IP(src=SRC, dst="224.0.0.252")
            / UDP(sport=5355, dport=5355) / payload)


def test_llmnr_query_is_not_a_hostname():
    pkt = parse_llmnr_netbios(_llmnr(LLMNRQuery(qd=DNSQR(qname="fileserver"))))
    assert pkt is not None and pkt.fields["nbns_kind"] == "query"
    assert "query_name" not in pkt.fields


def test_llmnr_response_is_own_name():
    resp = LLMNRResponse(qr=1, qd=DNSQR(qname="ZAIN-PC"),
                         an=DNSRR(rrname="ZAIN-PC", rdata=SRC))
    pkt = parse_llmnr_netbios(_llmnr(resp))
    assert pkt is not None and pkt.fields["nbns_kind"] == "own_name"
    assert pkt.fields["query_name"] == "ZAIN-PC"


def test_nbns_over_scapy_frame():
    frame = (Ether(src="aa:bb:cc:00:00:01") / IP(src=SRC, dst="192.168.3.255")
             / UDP(sport=137, dport=137) / Raw(_query(b"WORKGROUP", 0x1D)))
    pkt = parse_llmnr_netbios(frame)
    assert pkt.fields["nbns_kind"] == "query"


# ------------------------------------------------------------------ validator

def test_validator_rejects_workgroup_names_and_control_bytes():
    for name in ("WORKGROUP", "MSHOME", "__MSBROWSE__", "*", "\x01\x02__MSBROWSE__\x02",
                 "*\x00\x00\x00"):
        assert not is_valid_hostname(name), name
    assert is_valid_hostname("ZAIN-PC")
