"""Full mDNS message model built from a scapy DNS layer.

Every section is kept (questions, answers, authority, additional) together
with the header flags, so later stages can tell a known-answer list from a
response and a probe from a browse.  The message is attached to the
``CapturedPacket`` as a non-persisted attribute; only a small summary goes
into ``packet.fields``.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

# rrtype numbers used here
A, PTR, TXT, AAAA, SRV, OPT, NSEC, ANY = 1, 12, 16, 28, 33, 41, 47, 255

SECTION_ANSWER = "an"
SECTION_AUTHORITY = "ns"
SECTION_ADDITIONAL = "ar"


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def norm_name(name: str) -> str:
    """Lower-case, strip the trailing dot. Keeps spaces and Unicode."""
    return (name or "").rstrip(".").lower()


def strip_local(name: str) -> str:
    n = (name or "").rstrip(".")
    if n.lower().endswith(".local"):
        n = n[:-6]
    return n


@dataclass
class MdnsQuestion:
    name: str
    qtype: int
    unicast_response: bool = False


@dataclass
class MdnsRecord:
    section: str            # "an" | "ns" | "ar"
    rrtype: int
    name: str               # owner name, trailing dot removed, case kept
    ttl: int = 0
    cache_flush: bool = False
    # Decoded rdata: str for A/AAAA/PTR, (target, port) for SRV, dict for TXT
    value: object = None
    txt_raw: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return norm_name(self.name)


@dataclass
class MdnsMessage:
    qr: int
    opcode: int = 0
    rcode: int = 0
    aa: bool = False
    tc: bool = False
    src_ip: str = ""        # IPv4 or IPv6 source address
    src_port: int = 5353
    dst_port: int = 5353
    questions: list[MdnsQuestion] = field(default_factory=list)
    records: list[MdnsRecord] = field(default_factory=list)
    edns_owner_mac: str | None = None

    @property
    def is_response(self) -> bool:
        return bool(self.qr)

    @property
    def src_v4(self) -> str | None:
        return self.src_ip if self.src_ip and ":" not in self.src_ip else None

    @property
    def src_v6(self) -> str | None:
        return self.src_ip.lower() if self.src_ip and ":" in self.src_ip else None

    @property
    def is_legacy_unicast(self) -> bool:
        """Response to a legacy (non-5353 source port) query (RFC 6762 §6.7)."""
        return bool(self.qr) and self.dst_port != 5353

    def digest(self) -> str:
        """Stable digest of the whole message, used for engine dedup."""
        h = hashlib.blake2b(digest_size=12)
        h.update(f"{self.qr}|{self.tc}|".encode())
        for q in self.questions:
            h.update(f"q|{norm_name(q.name)}|{q.qtype}\0".encode("utf-8", "replace"))
        goodbye = False
        for r in self.records:
            if r.ttl == 0 and r.rrtype != OPT:
                goodbye = True
            h.update(f"r|{r.section}|{r.key}|{r.rrtype}|{r.value!r}\0".encode("utf-8", "replace"))
        h.update(b"bye" if goodbye else b"")
        return h.hexdigest()


def _parse_txt(rdata) -> tuple[dict, list[str]]:
    items: list[str] = []
    if isinstance(rdata, (bytes, bytearray)):
        data = bytes(rdata)
        pos = 0
        while pos < len(data):
            ln = data[pos]
            pos += 1
            if ln == 0 or pos + ln > len(data):
                break
            items.append(data[pos:pos + ln].decode("utf-8", errors="replace"))
            pos += ln
    elif isinstance(rdata, (list, tuple)):
        items = [_text(i) for i in rdata]
    elif rdata:
        items = [_text(rdata)]
    out: dict[str, str] = {}
    for s in items:
        if "=" in s:
            k, _, v = s.partition("=")
            k = k.strip().lower()
            if k and k not in out:
                out[k] = v.strip()
    return out, items


def _edns_owner(rr) -> str | None:
    """EDNS0 Owner option (code 4): version, seq, primary MAC (6 bytes)."""
    try:
        for opt in getattr(rr, "rdata", None) or []:
            if getattr(opt, "optcode", None) == 4:
                mac = getattr(opt, "primary_mac", None)     # scapy EDNS0OWN
                if mac:
                    return str(mac).lower()
                data = bytes(getattr(opt, "optdata", b"") or b"")
                if len(data) >= 8:
                    return data[2:8].hex(":")
    except Exception:
        return None
    return None


def _decode_record(rr, section: str) -> MdnsRecord | None:
    rrtype = int(getattr(rr, "type", 0) or 0)
    name = _text(getattr(rr, "rrname", b"")).rstrip(".")
    rec = MdnsRecord(
        section=section, rrtype=rrtype, name=name,
        ttl=int(getattr(rr, "ttl", 0) or 0),
        cache_flush=bool(getattr(rr, "cacheflush", 0)),
    )
    if rrtype == SRV:
        rec.value = (_text(getattr(rr, "target", b"")).rstrip("."),
                     int(getattr(rr, "port", 0) or 0))
    elif rrtype == TXT:
        rec.value, rec.txt_raw = _parse_txt(getattr(rr, "rdata", None))
    elif rrtype in (A, AAAA):
        rec.value = _text(getattr(rr, "rdata", "")).lower()
    elif rrtype == PTR:
        rec.value = _text(getattr(rr, "rdata", "")).rstrip(".")
    elif rrtype == OPT:
        rec.value = None
    else:
        rec.value = None
    return rec


def from_scapy(dns, src_ip: str = "", src_port: int = 5353,
               dst_port: int = 5353) -> MdnsMessage:
    """Build an :class:`MdnsMessage` from a scapy ``DNS`` layer."""
    msg = MdnsMessage(
        qr=int(dns.qr or 0), opcode=int(dns.opcode or 0), rcode=int(dns.rcode or 0),
        aa=bool(dns.aa), tc=bool(dns.tc), src_ip=src_ip or "",
        src_port=src_port, dst_port=dst_port,
    )
    for q in (dns.qd or []):
        try:
            msg.questions.append(MdnsQuestion(
                name=_text(q.qname).rstrip("."), qtype=int(q.qtype or 0),
                unicast_response=bool(getattr(q, "unicastresponse", 0)),
            ))
        except Exception:
            continue
    for section in (SECTION_ANSWER, SECTION_AUTHORITY, SECTION_ADDITIONAL):
        for rr in (getattr(dns, section, None) or []):
            try:
                if int(getattr(rr, "type", 0) or 0) == OPT:
                    owner = _edns_owner(rr)
                    if owner:
                        msg.edns_owner_mac = owner
                    continue
                rec = _decode_record(rr, section)
                if rec is not None:
                    msg.records.append(rec)
            except Exception:
                continue
    return msg
