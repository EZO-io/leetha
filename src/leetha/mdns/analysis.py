"""Stateless per-packet mDNS analysis.

Splits one :class:`MdnsMessage` into

* **claims** -- records about one subject (a service instance or a host),
  with every owner identifier the packet itself carries, and a *stateless*
  path hint that rules 1, 2, 3, 7 and 8 of the attribution ladder can decide
  from this packet alone;
* **reporter facts** -- true statements about the sender: what it browses,
  which host name it probes for, whether it advertises a Sleep Proxy.

Nothing here keeps state. The pipeline's attributor refines the hints with
the address book and the name directory.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from leetha.mdns.message import (
    A, AAAA, ANY, PTR, SRV, TXT, MdnsMessage, norm_name, strip_local,
)

# Paths decided from one packet
SELF_PROVEN = "self_proven"
SELF_EMBEDDED = "self_embedded"
SELF_ASSUMED = "self_assumed"
FOREIGN = "foreign"
SELF_PATHS = frozenset({SELF_PROVEN, SELF_EMBEDDED, SELF_ASSUMED})

_SVC_RE = re.compile(r"(_[^.]+\._(?:tcp|udp))(?:\.local)?$", re.IGNORECASE)
_INSTANCE_RE = re.compile(r"^(?P<label>.+?)\.(?P<svc>_[^.]+\._(?:tcp|udp))\.local$",
                          re.IGNORECASE | re.DOTALL)
_MAC = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
_MOBDEV_RE = re.compile(rf"^({_MAC})@([0-9a-f:]+)", re.IGNORECASE)
_RAOP_RE = re.compile(r"^([0-9a-f]{12})@", re.IGNORECASE)
_WORKSTATION_RE = re.compile(rf"\[({_MAC})\]\s*$", re.IGNORECASE)
_HEX12_RE = re.compile(r"^[0-9a-f]{12}$", re.IGNORECASE)

# Browsed service -> role tag (MDNS_ATTRIBUTION_PLAN §7.1)
BROWSE_ROLES: dict[str, str] = {
    "_apple-mobdev2._tcp": "apple_device_sync_host",
    "_rfb._tcp": "file_share_client",
    "_smb._tcp": "file_share_client",
    "_afpovertcp._tcp": "file_share_client",
    "_adisk._tcp": "file_share_client",
    "_companion-link._tcp": "apple_ecosystem_client",
    "_rdlink._tcp": "apple_ecosystem_client",
    "_airplay._tcp": "airplay_sender",
    "_raop._tcp": "airplay_sender",
    "_googlecast._tcp": "cast_sender",
    "_ipp._tcp": "print_scan_client",
    "_ipps._tcp": "print_scan_client",
    "_printer._tcp": "print_scan_client",
    "_pdl-datastream._tcp": "print_scan_client",
    "_uscan._tcp": "print_scan_client",
    "_uscans._tcp": "print_scan_client",
    "_adb-tls-connect._tcp": "adb_client",
    "_adb-tls-pairing._tcp": "adb_client",
    "_sleep-proxy._udp": "sleep_proxy_client",
    "_hap._tcp": "home_controller",
    "_homekit._tcp": "home_controller",
    "_spotify-connect._tcp": "spotify_client",
}

THREAD_SERVICES = frozenset({"_hap._udp", "_matter._tcp", "_matterc._udp"})


def service_type_of(name: str) -> str | None:
    """``Label._rfb._tcp.local`` / ``_rfb._tcp.local`` -> ``_rfb._tcp``."""
    m = _SVC_RE.search((name or "").rstrip("."))
    return m.group(1).lower() if m else None


def split_instance(name: str) -> tuple[str | None, str | None]:
    """Full instance name -> (label, service_type)."""
    m = _INSTANCE_RE.match((name or "").rstrip("."))
    if not m:
        return None, None
    return m.group("label"), m.group("svc").lower()


def mac_from_eui64(addr: str) -> str | None:
    """Derive the MAC from a modified-EUI-64 IPv6 interface identifier."""
    try:
        ip = ipaddress.IPv6Address(addr.split("%")[0])
    except (ValueError, AttributeError):
        return None
    b = ip.packed
    if b[11] != 0xFF or b[12] != 0xFE:
        return None
    mac = bytes([b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]])
    return mac.hex(":")


def _fmt_mac(raw: str) -> str | None:
    raw = (raw or "").strip().lower().replace("-", ":")
    if _HEX12_RE.match(raw):
        raw = ":".join(raw[i:i + 2] for i in range(0, 12, 2))
    if re.fullmatch(_MAC, raw):
        if raw in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return None
        return raw
    return None


@dataclass
class Claim:
    """Records about one subject, as reported by the packet's sender."""
    kind: str                         # "instance" | "host"
    key: str                          # normalised subject key
    service_type: str | None = None
    label: str | None = None
    instance: str | None = None       # full instance name, original case
    host: str | None = None           # host name without .local, original case
    port: int | None = None
    txt: dict = field(default_factory=dict)
    ipv4: set = field(default_factory=set)
    ipv6: set = field(default_factory=set)
    embedded_macs: set = field(default_factory=set)   # name the owner
    hw_macs: set = field(default_factory=set)         # hardware MAC (identity link)
    known_answer: bool = False
    goodbye: bool = False
    rrtypes: set = field(default_factory=set)
    sections: set = field(default_factory=set)
    path_hint: str = SELF_ASSUMED
    reason: str = ""
    reverse_ip: str | None = None     # set for reverse-PTR host claims

    @property
    def host_key(self) -> str | None:
        return host_key(self.host) if self.host else None

    def record_digest(self) -> str:
        return "|".join((
            self.kind, self.key, ",".join(sorted(map(str, self.rrtypes))),
            str(self.host_key), str(self.port),
            ",".join(f"{k}={v}" for k, v in sorted(self.txt.items())),
            ",".join(sorted(self.ipv4)), ",".join(sorted(self.ipv6)),
        ))


@dataclass
class PacketAnalysis:
    qr: int
    skip: bool = False
    is_probe: bool = False
    claims: list[Claim] = field(default_factory=list)
    browse_services: list[str] = field(default_factory=list)
    roles: set = field(default_factory=set)
    probe_hostnames: list[str] = field(default_factory=list)
    self_hosts: set = field(default_factory=set)        # host keys proven by sender
    sleep_proxy: bool = False
    border_router: bool = False
    edns_owner_mac: str | None = None

    def self_claims(self) -> list[Claim]:
        return [c for c in self.claims if c.path_hint in SELF_PATHS]

    def owned_service_types(self) -> list[str]:
        seen: list[str] = []
        for c in self.self_claims():
            if c.service_type and c.service_type not in seen:
                seen.append(c.service_type)
        return seen


def host_key(name: str | None) -> str:
    """Normalised host key: lower-case, no trailing dot, no ``.local``."""
    return norm_name(strip_local(name or ""))


def _reverse_ip(name: str) -> str | None:
    n = norm_name(name)
    try:
        if n.endswith(".in-addr.arpa"):
            parts = n[: -len(".in-addr.arpa")].split(".")
            if len(parts) == 4:
                return str(ipaddress.IPv4Address(".".join(reversed(parts))))
        if n.endswith(".ip6.arpa"):
            nibbles = n[: -len(".ip6.arpa")].split(".")
            if len(nibbles) == 32:
                h = "".join(reversed(nibbles))
                return str(ipaddress.IPv6Address(int(h, 16)))
    except ValueError:
        return None
    return None


def analyze(msg: MdnsMessage, sender_mac: str) -> PacketAnalysis:
    """Split *msg* into claims and reporter facts (stateless)."""
    sender = (sender_mac or "").lower()
    out = PacketAnalysis(qr=msg.qr, edns_owner_mac=msg.edns_owner_mac)
    if msg.opcode != 0 or msg.rcode != 0:
        out.skip = True
        return out

    is_query = not msg.qr
    probe_records = []
    if is_query and msg.questions and any(q.qtype == ANY for q in msg.questions):
        probe_records = [r for r in msg.records if r.section == "ns"]
    out.is_probe = bool(probe_records)

    # Records that make claims: responses -> every section; queries -> the
    # answer (and additional) section, i.e. the known-answer list.
    claim_records = [
        r for r in msg.records
        if (msg.qr or r.section in ("an", "ar"))
    ]
    known = bool(is_query)

    host_addrs: dict[str, tuple[set, set, str]] = {}
    instances: dict[str, Claim] = {}
    host_claims: dict[str, Claim] = {}

    def inst(full_name: str) -> Claim | None:
        label, svc = split_instance(full_name)
        if not svc:
            return None
        key = norm_name(full_name)
        c = instances.get(key)
        if c is None:
            c = Claim(kind="instance", key=key, service_type=svc, label=label,
                      instance=full_name.rstrip("."), known_answer=known)
            instances[key] = c
        return c

    all_bye: dict[str, bool] = {}

    def mark(c: Claim, rec) -> None:
        c.rrtypes.add(rec.rrtype)
        c.sections.add(rec.section)
        all_bye[c.key] = all_bye.get(c.key, True) and rec.ttl == 0

    for r in claim_records:
        if r.rrtype in (A, AAAA):
            hk = host_key(r.name)
            v4, v6, orig = host_addrs.setdefault(hk, (set(), set(), r.name))
            if r.value:
                (v4 if r.rrtype == A else v6).add(str(r.value))
            hc = host_claims.get(hk)
            if hc is None:
                hc = Claim(kind="host", key=hk, host=strip_local(r.name), known_answer=known)
                host_claims[hk] = hc
            mark(hc, r)
        elif r.rrtype == PTR:
            rev = _reverse_ip(r.name)
            if rev:
                target = str(r.value or "")
                hk = host_key(target)
                hc = host_claims.get(hk)
                if hc is None:
                    hc = Claim(kind="host", key=hk, host=strip_local(target), known_answer=known)
                    host_claims[hk] = hc
                hc.reverse_ip = rev
                mark(hc, r)
                continue
            if norm_name(r.name).startswith("_services._dns-sd."):
                continue
            target = str(r.value or "")
            c = inst(target)
            if c is not None:
                mark(c, r)
        elif r.rrtype == SRV:
            c = inst(r.name)
            if c is not None and isinstance(r.value, tuple):
                c.host = strip_local(r.value[0]) or None
                c.port = r.value[1] or None
                mark(c, r)
        elif r.rrtype == TXT:
            c = inst(r.name)
            if c is not None:
                if isinstance(r.value, dict):
                    c.txt.update(r.value)
                mark(c, r)

    # Attach addresses, embedded identifiers
    targeted_hosts: set[str] = set()
    for c in instances.values():
        if c.host_key and c.host_key in host_addrs:
            v4, v6, _ = host_addrs[c.host_key]
            c.ipv4 |= v4
            c.ipv6 |= v6
            targeted_hosts.add(c.host_key)
        label = c.label or ""
        m = _MOBDEV_RE.match(label)
        if m:
            mac = _fmt_mac(m.group(1))
            if mac:
                c.embedded_macs.add(mac)
            eui = mac_from_eui64(m.group(2))
            if eui:
                c.embedded_macs.add(eui)
        m = _WORKSTATION_RE.search(label)
        if m and c.service_type == "_workstation._tcp":
            mac = _fmt_mac(m.group(1))
            if mac:
                c.embedded_macs.add(mac)
        if c.service_type in ("_raop._tcp",):
            m = _RAOP_RE.match(label)
            if m:
                mac = _fmt_mac(m.group(1))
                if mac:
                    c.hw_macs.add(mac)
        if c.service_type in ("_airplay._tcp", "_raop._tcp"):
            mac = _fmt_mac(c.txt.get("deviceid", ""))
            if mac:
                c.hw_macs.add(mac)
        for v6 in c.ipv6:
            eui = mac_from_eui64(v6)
            if eui:
                c.embedded_macs.add(eui)
    for hk, hc in host_claims.items():
        if hk in host_addrs:
            v4, v6, _ = host_addrs[hk]
            hc.ipv4 |= v4
            hc.ipv6 |= v6
        for v6 in hc.ipv6:
            eui = mac_from_eui64(v6)
            if eui:
                hc.embedded_macs.add(eui)

    claims = list(instances.values()) + [
        hc for hk, hc in host_claims.items() if hk not in targeted_hosts
    ]
    for c in claims:
        c.goodbye = all_bye.get(c.key, False) and bool(c.rrtypes)

    # ---- stateless ladder: pass 1 (address / embedded proof) ----
    src4, src6 = msg.src_v4, msg.src_v6
    for c in claims:
        addr_match = bool((src4 and src4 in c.ipv4) or (src6 and src6 in c.ipv6)
                          or (c.reverse_ip and c.reverse_ip.lower() == (msg.src_ip or "").lower()))
        if c.known_answer:
            if sender in c.embedded_macs:
                c.path_hint, c.reason = SELF_EMBEDDED, "known_answer_embedded_self"
            else:
                c.path_hint, c.reason = FOREIGN, "known_answer"
            continue
        if addr_match:
            c.path_hint, c.reason = SELF_PROVEN, "address"
        elif sender in c.embedded_macs or sender in c.hw_macs:
            c.path_hint, c.reason = SELF_EMBEDDED, "embedded"
        else:
            c.path_hint, c.reason = "", ""
    proven_labels = {norm_name(c.label) for c in claims
                     if c.label and c.path_hint in (SELF_PROVEN, SELF_EMBEDDED)}
    out.self_hosts = {c.host_key for c in claims
                      if c.path_hint == SELF_PROVEN and c.reason == "address" and c.host_key}

    # ---- pass 2 (rules 3, 4/5 disproof, 7, 8) ----
    for c in claims:
        if c.path_hint:
            continue
        if c.label and norm_name(c.label) in proven_labels:
            c.path_hint, c.reason = SELF_PROVEN, "label"
        elif c.embedded_macs:
            c.path_hint, c.reason = FOREIGN, "embedded"
        elif src4 and c.ipv4 and (c.ipv4 - {src4}):
            c.path_hint, c.reason = FOREIGN, "address"
        elif out.self_hosts and c.host_key and c.host_key not in out.self_hosts:
            c.path_hint, c.reason = FOREIGN, "other_proxy"
        else:
            c.path_hint, c.reason = SELF_ASSUMED, "response"
    out.claims = claims

    # ---- reporter facts ----
    if is_query:
        if out.is_probe:
            for r in probe_records:
                if r.rrtype in (A, AAAA) and r.value and (
                    (src4 and r.value == src4) or (src6 and r.value == src6)
                ):
                    hn = strip_local(r.name)
                    if hn and hn not in out.probe_hostnames:
                        out.probe_hostnames.append(hn)
        else:
            svcs: list[str] = []
            for q in msg.questions:
                st = service_type_of(q.name)
                if st and st not in svcs:
                    svcs.append(st)
            for c in claims:
                if c.known_answer and c.service_type and c.service_type not in svcs:
                    svcs.append(c.service_type)
            out.browse_services = svcs[:16]
            out.roles = {BROWSE_ROLES[s] for s in svcs if s in BROWSE_ROLES}
    else:
        for c in claims:
            if c.path_hint in SELF_PATHS and c.service_type == "_sleep-proxy._udp" and not c.goodbye:
                out.sleep_proxy = True
        if out.self_hosts:
            for c in claims:
                if (c.service_type in THREAD_SERVICES and c.host_key
                        and c.host_key not in out.self_hosts and c.ipv6 and not c.ipv4):
                    out.border_router = True
                    break
    return out
