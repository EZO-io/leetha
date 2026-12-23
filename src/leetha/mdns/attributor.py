"""Stateful mDNS attribution: give every record to the device it describes.

Lives in the pipeline (one instance per ``Pipeline``). All state is keyed by
*link* (``packet.interface``; ``remote:<sensor>`` for remote sensors) and all
clocks run on ``packet.captured_at`` so a PCAP replay behaves like live
traffic. The design and rule numbers follow MDNS_ATTRIBUTION_PLAN.md §5-§8.

Single-threaded by design: the process thread is the only caller.
"""
from __future__ import annotations

import logging
import re
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from leetha.evidence.models import Evidence
from leetha.mdns.analysis import (
    FOREIGN, SELF_ASSUMED, SELF_EMBEDDED, SELF_PROVEN, Claim, PacketAnalysis,
)
from leetha.mdns.evidence import (
    browse_evidence, build_claim_evidence, is_generic_hostname, probe_evidence,
)
from leetha.mdns.message import norm_name

# Android's own mDNS responder host name (Quick Share / NSD): Android_XXXXXXXX
_ANDROID_HOST_KEY = re.compile(r"^android_[a-z0-9]{8}$")

logger = logging.getLogger(__name__)

BOOK_WINDOW = 15 * 60          # usable binding window
PREV_OWNER_WINDOW = 2 * 3600   # previous owner kept after a proxy takeover
MULTI_IP_LIMIT = 3             # > 3 IPs in BOOK_WINDOW -> proxy-ARP / MAC-NAT
DIR_MAX_TTL = 75 * 60
PENDING_TTL = 10 * 60
PENDING_MAX = 5_000
DEDUP_TTL = 10 * 60
ROLE_TTL = 24 * 3600
REFLECTOR_WINDOW = 10 * 60
REFLECTOR_OWNERS = 3
HISTORY_CUTOFF = 30 * 60
NEG_CACHE = 5 * 60
MAX_IPS = 20_000
MAX_DIR = 20_000

# Locally administered OUIs that are vendor CIDs, not randomized MACs.
_LOCALLY_ADMIN_VENDOR_CIDS = frozenset({"fa:8f:ca"})


def _t(packet) -> float:
    ts = getattr(packet, "captured_at", None)
    try:
        return ts.timestamp() if ts else time.time()
    except Exception:
        return time.time()


def link_of(packet) -> str:
    return getattr(packet, "interface", None) or ""


# ---------------------------------------------------------------------------
# Address book: IP -> MAC per link
# ---------------------------------------------------------------------------

class AddressBook:
    def __init__(self, is_excluded):
        self._is_excluded = is_excluded      # (link, mac) -> bool
        self._e: OrderedDict[tuple[str, str], dict] = OrderedDict()
        self._mac_ips: dict[tuple[str, str], dict[str, float]] = {}

    def __len__(self):
        return len(self._e)

    def _multi_ip(self, link: str, mac: str, ip: str, t: float) -> bool:
        ips = self._mac_ips.setdefault((link, mac), {})
        ips[ip] = t
        for k in [k for k, ts in ips.items() if t - ts > BOOK_WINDOW]:
            del ips[k]
        return len(ips) > MULTI_IP_LIMIT

    def observe(self, link: str, ip: str, mac: str, t: float,
                excluded: bool = False) -> bool:
        """Record *mac* claiming *ip*. Returns True when a usable binding
        now exists that didn't before."""
        if not ip or ip in ("0.0.0.0", "::"):
            return False
        mac = mac.lower()
        before = self.lookup(link, ip, t)
        excluded = excluded or self._is_excluded(link, mac) or \
            self._multi_ip(link, mac, ip, t)
        e = self._e.get((link, ip))
        if e is None:
            e = {"macs": {}, "excluded": {}}
            self._e[(link, ip)] = e
            if len(self._e) > MAX_IPS:
                self._e.popitem(last=False)
        else:
            self._e.move_to_end((link, ip))
        if excluded:
            e["excluded"][mac] = t
        else:
            e["macs"][mac] = t
            e["excluded"].pop(mac, None)
        after = self.lookup(link, ip, t)
        return bool(after) and after != before

    def lookup(self, link: str, ip: str, t: float) -> str | None:
        e = self._e.get((link, ip))
        if not e:
            return None
        macs = {m: ts for m, ts in e["macs"].items() if not self._is_excluded(link, m)}
        recent = [m for m, ts in macs.items() if t - ts <= BOOK_WINDOW]
        if len(recent) == 1:
            return recent[0]
        if len(recent) > 1:
            return None
        if not macs:
            return None
        # Nobody usable claimed it recently. If a proxy took the IP over
        # after the last owner, keep returning that owner for a while.
        last, last_ts = max(macs.items(), key=lambda kv: kv[1])
        excluded_after = [ts for m, ts in e["excluded"].items() if ts >= last_ts]
        excluded_after += [ts for m, ts in e["macs"].items()
                           if self._is_excluded(link, m) and ts >= last_ts]
        if excluded_after and t - last_ts <= PREV_OWNER_WINDOW:
            # The last owner must have been the single owner before the takeover
            others = [m for m, ts in macs.items()
                      if m != last and last_ts - ts <= BOOK_WINDOW]
            if not others:
                return last
        return None

    def forget_mac(self, mac: str) -> None:
        for (link, m) in [k for k in self._mac_ips if k[1] == mac]:
            self._mac_ips.pop((link, m), None)


# ---------------------------------------------------------------------------
# Directory: instance -> host -> MAC per link
# ---------------------------------------------------------------------------

class Directory:
    def __init__(self):
        self._inst: OrderedDict[tuple[str, str], dict] = OrderedDict()   # -> host, exp, mac
        self._host_mac: OrderedDict[tuple[str, str], dict[str, float]] = OrderedDict()
        self._label_mac: OrderedDict[tuple[str, str], dict[str, float]] = OrderedDict()

    def __len__(self):
        return len(self._inst) + len(self._host_mac)

    @staticmethod
    def _put(d: OrderedDict, key, value, limit=MAX_DIR):
        d[key] = value
        d.move_to_end(key)
        if len(d) > limit:
            d.popitem(last=False)

    def bind(self, link: str, claim: Claim, mac: str, t: float, ttl: int = 4500,
             replace: bool = False) -> None:
        exp = t + min(max(ttl, 60), DIR_MAX_TTL)
        if claim.kind == "instance":
            self._put(self._inst, (link, claim.key),
                      {"host": claim.host_key, "exp": exp, "mac": mac})
            if claim.label:
                lk = (link, norm_name(claim.label))
                owners = self._label_mac.get(lk) or {}
                owners[mac] = exp
                self._put(self._label_mac, lk, owners)
        hk = claim.host_key
        if hk:
            owners = {} if replace else dict(self._host_mac.get((link, hk)) or {})
            owners[mac] = exp
            self._put(self._host_mac, (link, hk), owners)

    def remove(self, link: str, claim: Claim) -> None:
        self._inst.pop((link, claim.key), None)
        if claim.kind == "host" and claim.host_key:
            self._host_mac.pop((link, claim.host_key), None)

    def host_owner(self, link: str, host_key: str | None, t: float) -> str | None:
        if not host_key or is_generic_hostname(host_key):
            return None
        owners = {m: e for m, e in (self._host_mac.get((link, host_key)) or {}).items() if e >= t}
        if len(owners) == 1:
            return next(iter(owners))
        return None          # unknown or ambiguous

    def label_owner(self, link: str, label: str | None, t: float) -> str | None:
        if not label:
            return None
        owners = {m: e for m, e in (self._label_mac.get((link, norm_name(label))) or {}).items()
                  if e >= t}
        return next(iter(owners)) if len(owners) == 1 else None

    def resolve(self, link: str, claim: Claim, t: float) -> str | None:
        e = self._inst.get((link, claim.key))
        if e and e["exp"] >= t:
            if e.get("host"):
                owner = self.host_owner(link, e["host"], t)
                if owner:
                    return owner
                if is_generic_hostname(e["host"]):
                    return None
            # Instance bound directly (e.g. _device-info, no SRV)
            if e.get("mac") and not claim.host_key:
                return e["mac"]
        if claim.host_key:
            return self.host_owner(link, claim.host_key, t)
        # Same instance label as a proven instance (e.g. _device-info TXT,
        # which has no SRV): the label names one machine.
        if claim.label and not is_generic_hostname(claim.label):
            return self.label_owner(link, claim.label, t)
        return None


# ---------------------------------------------------------------------------
# Pending claims
# ---------------------------------------------------------------------------

@dataclass
class _Pending:
    claim: Claim
    reporter: str
    expires: float
    qr: int
    src_ip: str


class PendingClaims:
    def __init__(self):
        self._by_key: dict[tuple[str, str], list[_Pending]] = {}
        self._order: deque = deque()
        self.size = 0
        self.expired = 0

    def add(self, link: str, keys: list[str], item: _Pending) -> None:
        if not keys:
            return
        for k in keys:
            self._by_key.setdefault((link, k), []).append(item)
        self._order.append((item, [(link, k) for k in keys]))
        self.size += 1
        while self.size > PENDING_MAX:
            self._drop_oldest()

    def _drop_oldest(self):
        item, keys = self._order.popleft()
        for k in keys:
            lst = self._by_key.get(k)
            if lst and item in lst:
                lst.remove(item)
                if not lst:
                    del self._by_key[k]
        self.size -= 1

    def expire(self, t: float) -> None:
        while self._order and self._order[0][0].expires < t:
            self._drop_oldest()
            self.expired += 1

    def take(self, link: str, key: str) -> list[_Pending]:
        items = self._by_key.pop((link, key), [])
        out = []
        for it in items:
            for idx, (o_item, keys) in enumerate(self._order):
                if o_item is it:
                    for k in keys:
                        if k != (link, key):
                            lst = self._by_key.get(k)
                            if lst and it in lst:
                                lst.remove(it)
                                if not lst:
                                    del self._by_key[k]
                    del self._order[idx]
                    self.size -= 1
                    out.append(it)
                    break
        return out


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass
class AttributionResult:
    sender_evidence: list[Evidence] = field(default_factory=list)
    foreign: list[tuple[str, list[Evidence]]] = field(default_factory=list)
    ownership: Counter = field(default_factory=Counter)
    real_hw_addr: str | None = None
    remove_probe: str | None = None

    def merge(self, other: "AttributionResult") -> None:
        self.foreign.extend(other.foreign)
        self.ownership.update(other.ownership)


# ---------------------------------------------------------------------------
# Attributor
# ---------------------------------------------------------------------------

class MdnsAttributor:
    def __init__(self, store=None, *, lookup=None, is_gateway=None,
                 oui_vendor=None, has_apple_model=None):
        self.store = store
        self.lookup = lookup
        self._is_gateway = is_gateway or (lambda mac: False)
        self._oui_vendor = oui_vendor or (lambda mac: None)
        self._has_apple_model = has_apple_model or (lambda mac: False)
        self.book = AddressBook(self._book_excluded)
        self.directory = Directory()
        self.pending = PendingClaims()
        self.sleep_proxies: set[tuple[str, str]] = set()
        self.border_routers: set[tuple[str, str]] = set()
        self.reflectors: set[tuple[str, str]] = set()
        self._reflect_obs: dict[tuple[str, str], deque] = {}
        self._link_macs: dict[str, OrderedDict] = {}
        self._dedup: OrderedDict[tuple, float] = OrderedDict()
        self._roles: dict[tuple[str, str], dict[str, float]] = {}
        self._combo_emitted: dict[tuple[str, str], set] = {}
        self._dhcp: dict[str, dict] = {}
        self._hw_links: dict[tuple[str, str], str] = {}
        self._last_probe: dict[tuple[str, str], tuple[str, float]] = {}
        self._host_cache: dict[str, tuple[float, bool]] = {}
        self._hist_cache: dict[tuple[str, str], tuple[float, str | None]] = {}
        self.stats: Counter = Counter()

    # ------------------------------------------------------------------ util

    def _book_excluded(self, link: str, mac: str) -> bool:
        return (self._is_gateway(mac) or (link, mac) in self.sleep_proxies)

    def _rule8_disabled(self, link: str, mac: str) -> bool:
        return ((link, mac) in self.reflectors or (link, mac) in self.sleep_proxies
                or self._is_gateway(mac))

    @staticmethod
    def _private_mac(mac: str) -> bool:
        from leetha.fingerprint.mac_intel import is_randomized_mac
        return is_randomized_mac(mac) and mac[:8].lower() not in _LOCALLY_ADMIN_VENDOR_CIDS

    def forget_mac(self, mac: str) -> None:
        """Eviction hook from the pipeline's LRU."""
        for k in [k for k in self._roles if k[1] == mac]:
            self._roles.pop(k, None)
            self._combo_emitted.pop(k, None)
        self._dhcp.pop(mac, None)
        self.book.forget_mac(mac)

    def note_sender(self, link: str, mac: str, t: float) -> None:
        macs = self._link_macs.setdefault(link, OrderedDict())
        macs[mac] = t
        macs.move_to_end(mac)
        if len(macs) > 20_000:
            macs.popitem(last=False)

    async def _host_known(self, link: str, mac: str) -> bool:
        if mac in self._link_macs.get(link, ()):
            return True
        now = time.time()
        cached = self._host_cache.get(mac)
        if cached and now - cached[0] < NEG_CACHE:
            return cached[1]
        known = False
        if self.store is not None:
            try:
                known = (await self.store.hosts.find_by_addr(mac)) is not None
            except Exception:
                known = False
        self._host_cache[mac] = (now, known)
        if len(self._host_cache) > 20_000:
            self._host_cache.clear()
        return known

    async def _arp_history_owner(self, link: str, ip: str) -> str | None:
        """Fallback after restart: a single recent ARP owner from arp_history."""
        if self.store is None or not ip or ":" in ip:
            return None
        now = time.time()
        cached = self._hist_cache.get((link, ip))
        if cached and now - cached[0] < NEG_CACHE:
            return cached[1]
        owner = None
        try:
            conn = self.store.connection
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=HISTORY_CUTOFF)).isoformat()
            cur = await conn.execute(
                "SELECT mac FROM arp_history WHERE ip = ? AND interface = ? "
                "AND ip != '0.0.0.0' AND last_seen > ?",
                (ip, link, cutoff),
            )
            rows = [r[0].lower() for r in await cur.fetchall()]
            rows = [m for m in rows if not self._book_excluded(link, m)]
            if len(set(rows)) == 1:
                owner = rows[0]
        except Exception:
            owner = None
        self._hist_cache[(link, ip)] = (now, owner)
        if len(self._hist_cache) > 20_000:
            self._hist_cache.clear()
        return owner

    def _dedup_seen(self, key: tuple, t: float) -> bool:
        ts = self._dedup.get(key)
        if ts is not None and t - ts < DEDUP_TTL:
            return True
        self._dedup[key] = t
        self._dedup.move_to_end(key)
        if len(self._dedup) > 50_000:
            self._dedup.popitem(last=False)
        return False

    def real_hw_for(self, link: str, mac: str) -> str | None:
        return self._hw_links.get((link, mac))

    def sizes(self) -> dict:
        return {
            "book": len(self.book), "directory": len(self.directory),
            "pending": self.pending.size, "pending_expired": self.pending.expired,
            "reflectors": len(self.reflectors), "sleep_proxies": len(self.sleep_proxies),
            "border_routers": len(self.border_routers),
        }

    # ------------------------------------------------------------ observers

    async def observe(self, packet) -> AttributionResult:
        """Feed non-mDNS packets (ARP, DHCP) and note every sender.

        Returns re-keyed evidence released from pending by a new binding.
        """
        res = AttributionResult()
        link = link_of(packet)
        t = _t(packet)
        mac = (packet.hw_addr or "").lower()
        self.pending.expire(t)
        first_on_link = mac not in self._link_macs.get(link, ())
        self.note_sender(link, mac, t)
        proto = packet.protocol
        if proto == "arp":
            ip = packet.ip_addr
            if ip and ip != "0.0.0.0":
                if self.book.observe(link, ip, mac, t):
                    res.merge(await self._release(link, f"ip:{ip}", t))
        elif proto == "dhcp_server":
            f = packet.fields or {}
            if f.get("message_type") == 5 and f.get("client_mac") and f.get("offered_ip"):
                client = f["client_mac"].lower()
                if self.book.observe(link, f["offered_ip"], client, t):
                    res.merge(await self._release(link, f"ip:{f['offered_ip']}", t))
        elif proto == "dhcpv4":
            f = packet.fields or {}
            info = self._dhcp.setdefault(mac, {})
            opt60 = str(f.get("opt60") or "")
            if opt60:
                info["opt60"] = opt60
            if len(self._dhcp) > 20_000:
                self._dhcp.pop(next(iter(self._dhcp)))
            res.sender_evidence.extend(self._combination(link, mac, t))
        if first_on_link:
            res.merge(await self._release(link, f"mac:{mac}", t))
        return res

    # --------------------------------------------------------------- core

    async def attribute(self, packet, analysis: PacketAnalysis) -> AttributionResult:
        res = AttributionResult()
        if analysis.skip:
            return res
        link = link_of(packet)
        t = _t(packet)
        sender = (packet.hw_addr or "").lower()
        msg = getattr(packet, "mdns", None)
        src4 = msg.src_v4 if msg else (packet.ip_addr if packet.ip_addr and ":" not in packet.ip_addr else None)
        self.pending.expire(t)
        first_on_link = sender not in self._link_macs.get(link, ())
        self.note_sender(link, sender, t)
        self.stats["packets"] += 1

        # ---- reporter facts ----
        if analysis.sleep_proxy:
            self.sleep_proxies.add((link, sender))
            self.reflectors.discard((link, sender))
        if analysis.border_router:
            self.border_routers.add((link, sender))
            self.reflectors.discard((link, sender))
        if analysis.browse_services:
            ev = browse_evidence(analysis.roles, analysis.browse_services)
            if ev:
                res.sender_evidence.append(ev)
            if analysis.roles:
                roles = self._roles.setdefault((link, sender), {})
                for r in analysis.roles:
                    roles[r] = t
                if len(roles) > 32:
                    for r in sorted(roles, key=roles.get)[: len(roles) - 32]:
                        del roles[r]
                res.sender_evidence.extend(self._combination(link, sender, t))
        for hn in analysis.probe_hostnames:
            bound = self.book.lookup(link, src4, t) if src4 else None
            if bound and bound != sender:
                self.stats["probe_conflict"] += 1
                continue
            prev = self._last_probe.get((link, sender))
            if prev and t - prev[1] <= 10 and re.match(
                    rf"^{re.escape(prev[0])}(\s*\(\d+\)|-\d+)$", hn, re.IGNORECASE):
                res.remove_probe = prev[0]
            self._last_probe[(link, sender)] = (hn, t)
            res.sender_evidence.append(probe_evidence(hn))

        # ---- claims ----
        reporter_private = self._private_mac(sender)
        is_response = bool(analysis.qr)
        for c in analysis.claims:
            if c.goodbye:
                owner = await self._resolve_goodbye(link, sender, c, t)
                self.directory.remove(link, c)
                res.ownership["goodbye"] += 1
                res.sender_evidence.extend(
                    self._goodbye_device_facts(link, sender, c, reporter_private))
                continue
            path = c.path_hint
            rule = c.reason
            owner = None
            if path == SELF_PROVEN and c.reason == "address" and src4 and src4 in c.ipv4:
                bound = self.book.lookup(link, src4, t)
                if bound and bound != sender:
                    # Rule 1b: source IP belongs to a different MAC (MAC-NAT / proxy)
                    res.ownership["conflict"] += 1
                    self.stats["conflict"] += 1
                    self._park(link, c, sender, t, analysis.qr, src4)
                    continue
                owner = sender
            elif path in (SELF_PROVEN, SELF_EMBEDDED):
                owner = sender
            elif path == SELF_ASSUMED:
                # IPv6-sourced packets can't be disproved by "A != source";
                # the book can: an A record bound to another MAC isn't ours.
                foreign_v4 = not src4 and any(
                    (b := self.book.lookup(link, ip, t)) and b != sender for ip in c.ipv4)
                if foreign_v4:
                    owner, path, rule = await self._resolve_foreign(link, sender, c, t, src4)
                    if owner is None:
                        res.ownership["pending"] += 1
                        self._park(link, c, sender, t, analysis.qr, src4)
                        continue
                elif self.directory.label_owner(link, c.label, t) == sender:
                    owner, path, rule = sender, SELF_PROVEN, "label_directory"
                elif self._rule8_disabled(link, sender) or reporter_private:
                    owner, path, rule = await self._resolve_foreign(link, sender, c, t, src4)
                    if owner is None:
                        res.ownership["pending"] += 1
                        self._park(link, c, sender, t, analysis.qr, src4)
                        continue
                else:
                    owner = sender
            else:  # FOREIGN
                owner, path, rule = await self._resolve_foreign(link, sender, c, t, src4)
                if is_response and (path in ("rekey_embedded", "rekey_address")
                                    or c.reason == "other_proxy"):
                    self._note_reflection(link, sender, owner or f"?{c.key}", t)
                if owner is None:
                    res.ownership["pending"] += 1
                    self._park(link, c, sender, t, analysis.qr, src4)
                    continue

            await self._grant(res, link, sender, owner, path, rule, c, t, src4,
                              is_response=is_response)

        if first_on_link:
            res.merge(await self._release(link, f"mac:{sender}", t))
        return res

    async def _grant(self, res: AttributionResult, link: str, sender: str, owner: str,
                     path: str, rule: str, c: Claim, t: float, src4: str | None,
                     *, is_response: bool) -> None:
        """Hand claim *c* to *owner* via *path*, learn from it, release pending."""
        res.ownership[path] += 1
        self.stats[path] += 1
        # Dedup re-keyed records before any evidence building / DB lookup
        duplicate = owner != sender and self._dedup_seen(
            (link, owner, c.record_digest()), t)
        if duplicate:
            self.stats["dedup_hits"] += 1
            ev = []
        else:
            ev = build_claim_evidence(c, path=path, owner_mac=owner, reporter_mac=sender,
                                      link=link, lookup=self.lookup, rule=rule)
        if owner == sender:
            res.sender_evidence.extend(ev)
            if path in (SELF_PROVEN, SELF_EMBEDDED) and c.hw_macs:
                from leetha.fingerprint.mac_intel import is_randomized_mac
                for hw in sorted(c.hw_macs):
                    if hw != sender and is_randomized_mac(sender) and not is_randomized_mac(hw):
                        self._hw_links[(link, sender)] = hw
                        res.real_hw_addr = hw
                        break
        elif ev:
            res.foreign.append((owner, ev))

        # Learn: only from responses, never from known answers or assumptions
        learned_keys: list[str] = []
        if is_response and not c.known_answer and path in (
                SELF_PROVEN, SELF_EMBEDDED, "rekey_embedded", "rekey_address",
                "rekey_address_history"):
            self.directory.bind(link, c, owner, t)
            if c.host_key:
                learned_keys.append(f"host:{c.host_key}")
            learned_keys.append(f"inst:{c.key}")
            if c.label:
                learned_keys.append(f"label:{norm_name(c.label)}")
            if path == SELF_PROVEN and src4 and src4 in c.ipv4 and owner == sender:
                if self.book.observe(link, src4, sender, t):
                    learned_keys.append(f"ip:{src4}")
        for k in learned_keys:
            res.merge(await self._release(link, k, t))

    async def _resolve_foreign(self, link: str, sender: str, c: Claim, t: float,
                               src4: str | None) -> tuple[str | None, str, str]:
        # Rule 4: embedded MAC naming another known host
        for m in sorted(c.embedded_macs):
            if m != sender and await self._host_known(link, m):
                return m, "rekey_embedded", "4"
        # Rule 5: A record for another IPv4 bound to exactly one other MAC
        for ip in sorted(c.ipv4 - ({src4} if src4 else set())):
            bound = self.book.lookup(link, ip, t)
            if bound == sender:
                self.stats["rule5_self_refused"] += 1
                return None, "pending", "5_self"
            if bound and await self._host_known(link, bound):
                return bound, "rekey_address", "5"
            if bound is None:
                hist = await self._arp_history_owner(link, ip)
                if hist and hist != sender and await self._host_known(link, hist):
                    return hist, "rekey_address_history", "5_history"
        # Rule 6: directory
        owner = self.directory.resolve(link, c, t)
        if owner and owner != sender:
            return owner, "rekey_directory", "6"
        return None, "pending", ""

    def _goodbye_device_facts(self, link: str, sender: str, c: Claim,
                              reporter_private: bool) -> list[Evidence]:
        """Model facts from the sender's own _device-info goodbye.

        A goodbye withdraws the record, but the hardware it describes does
        not change -- macOS sends its _device-info goodbye before sleeping,
        and that can be the only time it is seen. Only the sender's own
        claim counts (never a relayed one), and only model/category/platform:
        no hostname, which may be going away.
        """
        if (c.service_type or "").lower() != "_device-info._tcp" or not c.txt:
            return []
        if c.path_hint not in (SELF_PROVEN, SELF_EMBEDDED, SELF_ASSUMED):
            return []
        if (reporter_private or (link, sender) in self.sleep_proxies
                or (link, sender) in self.reflectors or self._rule8_disabled(link, sender)):
            return []
        from dataclasses import replace
        evs = build_claim_evidence(replace(c, goodbye=False), path=c.path_hint,
                                   owner_mac=sender, reporter_mac=sender, link=link,
                                   lookup=self.lookup, rule="device_info_goodbye")
        out = []
        for e in evs:
            if e.model or e.category or e.platform:
                e.hostname = None
                out.append(e)
        return out

    async def _resolve_goodbye(self, link, sender, c, t):
        owner = self.directory.resolve(link, c, t)
        self.stats["goodbye"] += 1
        return owner

    def _park(self, link: str, c: Claim, sender: str, t: float, qr: int,
              src_ip: str | None) -> None:
        keys = [f"inst:{c.key}"]
        if c.host_key:
            keys.append(f"host:{c.host_key}")
        elif c.label:
            keys.append(f"label:{norm_name(c.label)}")
        keys += [f"ip:{ip}" for ip in sorted(c.ipv4) if ip != src_ip]
        keys += [f"mac:{m}" for m in sorted(c.embedded_macs) if m != sender]
        self.pending.add(link, keys, _Pending(c, sender, t + PENDING_TTL, qr, src_ip or ""))
        self.stats["parked"] += 1

    async def _release(self, link: str, key: str, t: float) -> AttributionResult:
        res = AttributionResult()
        items = self.pending.take(link, key)
        for it in items:
            if it.expires < t:
                self.pending.expired += 1
                continue
            owner, path, rule = await self._resolve_foreign(link, it.reporter, it.claim, t, it.src_ip)
            if owner is None or owner == it.reporter:
                # Still unresolved: park again under the remaining keys
                self.pending.add(link, [k for k in self._keys_for(it) if k != key], it)
                continue
            self.stats["pending_resolved"] += 1
            sub = AttributionResult()
            await self._grant(sub, link, it.reporter, owner, path, rule, it.claim, t,
                              it.src_ip or None, is_response=bool(it.qr))
            # owner != reporter here, so evidence is in sub.foreign
            res.merge(sub)
        return res

    @staticmethod
    def _keys_for(it: _Pending) -> list[str]:
        c = it.claim
        keys = [f"inst:{c.key}"]
        if c.host_key:
            keys.append(f"host:{c.host_key}")
        elif c.label:
            keys.append(f"label:{norm_name(c.label)}")
        keys += [f"ip:{ip}" for ip in sorted(c.ipv4) if ip != it.src_ip]
        keys += [f"mac:{m}" for m in sorted(c.embedded_macs) if m != it.reporter]
        return keys

    def _note_reflection(self, link: str, sender: str, owner: str, t: float) -> None:
        if (link, sender) in self.sleep_proxies or (link, sender) in self.border_routers:
            return
        obs = self._reflect_obs.setdefault((link, sender), deque(maxlen=64))
        obs.append((t, owner))
        owners = {o for ts, o in obs if t - ts <= REFLECTOR_WINDOW}
        if len(owners) >= REFLECTOR_OWNERS and (link, sender) not in self.reflectors:
            self.reflectors.add((link, sender))
            logger.info("mDNS reflector detected: %s on %s", sender, link or "-")

    # ------------------------------------------------------ combination rules

    def _has_android_host_name(self, link: str, mac: str, t: float) -> bool:
        """A live Android_XXXXXXXX responder host name owned by this MAC.

        Directory host keys are lower-case; the owners map holds each MAC's
        expiry time.
        """
        return any(
            lk == link and _ANDROID_HOST_KEY.match(hk) and owners.get(mac, 0) >= t
            for (lk, hk), owners in self.directory._host_mac.items())

    def _combination(self, link: str, mac: str, t: float) -> list[Evidence]:
        roles = {r for r, ts in (self._roles.get((link, mac)) or {}).items() if t - ts <= ROLE_TTL}
        if not roles:
            return []
        dhcp = self._dhcp.get(mac) or {}
        opt60 = (dhcp.get("opt60") or "").lower()
        vendor = (self._oui_vendor(mac) or "")
        out: list[Evidence] = []
        emitted = self._combo_emitted.setdefault((link, mac), set())

        def emit(tag, **kw):
            if tag in emitted:
                return
            emitted.add(tag)
            out.append(Evidence(source="mdns_browse", method="heuristic",
                                raw={"combination": tag, "roles": sorted(roles)}, **kw))

        if "apple_device_sync_host" in roles and roles & {
                "file_share_client", "sleep_proxy_client", "apple_ecosystem_client"} \
                and "apple" in vendor.lower():
            # Syncing with iPhones says "Mac", not "laptop": a Mac mini or
            # iMac does it too, and this rule is never retracted.
            emit("mac_host", certainty=0.60, platform="macOS")
        if "apple_device_sync_host" in roles and opt60.startswith("msft"):
            emit("windows_apple_devices", certainty=0.55, category="workstation",
                 platform="Windows")
        if "adb_client" in roles and ("file_share_client" in roles or opt60.startswith("msft")):
            emit("adb_workstation", certainty=0.55, category="workstation")
        if "cast_sender" in roles and (opt60.startswith("android-dhcp")
                                       or self._has_android_host_name(link, mac, t)):
            emit("android_cast_sender", certainty=0.50, category="phone", platform="Android")
        return out
