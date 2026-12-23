"""Verdict computation engine.

Fuses multiple Evidence objects into a single Verdict per host. Uses
weighted certainty based on source reliability and agreement boosting
when independent sources agree on the same value.
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timezone
from leetha.evidence.models import Evidence, Verdict

logger = logging.getLogger(__name__)

# Source reliability weights — single source of truth in evidence/weights.py
from leetha.evidence.weights import SOURCE_WEIGHTS as _SOURCE_WEIGHTS

# Agreement boost: when N independent sources agree, multiply certainty
_AGREEMENT_BONUS = {1: 1.0, 2: 1.1, 3: 1.2, 4: 1.25}

# Values that are non-answers — they must never win a fused field.
_JUNK_VALUES = frozenset({"unknown", "unidentified", "n/a", ""})


def _word_in(word: str, text: str) -> bool:
    """Whole-word, case-insensitive match ("Intel" not in "Intelbras")."""
    return re.search(rf"(?<![\w']){re.escape(word)}(?![\w'])", text, re.IGNORECASE) is not None


def _is_multi_product_vendor(vendor: str | None) -> bool:
    """True for vendors that make many device classes (Samsung, LG, ...).

    Their IEEE OUI registry device-type is an unreliable CATEGORY hint (a
    Samsung OUI block is generically "Phone" even for a Samsung TV), so the
    OUI category must yield to behavioural evidence for these vendors.
    """
    if not vendor:
        return False
    from leetha.fingerprint.evidence import _MULTI_PRODUCT_VENDORS
    return any(_word_in(v, vendor) for v in _MULTI_PRODUCT_VENDORS)


# Vendors that make essentially one kind of device: the OUI feed's
# vendor-wide type is trusted for them. NOT Apple: every Apple OUI is feed
# type "Phone", Macs included.
_SINGLE_PURPOSE_VENDORS = (
    "Hikvision", "Dahua", "Axis", "Brother", "Epson", "Lexmark", "Kyocera",
    "Ricoh", "Xerox", "Yealink", "Polycom", "Grandstream", "Sonos", "Roku",
    "Ecobee", "Espressif", "Reolink", "Amcrest", "Vivotek",
)


def _feed_only(e: Evidence) -> bool:
    """OUI evidence whose type is the feed's vendor-wide label."""
    return e.source == "oui" and (e.raw or {}).get("type_source") == "feed_vendor"


def _hostname_pattern_evidence(evidence: list[Evidence]) -> list[Evidence]:
    """Run hostname patterns on names from every source.

    The patterns used to run only on DHCP and NetBIOS names, so a name
    proven over mDNS or LLDP (e.g. ``DESKTOP-7D9BEUQ`` via ``_dosvc``) was
    never classified. Names a producer already matched are skipped, so a
    DHCP name is not counted twice. The result is rebuilt on every compute
    and marked ``derived`` so it is never persisted.
    """
    from leetha.evidence.hostname import is_valid_hostname
    from leetha.patterns.matching import match_hostname
    done = {(e.raw or {}).get("hostname") for e in evidence if e.source == "hostname"}
    done |= {(e.raw or {}).get("query_name") for e in evidence
             if e.source == "netbios" and e.method == "pattern"}
    out: list[Evidence] = []
    for name in sorted({e.hostname for e in evidence if e.hostname}):
        if name in done or not is_valid_hostname(name):
            continue
        res = match_hostname(name)
        if not res:
            continue
        conf = res.get("confidence", 50)
        out.append(Evidence(
            source="hostname", method="pattern",
            certainty=conf / 100.0 if conf > 1 else conf,
            category=res.get("device_type"), vendor=res.get("manufacturer"),
            platform=res.get("os_family"), model=res.get("model"),
            raw={"hostname": name, "derived": True},
        ))
    return out


# Guest-NIC OUIs assigned by the hypervisor. Not the ESXi host OUIs
# (00:05:69, 00:1C:14), which vendors.py maps to "hypervisor".
_GUEST_VM_OUIS = {
    "000C29": "VMware", "005056": "VMware",
    "525400": "QEMU/KVM", "080027": "Oracle VirtualBox",
    "001C42": "Parallels", "00163E": "Xen",
}
_HYPERV_OUI = "00155D"


def _guest_vm_vendor(hw_addr: str, evidence: list[Evidence]) -> str | None:
    """Hypervisor maker when the MAC is a guest VM NIC, else None.

    ESXi vmkernel NICs and VMware Workstation host adapters (00:50:56:C0:..)
    and the Hyper-V host's own vNIC share these OUIs, so nothing is claimed
    when the evidence says host/server.
    """
    hexmac = (hw_addr or "").replace(":", "").replace("-", "").upper()
    oui = hexmac[:6]
    host_like = any(e.category in ("server", "hypervisor") for e in evidence)
    if host_like:
        return None
    if oui in _GUEST_VM_OUIS and not hexmac.startswith("005056C0"):
        return _GUEST_VM_OUIS[oui]
    if oui == _HYPERV_OUI:
        return "Microsoft Hyper-V"
    return None


# OS names and OS makers are not hardware vendors: "Android"/"Linux" come
# from DHCP fingerprint DBs, "Microsoft" from every Windows fingerprint (DHCP
# MSFT 5.0, SSDP, TCP stack) whatever the PC's maker is.
_OS_NAME_VENDORS = frozenset({
    "android", "linux", "windows", "ios", "macos", "unix", "chrome os",
    "debian", "ubuntu", "canonical", "fedora", "red hat", "redhat", "centos",
    "suse", "opensuse", "arch linux", "alpine", "gentoo", "freebsd", "openbsd",
})


# Wi-Fi / NIC module and ODM makers: their OUI names the network card, not
# the device (an HP laptop with an Intel Wi-Fi card has an Intel OUI).
_NIC_MODULE_VENDORS = (
    "Intel", "AzureWave", "Liteon", "Lite-On", "Foxconn", "Hon Hai", "WNC",
    "Wistron", "Realtek", "MediaTek", "Qualcomm", "Broadcom", "Murata",
    "Universal Global Scientific", "Chicony", "Quanta", "Compal",
)


def _hardware_vendor_evidence(evidence: list[Evidence]) -> list[Evidence]:
    """Evidence usable for the vendor field (hardware maker)."""
    out = []
    for e in evidence:
        v = (e.vendor or "").strip()
        if v:
            if v.lower() in _OS_NAME_VENDORS:
                continue
            if (_word_in("Microsoft", v) and e.source != "oui"
                    and e.category not in ("game_console",)
                    and not (e.platform or "").lower().startswith("xbox")
                    and "surface" not in (e.model or "").lower()):
                continue
        out.append(e)
    return out


def _is_windows(platform: str | None) -> bool:
    return (platform or "").lower().startswith("windows")


_APPLE_HOSTNAME_RULES = [
    # macOS shortens "MacBook Pro"/"MacBook Air" to -MBP/-Air in DHCP names
    # ("Saads-MBP", "Mehaks-Air", "SyedaHamnasAir", "7valss-Air-3").
    (re.compile(r"macbook|(^|[-_ ])mb[pa]($|[-_ \d])|[-_ ]air(-?\d+)?$|(?-i:[a-z]Air)(-?\d+)?$", re.I),
     ("laptop", "macOS")),
    (re.compile(r"imac|mac[- ]?mini|mac[- ]?pro|mac[- ]?studio", re.I), ("workstation", "macOS")),
    (re.compile(r"iphone", re.I), ("phone", "iOS")),
    (re.compile(r"ipad", re.I), ("tablet", "iPadOS")),
    (re.compile(r"(^|[-_ ])(apple[- ]?)?watch($|[-_ ])", re.I), ("wearable", "watchOS")),
    (re.compile(r"homepod", re.I), ("smart_speaker", "audioOS")),
    (re.compile(r"apple[- ]?tv", re.I), ("media_player", "tvOS")),
]


def _apple_from_hostname(name: str) -> tuple[str, str] | None:
    """Category/platform from an Apple device's default-style hostname."""
    return next((res for rx, res in _APPLE_HOSTNAME_RULES if rx.search(name)), None)


def _norm_platform(p: str | None) -> str:
    p = (p or "").lower().strip()
    if p.startswith("linux") or p in ("ubuntu", "debian", "fedora", "centos", "rhel"):
        return "linux"
    if p == "macos" or p.startswith(("mac os", "os x", "macos")):
        return "macos"
    return p.split()[0] if p else ""


def _source_family(source: str) -> str:
    """Collapse correlated evidence sources into a single family.

    Satori and the Huginn-Muninn datasets share the same upstream lineage,
    so several of them "agreeing" is not independent corroboration. Counting
    them as one family for the agreement boost stops stale fingerprint-DB
    guesses from ganging up to overrule a strong authoritative source (e.g.
    the IEEE OUI vendor).
    """
    if source.startswith("satori") or source.startswith("huginn"):
        return "fingerprint_db"
    # Every mDNS source reads the same packet (often the same TXT record),
    # so they are one family, not independent corroboration.
    if source == "mdns" or source.startswith("mdns_"):
        return "mdns"
    return source


def _proven_mdns(e: Evidence) -> bool:
    """mDNS evidence whose ownership was proven (address / embedded MAC / probe)."""
    att = (e.raw or {}).get("attribution") if isinstance(e.raw, dict) else None
    return bool(att) and att.get("path") in ("self_proven", "self_embedded")


def _combined_score(per_source_best: dict[str, float]) -> float:
    """Fuse one candidate value's per-source scores into a single score.

    Dominated by the single best (highest-weight) source, with only a small,
    bounded bonus for additional INDEPENDENT source families — rather than an
    unbounded sum where many weak/correlated sources overrun a strong one.
    """
    if not per_source_best:
        return 0.0
    best = max(per_source_best.values())
    families = {_source_family(s) for s in per_source_best}
    boost = _AGREEMENT_BONUS.get(min(len(families), 4), 1.25)
    return best * boost


def _carries_field(e: Evidence) -> bool:
    return any((e.category, e.vendor, e.platform, e.platform_version, e.model, e.hostname))


def cap_evidence(
    evidence: list[Evidence],
    max_per_source: int = 3,
    max_total: int = 100,
) -> list[Evidence]:
    """Keep the most recent N evidence items per source, capped at max_total."""
    if not evidence:
        return []

    by_source: dict[str, list[Evidence]] = {}
    for e in evidence:
        by_source.setdefault(e.source, []).append(e)

    result = []
    for source, items in by_source.items():
        # Items that carry a field rank above field-less ones: a processor's
        # raw observation (e.g. a DHCPv6 DUID) must not push a same-source
        # lookup match (e.g. ORO -> Linux) out of the per-source cap.
        items.sort(key=lambda e: (_carries_field(e), e.certainty), reverse=True)
        result.extend(items[:max_per_source])

    result.sort(key=lambda e: e.observed_at, reverse=True)
    return result[:max_total]


class VerdictEngine:
    """Compute a host Verdict by fusing all available Evidence."""

    def compute(self, hw_addr: str, evidence: list[Evidence]) -> Verdict:
        """Fuse evidence list into a single verdict.

        For each field (category, vendor, platform, etc.):
        1. Collect all evidence that contributes to this field
        2. Weight by source reliability * evidence certainty
        3. Boost when multiple independent sources agree
        4. Pick the winner
        """
        # Derived evidence is rebuilt here on every compute and never stored
        # (the pipeline writes evidence_chain back to its buffer).
        base_evidence = cap_evidence(
            [e for e in evidence if not (e.raw or {}).get("derived")])

        if not base_evidence:
            return Verdict(hw_addr=hw_addr, certainty=0)

        evidence = base_evidence + _hostname_pattern_evidence(base_evidence)

        # Vendor first: it decides whether to trust the OUI device-type as a
        # category signal. For multi-product vendors (Samsung/LG/...) the OUI
        # category is an unreliable hint and must yield to behavioural
        # evidence (SSDP/mDNS), so demote it for the category fusion only.
        vendor_evidence = _hardware_vendor_evidence(evidence)
        # Any other source naming the maker beats a NIC-module OUI; the OUI
        # still wins when it is the only vendor evidence.
        nic_oui = {e.vendor for e in vendor_evidence if e.source == "oui" and e.vendor
                   and any(_word_in(v, e.vendor) for v in _NIC_MODULE_VENDORS)}
        vendor = self._fuse_field(vendor_evidence, "vendor",
                                  demote_values={v: 0.5 for v in nic_oui})
        # A guest-VM MAC is proof of a VM made by that hypervisor, whatever
        # the guest OS reports about itself.
        vm_vendor = _guest_vm_vendor(hw_addr, evidence)
        if vm_vendor:
            vendor = (vm_vendor, 1.0)
        cat_demote = ({"oui": 0.4} if _is_multi_product_vendor(vendor[0]) and not vm_vendor
                      else None)
        # The OUI feed labels every OUI of a vendor with one type (all HP
        # Inc. = Printer, all WNC = Automotive). Keep that label only when
        # another source names the same category or the vendor makes one
        # kind of device; otherwise it is no evidence about this device.
        cat_evidence = evidence
        if not any(_word_in(v, vendor[0] or "") for v in _SINGLE_PURPOSE_VENDORS):
            others = {e.category for e in evidence if e.category and not _feed_only(e)}
            cat_evidence = [e for e in evidence
                            if not (_feed_only(e) and e.category not in others)]
        category = self._fuse_field(cat_evidence, "category", demote=cat_demote)
        platform = self._fuse_field(evidence, "platform")
        platform_version = self._fuse_field(evidence, "platform_version")
        # The OUI "model" is a vendor-level placeholder ("HPE Server"), not
        # a real model, so it must yield the same way its category does when
        # the vendor ships many device classes -- otherwise it masks an
        # actual model like "HP LaserJet 400 M401n" read off the wire.
        model = self._fuse_field(evidence, "model", demote=cat_demote)
        hostname = self._fuse_field(evidence, "hostname")

        # Overall certainty: weighted average of best evidence per field
        field_scores = []
        field_weights = [
            (category, 0.3), (vendor, 0.3), (platform, 0.25),
            (hostname, 0.1), (model, 0.05),
        ]
        for val, score in field_weights:
            if val[0] is not None:
                field_scores.append(val[1] * score)

        weight_sum = sum(w for (val, _score), w in zip(field_weights, [
            0.3, 0.3, 0.25, 0.1, 0.05,
        ]) if val[0] is not None)
        overall = min(100, int(sum(field_scores) / max(weight_sum, 0.01) * 100))

        # Fallback: infer platform from vendor + device type when no
        # protocol-level evidence provided one (common in passive monitoring)
        chosen_platform = platform[0]
        if chosen_platform is None and vendor[0] is not None:
            from leetha.fingerprint.evidence import _guess_os_from_vendor
            chosen_platform = _guess_os_from_vendor(vendor[0], category[0])
        # The weak NetBIOS/LLMNR "Windows" hint on Apple hardware: among Apple
        # devices only Macs speak NetBIOS (Samba file sharing), so it means macOS.
        if (_is_windows(chosen_platform) and vendor[0] and _word_in("Apple", vendor[0])
                and all(e.source == "netbios" for e in evidence if _is_windows(e.platform))):
            chosen_platform = "macOS"

        # Validate and clean hostname
        chosen_hostname = hostname[0]
        if chosen_hostname:
            import re
            from leetha.evidence.hostname import is_valid_hostname
            # Strip AirPlay-style "<hex_id>@<name>" prefix — the hex is
            # the advertising device's ID, not a hostname component.
            chosen_hostname = re.sub(
                r'^[0-9A-Fa-f]{6,12}@', '', chosen_hostname,
            )
            # Strip mDNS service type suffix: "Name._service._tcp.local" -> "Name"
            if "._" in chosen_hostname:
                chosen_hostname = chosen_hostname.split("._")[0]
            # Strip trailing hex suffixes that look like auto-generated device
            # IDs (12+ lowercase hex chars, e.g. "-6aa3e8f01b2c"), but keep
            # short suffixes that are likely human-assigned (e.g. "DESKTOP-ABC123").
            chosen_hostname = re.sub(r'-[0-9a-f]{12,}$', '', chosen_hostname, flags=re.IGNORECASE)
            # Strip .local suffix
            if chosen_hostname.endswith(".local"):
                chosen_hostname = chosen_hostname[:-6]
            chosen_hostname = chosen_hostname.strip(".-") or hostname[0]

            # If the cleaned winner is still invalid, try the next-best candidate
            if not is_valid_hostname(chosen_hostname):
                chosen_hostname = self._next_valid_hostname(evidence)

        # Cross-check: reject hostnames that belong to a different vendor
        # than the resolved identity. This catches forwarded mDNS names that
        # leaked through (e.g., a Lutron bridge name on a Ubiquiti router).
        if chosen_hostname and vendor[0]:
            chosen_hostname = self._validate_hostname_coherence(
                chosen_hostname, vendor[0], category[0], evidence,
            )

        # Infer category/platform from hostname when the hostname contains
        # an explicit Apple device type (e.g. "Becca's MacBook Air").
        # This overrides ambiguous mDNS service evidence that can't
        # distinguish macOS from iOS.
        chosen_category = category[0]

        # Last-resort fallback: when no source produced a usable category but
        # the vendor is known, infer the device type from the vendor name
        # (e.g. "Hui Zhou Gaoshengda" -> smart_speaker Wi-Fi module, "JBL" ->
        # smart_speaker). This only fills an otherwise-empty category, so it
        # never overrides real behavioural evidence and keeps vendor-only
        # matches from surfacing as "unclassified".
        if chosen_category is None and vendor[0] is not None:
            from leetha.fingerprint.evidence import _guess_device_type_from_vendor
            chosen_category = _guess_device_type_from_vendor(vendor[0])
        # A Windows client OS proven by a real fingerprint (TCP stack, DHCP,
        # SSDP, hostname -- not the weak NetBIOS hint) is a PC. Windows Server
        # reports itself as such, and VMs are handled below.
        if (chosen_category is None and _is_windows(chosen_platform)
                and "server" not in (chosen_platform or "").lower()
                and any(_is_windows(e.platform) and e.source != "netbios" for e in evidence)):
            chosen_category = "workstation"

        if chosen_hostname and vendor[0] and _word_in("Apple", vendor[0]):
            hit = _apple_from_hostname(chosen_hostname)
            if hit:
                chosen_category, chosen_platform = hit

        if vm_vendor:
            chosen_category = "virtual_machine"

        # A version is only kept when a source that gave it also named the
        # final platform (after the Apple and vendor fallbacks above).
        chosen_version = platform_version[0]
        if chosen_version:
            if not chosen_platform or not any(
                    e.platform_version == chosen_version
                    and _norm_platform(e.platform) == _norm_platform(chosen_platform)
                    for e in evidence):
                chosen_version = None

        return Verdict(
            hw_addr=hw_addr,
            category=chosen_category,
            vendor=vendor[0],
            platform=chosen_platform,
            platform_version=chosen_version,
            model=model[0],
            hostname=chosen_hostname,
            certainty=overall,
            evidence_chain=list(base_evidence),
            computed_at=datetime.now(timezone.utc),
        )

    def update(self, existing: Verdict, new_evidence: list[Evidence]) -> Verdict:
        """Incrementally update a verdict with new evidence.

        Appends new evidence to the chain and recomputes.
        """
        all_evidence = list(existing.evidence_chain) + list(new_evidence)
        return self.compute(existing.hw_addr, all_evidence)

    def _fuse_field(self, evidence: list[Evidence], field: str,
                    demote: dict[str, float] | None = None,
                    demote_values: dict[str, float] | None = None,
                    ) -> tuple[str | None, float]:
        """Fuse a single field from all evidence, returning (value, score).

        Each value is scored by its best (highest-weight) source times a
        bounded agreement boost over independent source families. ``demote``
        optionally scales specific sources' weight for this field (e.g. the
        OUI device-type for a multi-product vendor). Non-answer values
        (``unknown`` etc.) are ignored.
        """
        # value -> {source: best score from that source}. Keeping only the
        # best score per source de-duplicates repeated identical evidence
        # (which would otherwise double-count in the fusion).
        per_source: dict[str, dict[str, float]] = {}

        for e in evidence:
            value = getattr(e, field, None)
            if value is None or str(value).strip().lower() in _JUNK_VALUES:
                continue

            weight = _SOURCE_WEIGHTS.get(e.source) or _SOURCE_WEIGHTS.get(
                e.source.rsplit("_", 1)[0] if "_" in e.source else e.source, 0.5)
            if demote:
                weight *= demote.get(e.source, 1.0)
            if demote_values and e.source == "oui":
                weight *= demote_values.get(value, 1.0)
            score = e.certainty * weight

            ss = per_source.setdefault(value, {})
            if score > ss.get(e.source, 0.0):
                ss[e.source] = score

        if not per_source:
            return (None, 0.0)

        candidates = {v: _combined_score(ss) for v, ss in per_source.items()}
        winner = max(candidates, key=candidates.get)  # type: ignore[arg-type]
        return (winner, min(candidates[winner], 1.0))

    def _next_valid_hostname(self, evidence: list[Evidence]) -> str | None:
        """Find the best valid hostname from evidence, skipping invalid ones."""
        import re
        from leetha.evidence.hostname import is_valid_hostname

        per_source: dict[str, dict[str, float]] = {}

        for e in evidence:
            value = e.hostname
            if value is None:
                continue

            # Clean before validating
            value = re.sub(r'^[0-9A-Fa-f]{6,12}@', '', value)
            if "._" in value:
                value = value.split("._")[0]
            value = re.sub(r'-[0-9a-f]{12,}$', '', value, flags=re.IGNORECASE)
            if value.endswith(".local"):
                value = value[:-6]
            value = value.strip(".-")
            if not value or not is_valid_hostname(value):
                continue

            weight = _SOURCE_WEIGHTS.get(e.source) or _SOURCE_WEIGHTS.get(
                e.source.rsplit("_", 1)[0] if "_" in e.source else e.source, 0.5)
            score = e.certainty * weight
            ss = per_source.setdefault(value, {})
            if score > ss.get(e.source, 0.0):
                ss[e.source] = score

        if not per_source:
            return None

        candidates = {v: _combined_score(ss) for v, ss in per_source.items()}
        return max(candidates, key=candidates.get)  # type: ignore[arg-type]

    # Known vendor/product keywords that appear in mDNS hostnames from
    # devices other than the one whose MAC is being fingerprinted.
    # Format: keyword -> set of vendor names that legitimately use it.
    _HOSTNAME_VENDOR_KEYWORDS: dict[str, set[str]] = {
        "lutron": {"Lutron"},
        "hue": {"Philips", "Signify"},
        "sonos": {"Sonos"},
        "roku": {"Roku"},
        "nest": {"Google"},
        "echo": {"Amazon"},
        "alexa": {"Amazon"},
        "homepod": {"Apple"},
        "office speaker": {"Apple"},
        "living room speaker": {"Apple", "Google"},
        "chromecast": {"Google"},
        "firestick": {"Amazon"},
        "ring": {"Amazon", "Ring"},
    }

    def _validate_hostname_coherence(
        self,
        hostname: str,
        resolved_vendor: str,
        resolved_category: str | None,
        evidence: list[Evidence],
    ) -> str | None:
        """Reject a hostname that clearly belongs to a different vendor.

        Returns the hostname if it's coherent, or the next best hostname
        from evidence that is, or None.
        """
        hn_lower = hostname.lower()
        for keyword, legit_vendors in self._HOSTNAME_VENDOR_KEYWORDS.items():
            if keyword in hn_lower:
                # This hostname contains a vendor keyword — check if
                # the resolved device vendor matches
                if resolved_vendor and resolved_vendor not in legit_vendors:
                    # Hostname belongs to a different vendor — reject it
                    # and try to find a coherent alternative
                    return self._find_coherent_hostname(
                        resolved_vendor, evidence,
                    )
        return hostname

    def _find_coherent_hostname(
        self, resolved_vendor: str, evidence: list[Evidence],
    ) -> str | None:
        """Find the best hostname from evidence that is coherent with the vendor."""
        import re
        from leetha.evidence.hostname import is_valid_hostname

        candidates: list[tuple[str, float]] = []
        for e in evidence:
            if not e.hostname:
                continue
            # Skip hostnames from mDNS sources with wrong or missing vendor
            if e.source.startswith("mdns"):
                if e.vendor and e.vendor != resolved_vendor:
                    continue
                if not e.vendor and not _proven_mdns(e):
                    continue  # mDNS hostname with no vendor — suspect

            hn = e.hostname
            hn = re.sub(r'^[0-9A-Fa-f]{6,12}@', '', hn)
            if "._" in hn:
                hn = hn.split("._")[0]
            hn = re.sub(r'-[0-9a-f]{12,}$', '', hn, flags=re.IGNORECASE)
            if hn.endswith(".local"):
                hn = hn[:-6]
            hn = hn.strip(".-")
            if not hn or not is_valid_hostname(hn):
                continue

            weight = _SOURCE_WEIGHTS.get(e.source) or _SOURCE_WEIGHTS.get(
                e.source.rsplit("_", 1)[0] if "_" in e.source else e.source, 0.5)
            score = e.certainty * weight
            candidates.append((hn, score))

        if not candidates:
            return None
        candidates.sort(key=lambda x: x[1], reverse=True)
        return candidates[0][0]
