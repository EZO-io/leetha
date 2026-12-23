"""Turn an attributed mDNS claim into Evidence for its owner.

Source names are the existing ones (``mdns_exclusive``, ``mdns_service``,
``mdns_txt``, ``mdns_srv``, ``mdns_name``, ``mdns_apple_model``); the
attribution path is recorded in ``raw["attribution"]`` and folded into the
certainty through the path multiplier.
"""
from __future__ import annotations

import re

from leetha.evidence.models import Evidence
from leetha.mdns.analysis import Claim
from leetha.mdns.txt import apple_model_info, interpret

# Certainty multiplier per path (MDNS_ATTRIBUTION_PLAN §5)
PATH_MULTIPLIER: dict[str, float] = {
    "self_proven": 1.00,
    "self_embedded": 1.00,
    "self_assumed": 0.90,
    "rekey_embedded": 0.95,
    "rekey_address": 0.90,
    "rekey_address_history": 0.80,
    "rekey_directory": 0.90,
}
KNOWN_ANSWER_FACTOR = 0.90

_GENERIC_HOST_RE = re.compile(
    r"^(android(-\d+)?|iphone(-\d+)?|ipad(-\d+)?|macbook(-pro|-air)?(-\d+)?|"
    r"localhost|watch|imac|mac-mini|homepod|apple-tv|raspberrypi|ubuntu|debian|"
    # android_XXXXXXXX: Android's randomised mDNS responder name (Quick
    # Share / NSD), base32-like and rotated every few minutes.
    r"linux|esp32|esp8266|printer|android_?[0-9a-z]{0,16})$",
    re.IGNORECASE,
)


_ANDROID_RESPONDER_RE = re.compile(r"^Android_[A-Za-z0-9]{8}$")


def is_generic_hostname(name: str | None) -> bool:
    if not name:
        return True
    return bool(_GENERIC_HOST_RE.match(name.strip().rstrip(".").removesuffix(".local")))


def _exclusive_table() -> dict:
    from leetha.processors.names import NameResolutionProcessor
    return NameResolutionProcessor._EXCLUSIVE_SERVICES


def _label_hostname(label: str | None) -> str | None:
    if not label:
        return None
    m = re.match(r"^[0-9A-Fa-f]{12}@(.+)$", label)
    if m:
        label = m.group(1)
    return label.strip(".- ") or None


def build_claim_evidence(claim: Claim, *, path: str, owner_mac: str,
                         reporter_mac: str, link: str, lookup=None,
                         rule: str = "") -> list[Evidence]:
    """Evidence describing *claim*'s owner. Empty for goodbyes."""
    from leetha.evidence.hostname import is_valid_hostname

    if claim.goodbye:
        return []
    mult = PATH_MULTIPLIER.get(path, 0.0)
    if claim.known_answer:
        mult *= KNOWN_ANSWER_FACTOR
    if mult <= 0:
        return []

    attribution = {
        "path": path, "reporter_mac": reporter_mac, "link": link,
        "record": claim.instance or claim.host, "kind": claim.kind,
        "section": "known_answer" if claim.known_answer else "response",
    }
    if rule:
        attribution["rule"] = rule
    svc = claim.service_type
    label = claim.label
    ev: list[Evidence] = []

    if svc:
        exclusive = _exclusive_table().get(svc)
        if exclusive:
            category = exclusive.get("category")
            if svc == "_googlecast._tcp":
                category = interpret(svc, claim.txt).category
            ev.append(Evidence(
                source="mdns_exclusive", method="exact",
                certainty=exclusive["certainty"],
                vendor=exclusive.get("vendor"), category=category,
                platform=exclusive.get("platform"),
                raw={"service_type": svc, "name": label, "exclusive_match": True},
            ))
        else:
            ev.append(Evidence(
                source="mdns_service", method="pattern", certainty=0.70,
                raw={"service_type": svc, "name": label},
            ))
            try:
                from leetha.patterns.matching import match_mdns_service
                m = match_mdns_service(svc, label)
            except Exception:
                m = None
            if m:
                conf = m.get("confidence", 70)
                ev.append(Evidence(
                    source="mdns_service", method="pattern",
                    certainty=conf / 100.0 if conf > 1 else conf,
                    vendor=m.get("manufacturer"), category=m.get("device_type"),
                    platform=m.get("os_family"),
                    raw={"service_type": svc, "match": m},
                ))

    facts = interpret(svc, claim.txt)

    # Fingerprint-database lookup, once per owned service.
    if lookup is not None and svc:
        packet_data: dict = {"txt_records": claim.txt}
        if facts.model and svc in ("_googlecast._tcp",):
            packet_data["model"] = facts.model
        if facts.apple_model:
            packet_data["apple_model"] = facts.apple_model
        if facts.friendly_name:
            packet_data["friendly_name"] = facts.friendly_name
        try:
            for m in lookup.match_mdns_service(service_type=svc, name=label,
                                               packet_data=packet_data):
                ev.append(Evidence(
                    source=m.source, method=m.match_type, certainty=m.confidence,
                    category=m.device_type or m.category,
                    vendor=m.manufacturer or m.vendor, platform=m.os_family,
                    platform_version=m.os_version, model=m.model,
                    raw=dict(m.raw_data or {}),
                ))
        except Exception:
            pass

    fn = facts.friendly_name if is_valid_hostname(facts.friendly_name) else None
    if facts.model or facts.vendor or facts.category or (
            facts.platform_version and not facts.apple_model):
        ev.append(Evidence(
            source="mdns_txt", method="exact", certainty=0.80,
            model=facts.model, vendor=facts.vendor, category=facts.category,
            platform=facts.platform if not facts.apple_model else None,
            platform_version=facts.platform_version if not facts.apple_model else None,
            hostname=fn,
            raw={"txt_records": claim.txt, "service_type": svc},
        ))
    elif fn:
        ev.append(Evidence(
            source="mdns_txt", method="exact", certainty=0.75, hostname=fn,
            raw={"txt_records": claim.txt, "service_type": svc},
        ))

    if facts.apple_model:
        name, a_cat, a_plat = apple_model_info(facts.apple_model, lookup)
        ev.append(Evidence(
            source="mdns_apple_model", method="exact", certainty=0.92,
            vendor="Apple", model=name, category=a_cat, platform=a_plat,
            platform_version=facts.platform_version if a_plat else None,
            raw={"apple_model_code": facts.apple_model, "resolved_name": name,
                 "service_type": svc},
        ))

    # Host name: SRV target / A-record name > TXT fn > instance label
    host = claim.host
    if host and _ANDROID_RESPONDER_RE.match(host.removesuffix(".local")):
        # Android's own responder name (Quick Share / NSD) is random and
        # rotates every few minutes: a platform fact, never a hostname.
        ev.append(Evidence(
            source="mdns_android_host", method="pattern", certainty=0.70,
            platform="Android", raw={"srv_target": host, "service_type": svc},
        ))
    elif host and is_valid_hostname(host):
        ev.append(Evidence(
            source="mdns_srv", method="exact",
            certainty=0.50 if is_generic_hostname(host) else 0.85,
            hostname=host,
            raw={"srv_target": host, "service_type": svc, "name": label},
        ))
    elif fn:
        ev.append(Evidence(
            source="mdns_name", method="exact", certainty=0.75, hostname=fn,
            raw={"friendly_name": fn, "service_type": svc},
        ))
    else:
        cand = _label_hostname(label)
        if cand and is_valid_hostname(cand) and svc not in ("_device-info._tcp",):
            ev.append(Evidence(
                source="mdns_name", method="exact", certainty=0.72, hostname=cand,
                raw={"instance_name": claim.instance, "service_type": svc},
            ))

    for e in ev:
        e.certainty = round(e.certainty * mult, 4)
        e.raw = dict(e.raw or {})
        e.raw["attribution"] = attribution
    return ev


def browse_evidence(roles: set, services: list[str]) -> Evidence | None:
    """Weak behaviour fact: the sender is a client of these services."""
    if not services:
        return None
    return Evidence(
        source="mdns_browse", method="observed", certainty=0.50,
        raw={"roles": sorted(roles), "browse_services": list(services)},
    )


def probe_evidence(hostname: str) -> Evidence:
    return Evidence(
        source="mdns_probe", method="exact", certainty=0.60, hostname=hostname,
        raw={"probe": True, "attribution": {"path": "self_proven", "kind": "probe"}},
    )
