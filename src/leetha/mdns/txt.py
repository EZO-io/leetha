"""Per-service TXT interpretation and Apple model classification.

TXT keys mean different things per service: ``md`` is a model for Cast and
HomeKit but a list of metadata types for RAOP. Everything here is keyed by
service type.
"""
from __future__ import annotations

from dataclasses import dataclass

# HAP accessory category identifiers (HAP spec, "Accessory Categories"),
# mapped to leetha's category vocabulary (nearest existing value, else iot).
HAP_CATEGORIES: dict[str, str] = {
    "1": "iot", "2": "bridge", "3": "fan", "4": "garage_door",
    "5": "smart_lighting", "6": "smart_lock", "7": "smart_plug",
    "8": "smart_switch", "9": "thermostat", "10": "sensor",
    "11": "security_system", "12": "iot", "13": "iot", "14": "iot",
    "15": "smart_switch", "16": "range_extender", "17": "ip_camera",
    "18": "doorbell", "19": "air_purifier", "20": "iot", "21": "iot",
    "22": "iot", "23": "iot", "24": "media_player", "25": "smart_speaker",
    "26": "smart_speaker", "27": "router", "28": "sprinkler", "29": "faucet",
    "30": "iot", "31": "smart_tv", "32": "remote", "33": "router",
}

_APPLE_PREFIXES = ("iPhone", "iPad", "Mac", "iMac", "AppleTV", "AudioAccessory",
                   "Watch", "MacBook", "iPod")


@dataclass
class TxtFacts:
    model: str | None = None          # human/vendor model string
    apple_model: str | None = None    # Apple model identifier (Mac15,6)
    vendor: str | None = None
    category: str | None = None
    platform: str | None = None
    platform_version: str | None = None
    friendly_name: str | None = None


def macos_version_from_darwin(osxvers: str | int | None) -> str | None:
    """``_device-info`` ``osxvers`` (Darwin major) -> macOS major version.

    Darwin 20-24 -> macOS 11-15; from Darwin 25 Apple jumped to macOS 26.
    """
    try:
        major = int(str(osxvers).split(".")[0])
    except (TypeError, ValueError):
        return None
    if 20 <= major <= 24:
        return str(major - 9)
    if major >= 25:
        return str(major + 1)
    if 4 <= major <= 19:
        return f"10.{major - 4}"
    return None


def _is_apple_code(value: str | None) -> bool:
    return bool(value) and str(value).startswith(_APPLE_PREFIXES) and "," in str(value)


def _cast_category(md: str) -> str | None:
    low = md.lower()
    if any(k in low for k in ("tv", "bravia", "vizio", "shield")):
        return "smart_tv"
    if any(k in low for k in ("home", "nest", "speaker", "audio", "hub", "mini")):
        return "smart_speaker"
    if "chromecast" in low or "google tv" in low:
        return "streaming_device"
    return None


def interpret(service_type: str | None, txt: dict) -> TxtFacts:
    """Read the TXT keys that mean something for *service_type*."""
    f = TxtFacts()
    if not txt:
        return f
    svc = (service_type or "").lower()
    get = txt.get

    if svc == "_device-info._tcp":
        model = get("model")
        if _is_apple_code(model):
            f.apple_model = model
        elif model:
            f.model = model
        ver = macos_version_from_darwin(get("osxvers"))
        if ver:
            f.platform = "macOS"
            f.platform_version = ver
    elif svc == "_airplay._tcp":
        model = get("model")
        if _is_apple_code(model):
            f.apple_model = model
        elif model:
            f.model = model
        if get("osvers"):
            f.platform_version = get("osvers")
    elif svc == "_raop._tcp":
        am = get("am")
        if _is_apple_code(am):
            f.apple_model = am
        elif am:
            f.model = am
        if get("ov"):
            f.platform_version = get("ov")
    elif svc == "_googlecast._tcp":
        if get("md"):
            f.model = get("md")
            f.category = _cast_category(get("md"))
        if get("fn"):
            f.friendly_name = get("fn")
    elif svc in ("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"):
        product = (get("product") or "").strip("()")
        mfg = get("usb_mfg")
        mdl = get("usb_mdl")
        ty = get("ty")
        f.model = ty or (f"{mfg} {mdl}".strip() if mdl else None) or product or None
        f.vendor = mfg or None
        f.category = "printer"
    elif svc in ("_hap._tcp", "_hap._udp"):
        if get("md"):
            f.model = get("md")
        ci = get("ci")
        if ci:
            f.category = HAP_CATEGORIES.get(str(ci))
    else:
        # Generic services: model/manufacturer keys only when they mean that.
        model = get("model") or get("systype") or get("devtype")
        if _is_apple_code(model):
            f.apple_model = model
        elif model:
            f.model = model
        if get("manufacturer") or get("vendor"):
            f.vendor = get("manufacturer") or get("vendor")
        if get("fn"):
            f.friendly_name = get("fn")
    return f


# ---------------------------------------------------------------------------
# Apple model identifier -> name / category / platform
# ---------------------------------------------------------------------------

def apple_model_info(code: str, lookup=None) -> tuple[str, str | None, str | None]:
    """Resolve an Apple model identifier.

    Returns ``(friendly_name, category, platform)``. The name comes from the
    synced AppleDB when available. Mac categories are taken from the
    resolved *name* (identifiers like ``Mac15,6`` cover laptops and
    desktops alike); prefixes decide only the non-Mac families.
    """
    name = None
    if lookup is not None:
        try:
            blob = lookup._fetch_json("apple_devices")
            rec = ((blob or {}).get("entries") or {}).get(code) or {}
            name = rec.get("name")
        except Exception:
            name = None
        if not name:
            try:
                name = getattr(lookup, "APPLE_MODEL_MAP", {}).get(code)
            except Exception:
                name = None
    if not name:
        try:
            from leetha.fingerprint.lookup import FingerprintLookup
            name = FingerprintLookup.APPLE_MODEL_MAP.get(code)
        except Exception:
            name = None
    name = name or code

    category = platform = None
    if code.startswith("iPhone"):
        category, platform = "phone", "iOS"
    elif code.startswith("iPad"):
        category, platform = "tablet", "iPadOS"
    elif code.startswith("iPod"):
        category, platform = "media_player", "iOS"
    elif code.startswith("AppleTV"):
        category, platform = "media_player", "tvOS"
    elif code.startswith("AudioAccessory"):
        category, platform = "smart_speaker", "tvOS"
    elif code.startswith("Watch"):
        category, platform = "wearable", "watchOS"
    elif code.startswith(("Mac", "iMac")):
        platform = "macOS"
        low = name.lower()
        if "macbook" in low or code.startswith("MacBook"):
            category = "laptop"
        elif any(k in low for k in ("imac", "mac mini", "mac studio", "mac pro")) \
                or code.startswith(("iMac", "Macmini", "MacPro")):
            category = "workstation"
        else:
            category = None   # unknown Mac form factor: platform only
    return name, category, platform
