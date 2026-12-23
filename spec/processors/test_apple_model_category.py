"""Apple model identifier -> category / platform (plan §7.4)."""
from __future__ import annotations

import pytest

from leetha.mdns.txt import apple_model_info


class _Lookup:
    APPLE_MODEL_MAP: dict = {}

    def _fetch_json(self, name):
        return {"entries": {
            "Mac15,6": {"name": "MacBook Pro (14-inch, M3 Pro, Nov 2023)"},
            "Mac14,3": {"name": "Mac mini (M2, 2023)"},
            "Mac14,13": {"name": "Mac Studio (M2 Max, 2023)"},
            "MacBookAir10,1": {"name": "MacBook Air (M1, 2020)"},
        }}


@pytest.mark.parametrize("code,cat,plat", [
    ("Mac15,6", "laptop", "macOS"), ("Mac14,3", "workstation", "macOS"),
    ("Mac14,13", "workstation", "macOS"), ("MacBookAir10,1", "laptop", "macOS"),
    ("iPhone15,2", "phone", "iOS"), ("iPad13,1", "tablet", "iPadOS"),
    ("AppleTV11,1", "media_player", "tvOS"), ("AudioAccessory5,1", "smart_speaker", "tvOS"),
])
def test_categories(code, cat, plat):
    _name, c, p = apple_model_info(code, _Lookup())
    assert (c, p) == (cat, plat)


def test_fingerprint_lookup_path_matches():
    from leetha.fingerprint.lookup import FingerprintLookup
    lk = FingerprintLookup.__new__(FingerprintLookup)
    lk._fetch_json = _Lookup()._fetch_json
    name, cat, plat = apple_model_info("Mac15,6", lk)
    assert name.startswith("MacBook Pro") and cat == "laptop" and plat == "macOS"
