"""TXT keys read per service (plan §7.4)."""
from __future__ import annotations

import pytest

from leetha.mdns.txt import HAP_CATEGORIES, interpret, macos_version_from_darwin


def test_raop_md_is_not_a_model():
    f = interpret("_raop._tcp", {"md": "0,1,2", "am": "AudioAccessory5,1", "ov": "17.2"})
    assert f.model is None
    assert f.apple_model == "AudioAccessory5,1"
    assert f.platform_version == "17.2"


@pytest.mark.parametrize("darwin,macos", [("20", "11"), ("24", "15"), ("25", "26"), ("19", "10.15")])
def test_osxvers_formula(darwin, macos):
    assert macos_version_from_darwin(darwin) == macos


def test_device_info_osxvers_sets_macos():
    f = interpret("_device-info._tcp", {"model": "Mac15,6", "osxvers": "24"})
    assert f.apple_model == "Mac15,6"
    assert f.platform == "macOS" and f.platform_version == "15"


@pytest.mark.parametrize("md,cat", [("Google Nest Mini", "smart_speaker"),
                                     ("Chromecast", "streaming_device"),
                                     ("BRAVIA 4K VH2", "smart_tv")])
def test_cast_md_category(md, cat):
    assert interpret("_googlecast._tcp", {"md": md}).category == cat


def test_ipp_printer_model():
    f = interpret("_ipp._tcp", {"ty": "HP LaserJet 400 M401dn", "usb_mfg": "HP",
                                "product": "(HP LaserJet 400 M401dn)"})
    assert f.model == "HP LaserJet 400 M401dn"
    assert f.vendor == "HP" and f.category == "printer"


@pytest.mark.parametrize("ci,cat", [("9", "thermostat"), ("12", "iot"), ("17", "ip_camera"),
                                    ("31", "smart_tv"), ("5", "smart_lighting"), ("6", "smart_lock")])
def test_hap_table(ci, cat):
    assert HAP_CATEGORIES[ci] == cat
    assert interpret("_hap._tcp", {"ci": ci, "md": "X"}).category == cat
