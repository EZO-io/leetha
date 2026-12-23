"""Regression specs for WRONG_VALUES_OLD_CODE.md (rows 3-14 + Quick Share).

Each case uses the evidence shapes actually seen on the test VM, including
the misleading ones (vendor-wide OUI feed labels, NetBIOS browse traffic),
so the fixes are checked against what really competes in the fusion.
"""
from __future__ import annotations

from leetha.evidence.engine import VerdictEngine, _is_multi_product_vendor
from leetha.evidence.models import Evidence
from leetha.patterns.matching import match_dhcp_opt55, match_dhcpv6_oro
from leetha.fingerprint.lookup import SignatureMatcher
from leetha.mdns.evidence import is_generic_hostname

ENGINE = VerdictEngine()


def _oui(vendor, dtype, type_source="feed_vendor"):
    return Evidence(source="oui", method="exact", certainty=0.95, vendor=vendor,
                    category=dtype, raw={"type_source": type_source})


def _v(mac, *evidence):
    return ENGINE.compute(mac, list(evidence))


# ---------------------------------------------------------------- row 3 (DHCPv6)

def test_apple_oro_lists_are_apple_not_linux():
    for oro in ("23,24,103,144", "23,24,103"):
        m = match_dhcpv6_oro(oro)
        assert m and m["manufacturer"] == "Apple" and m["os_family"] is None, oro


def test_generic_dns_oro_names_no_os():
    m = match_dhcpv6_oro("23,24")
    assert m is None or (m["os_family"] is None and m["device_type"] is None)
    # A longer list must not subset-match a short generic pattern.
    m = match_dhcpv6_oro("23,24,82,99")
    assert m is None or m["os_family"] is None


def test_randomized_iphone_with_only_dhcpv6_is_apple_without_os():
    v = _v("16:aa:bb:cc:dd:01",
           Evidence(source="dhcpv6", method="pattern", certainty=0.75,
                    vendor="Apple", raw={"oro": "23,24,103,144"}))
    assert v.vendor == "Apple"
    assert v.platform in (None, "")  # not Linux, not a macOS guess


# ------------------------------------------------------- rows 4/5 (OUI feed)

def test_wnc_feed_label_alone_gives_no_category():
    v = _v("10:e8:a7:00:00:01", _oui("WNC (Wistron NeWeb)", "automotive"))
    assert v.category is None
    assert v.vendor == "WNC (Wistron NeWeb)"


def test_hp_pc_named_over_mdns_is_a_windows_workstation():
    v = _v("7c:57:58:5b:8c:fe",
           _oui("HP Inc.", "printer"),
           Evidence(source="mdns_srv", method="exact", certainty=0.85,
                    hostname="DESKTOP-7D9BEUQ", raw={"srv_target": "DESKTOP-7D9BEUQ"}),
           Evidence(source="tcp", method="p0f", certainty=0.72, platform="Windows"))
    assert v.category == "workstation"
    assert v.platform == "Windows"
    assert v.vendor == "HP Inc."  # the default name says nothing about the maker
    # Derived hostname-pattern evidence is never persisted.
    assert not any((e.raw or {}).get("derived") for e in v.evidence_chain)


def test_dosvc_service_is_windows_workstation():
    from leetha.processors.names import NameResolutionProcessor
    entry = NameResolutionProcessor._EXCLUSIVE_SERVICES["_dosvc._tcp"]
    assert entry["platform"] == "Windows" and "vendor" not in entry


def test_single_purpose_vendor_keeps_feed_label():
    v = _v("44:19:b6:00:00:01", _oui("Hangzhou Hikvision Digital", "camera"))
    assert v.category == "camera"


def test_apple_feed_phone_label_alone_gives_no_category():
    v = _v("80:a9:97:3f:07:4f", _oui("Apple, Inc.", "phone"))
    assert v.category is None


def test_feed_label_kept_when_another_source_agrees():
    v = _v("10:e8:a7:00:00:02", _oui("WNC (Wistron NeWeb)", "laptop"),
           Evidence(source="dhcp", method="pattern", certainty=0.7, category="laptop"))
    assert v.category == "laptop"


def test_multi_product_vendor_matches_whole_words_only():
    assert _is_multi_product_vendor("Intel Corporate")
    assert _is_multi_product_vendor("WNC (Wistron NeWeb)")
    assert not _is_multi_product_vendor("Intelbras")
    assert not _is_multi_product_vendor("Dell'Orto")


def test_ssh_alone_does_not_make_a_server():
    from leetha.capture.packets import CapturedPacket
    from leetha.processors.banner import BannerProcessor
    ev = BannerProcessor().analyze(CapturedPacket(
        protocol="service_banner", hw_addr="aa:bb:cc:00:00:02", ip_addr="10.0.0.2",
        fields={"service": "ssh", "software": "OpenSSH", "server_port": 22,
                "raw_banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"}))[0]
    assert ev.category is None and ev.certainty == 0.30
    assert ev.platform == "Linux" and ev.platform_version == "Ubuntu 24.04"
    assert ev.vendor is None


# ------------------------------------------------------------ rows 6-9 (versions)

def test_router_ssh_ident_is_not_a_vendor():
    from leetha.capture.packets import CapturedPacket
    from leetha.processors.banner import BannerProcessor
    ev = BannerProcessor().analyze(CapturedPacket(
        protocol="service_banner", hw_addr="1c:d1:1a:27:94:7e", ip_addr="192.168.2.1",
        fields={"service": "ssh", "software": "HDYTJNP_Y", "server_port": 22,
                "raw_banner": "SSH-2.0-HDYTJNP_Y"}))[0]
    assert ev.vendor is None and ev.platform_version is None


def test_windows_openssh_banner_hints_windows():
    from leetha.capture.packets import CapturedPacket
    from leetha.processors.banner import BannerProcessor
    ev = BannerProcessor().analyze(CapturedPacket(
        protocol="service_banner", hw_addr="aa:bb:cc:00:00:03", ip_addr="10.0.0.3",
        fields={"service": "ssh", "software": "OpenSSH_for_Windows", "server_port": 22,
                "raw_banner": "SSH-2.0-OpenSSH_for_Windows_9.5"}))[0]
    assert ev.platform == "Windows" and ev.platform_version is None


def test_frozen_user_agent_versions_are_unknown():
    sm = SignatureMatcher()
    safari = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/18.1 Safari/605.1.15")
    firefox = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0"
    chrome_android = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
    for ua in (safari, firefox, chrome_android):
        m = sm.match_user_agent(ua)
        assert m is not None and m.os_version is None, ua
    ios = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 "
           "(KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1")
    assert sm.match_user_agent(ios).os_version == "26.1"


def test_version_from_another_platform_is_dropped():
    v = _v("aa:bb:cc:00:00:04",
           Evidence(source="dhcp", method="pattern", certainty=0.9, platform="macOS"),
           Evidence(source="probe", method="exact", certainty=0.5, platform_version="9.6p1"))
    assert v.platform == "macOS" and v.platform_version is None


# ----------------------------------------------------------------- row 10 (VMs)

def test_vmware_guest_is_a_virtual_machine_keeping_windows():
    v = _v("00:0c:29:6d:a5:cf",
           Evidence(source="oui", method="exact", certainty=0.95, vendor="VMware, Inc.",
                    category="virtual_machine", raw={"type_source": "builtin_prefix"}),
           Evidence(source="dhcp_vendor", method="exact", certainty=0.9,
                    vendor="Microsoft", category="workstation", platform="Windows"),
           Evidence(source="hostname", method="pattern", certainty=0.88,
                    vendor="Microsoft", category="workstation", platform="Windows"))
    assert v.category == "virtual_machine"
    assert v.vendor == "VMware"
    assert v.platform == "Windows"


def test_hyperv_host_is_not_overridden():
    v = _v("00:15:5d:00:00:01",
           Evidence(source="probe", method="exact", certainty=0.9, category="server",
                    platform="Windows Server"))
    assert v.category != "virtual_machine"


# --------------------------------------------------------- rows 11/14 (Apple)

WATCH_OPT55 = "1,121,3,6,15,108,114,119,162,252"
MAC_OPT55 = "1,121,3,6,15,108,114,119,162,252,95,44,46"


def test_apple_opt55_split_by_mac_only_options():
    watch = match_dhcp_opt55(WATCH_OPT55)
    mac = match_dhcp_opt55(MAC_OPT55)
    assert watch["manufacturer"] == "Apple" and watch["os_family"] == "iOS"
    assert mac["manufacturer"] == "Apple" and mac["os_family"].startswith("macOS")
    assert watch["device_type"] is None and mac["device_type"] is None


def _apple_dhcp(opt55, conf=0.7):
    m = match_dhcp_opt55(opt55)
    return Evidence(source="dhcp", method=m["match_source"], certainty=conf,
                    vendor="Apple", platform=m["os_family"], category=m["device_type"])


def _browse_netbios():
    return Evidence(source="netbios", method="heuristic", certainty=0.30, platform="Windows")


def test_apple_watch_is_a_wearable():
    v = _v("16:6d:e9:38:a9:5e", _apple_dhcp(WATCH_OPT55),
           Evidence(source="dhcpv4", method="exact", certainty=0.75, hostname="Watch"))
    assert v.category == "wearable" and v.platform == "watchOS"


def test_mbp_hostname_is_a_laptop_despite_phone_oui_and_netbios():
    v = _v("84:2f:57:1e:87:0d", _oui("Apple, Inc.", "phone"), _apple_dhcp(MAC_OPT55),
           _browse_netbios(),
           Evidence(source="dhcpv4", method="exact", certainty=0.75, hostname="Ehtashams-MBP"))
    assert v.category == "laptop" and v.platform == "macOS"


def test_mac_without_model_or_name_has_no_category():
    v = _v("80:a9:97:3f:07:4f", _oui("Apple, Inc.", "phone"), _apple_dhcp(MAC_OPT55),
           _browse_netbios(),
           Evidence(source="mdns_browse", method="heuristic", certainty=0.6, platform="macOS"),
           Evidence(source="dhcpv4", method="exact", certainty=0.75, hostname="Zain-Iftikhar"))
    assert v.category is None and v.platform == "macOS"


def test_mba_inside_a_word_is_not_a_macbook():
    v = _v("80:a9:97:00:00:09", _oui("Apple, Inc.", "phone"), _apple_dhcp(MAC_OPT55),
           Evidence(source="dhcpv4", method="exact", certainty=0.75, hostname="Simbad"))
    assert v.category != "laptop"


# ----------------------------------------------------------------- Quick Share

def test_quick_share_names_are_generic():
    assert is_generic_hostname("Android_5UJFBNOA")
    assert is_generic_hostname("Android_SWZ3SLVE")
    assert not is_generic_hostname("Pixel-8")


def test_dhcp_name_beats_quick_share_name():
    v = _v("fa:6e:f7:78:33:59",
           Evidence(source="mdns_srv", method="exact", certainty=0.50,
                    hostname="Android_5UJFBNOA"),
           Evidence(source="dhcpv4", method="exact", certainty=0.75, hostname="Pixel-8"))
    assert v.hostname == "Pixel-8"


# ------------------------------------------------- found during the VM run

def test_os_maker_is_not_the_hardware_vendor():
    v = _v("9c:65:eb:0a:af:28",
           Evidence(source="oui", method="exact", certainty=0.95, vendor="Intel",
                    category="laptop", raw={"type_source": "feed_vendor"}),
           Evidence(source="dhcp_vendor", method="pattern", certainty=0.85,
                    vendor="Microsoft", platform="Windows"),
           Evidence(source="recog", method="pattern", certainty=0.8,
                    vendor="Microsoft", platform="Windows"),
           Evidence(source="satori_tcp", method="exact", certainty=0.8,
                    vendor="Microsoft Corp.", platform="Windows"))
    assert v.vendor == "Intel"
    assert v.platform == "Windows" and v.category == "workstation"


def test_android_is_not_a_vendor():
    v = _v("fa:6e:f7:78:33:59",
           Evidence(source="satori_dhcp", method="exact", certainty=0.85,
                    vendor="Android", platform="Android"),
           Evidence(source="huginn_dhcp_vendor", method="substring", certainty=0.75,
                    vendor="Android"))
    assert v.vendor is None and v.platform == "Android"


def test_mac_with_only_netbios_hint_is_macos():
    v = _v("84:2f:57:1e:87:0d", _oui("Apple, Inc.", "phone"),
           Evidence(source="netbios", method="heuristic", certainty=0.30, platform="Windows"))
    assert v.platform == "macOS"


def test_pc_with_only_netbios_hint_gets_no_pc_category():
    v = _v("aa:bb:cc:00:00:10",
           Evidence(source="netbios", method="heuristic", certainty=0.30, platform="Windows"))
    assert v.category is None


def test_quick_share_responder_name_is_never_a_hostname():
    from leetha.mdns.evidence import _ANDROID_RESPONDER_RE
    assert _ANDROID_RESPONDER_RE.match("Android_O9PEHSOD")
    assert not _ANDROID_RESPONDER_RE.match("Android-Phone")


def test_recog_android_dhcp_is_not_google_hardware():
    sm = SignatureMatcher()
    m = sm.match_recog("dhcp_vendor_class", "android-dhcp-17")
    if m is not None:  # needs the recog feed cache
        assert m.manufacturer != "Google"
        assert m.os_family != "Linux"


def test_ssdp_windows_nt_version_is_marketing_release():
    m = SignatureMatcher().match_ssdp_server(
        server="Microsoft-Windows/10.0 UPnP/1.0 UPnP-Device-Host/1.0")
    if m is not None and m.os_version:
        assert m.os_version == "10/11"


# ------------------------------------------- found in the 33-minute VM capture

def test_macos_short_dhcp_names_are_laptops_but_not_blair():
    from leetha.evidence.engine import _apple_from_hostname
    for name in ("Sikanders-Air", "SyedaHamnasAir", "7valss-Air-3", "Saads-MBP"):
        assert _apple_from_hostname(name) == ("laptop", "macOS"), name
    for name in ("Blair", "Fair", "Simbad", "Zain-Iftikhar"):
        assert _apple_from_hostname(name) is None, name


def test_mac_browser_user_agent_claims_no_category():
    ua = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    m = SignatureMatcher().match_user_agent(ua)
    assert m.os_family == "macOS" and m.device_type is None


def test_hostname_naming_the_laptop_beats_the_wifi_card_vendor():
    v = _v("5c:b2:6d:d3:0d:bf", _oui("Intel", "laptop"),
           Evidence(source="dhcpv4", method="exact", certainty=0.75,
                    hostname="hussnain-arshad-HP-ProBook-460-16-inch-G11-Notebook-PC"),
           Evidence(source="satori_dhcp", method="exact", certainty=0.85,
                    vendor="Debian", platform="Linux"))
    assert v.vendor == "HP" and v.category == "laptop"


def test_wifi_card_vendor_still_shown_when_nothing_else_names_the_maker():
    v = _v("5c:b2:6d:00:00:01", _oui("Intel", "laptop"))
    assert v.vendor == "Intel"


def test_android_and_linux_dhcpv6_option_lists():
    assert match_dhcpv6_oro("82")["os_family"] == "Android"
    assert match_dhcpv6_oro("23,31,32,56,83,103")["os_family"] == "Linux"
    assert match_dhcpv6_oro("23,24,31,32,56,83")["os_family"] == "Linux"


def test_phone_brand_hostnames():
    from leetha.patterns.matching import match_hostname
    assert match_hostname("Redmi-Note-11")["manufacturer"] == "Xiaomi"
    assert match_hostname("Usman-s-moto-g84-5G")["manufacturer"] == "Motorola"


def test_short_dhcp_pattern_inside_a_long_list_is_not_a_match():
    # systemd-networkd's list contains a 6-option Siemens PLC pattern.
    m = match_dhcp_opt55("1,3,6,12,15,26,33,42,114,119,120,121")
    assert m is None or m["device_type"] != "plc"
    # Apple Watch partial match (70% coverage) still works.
    assert match_dhcp_opt55("1,121,3,6,15,108,114,119,162,252")["manufacturer"] == "Apple"


def test_systemd_enterprise_number_is_linux_not_a_vendor(tmp_path):
    import json
    (tmp_path / "iana_enterprise.json").write_text(json.dumps(
        {"entries": {"43793": "Tom Gundersen (systemd)"}}))
    m = SignatureMatcher(tmp_path)._resolve_iana_enterprise(43793)
    assert m.manufacturer is None and m.os_family == "Linux"


def test_cap_keeps_informative_evidence_over_repeated_raw_observations():
    from leetha.evidence.engine import cap_evidence
    raw = [Evidence(source="dhcpv6", method="exact", certainty=0.65,
                    raw={"duid": f"d{i}"}) for i in range(5)]
    match = Evidence(source="dhcpv6", method="pattern", certainty=0.60, platform="Linux")
    kept = cap_evidence(raw + [match])
    assert match in kept
    assert _v("00:0c:29:ab:97:b9", *(raw + [match])).platform == "Linux"


def test_android_release_from_dhcp_vendor_class():
    from leetha.capture.packets import CapturedPacket
    from leetha.processors.network import NetworkDiscoveryProcessor as NetworkProcessor
    for opt60, release in (("android-dhcp-17", "17"), ("android-dhcp-7.1.2", "7.1.2")):
        evs = NetworkProcessor().analyze(CapturedPacket(
            protocol="dhcpv4", hw_addr="5e:1d:6a:0c:30:2a", ip_addr="192.168.0.48",
            fields={"opt60": opt60, "message_type": 3}))
        assert any(e.platform == "Android" and e.platform_version == release for e in evs), opt60
    v = _v("5e:1d:6a:0c:30:2a",
           Evidence(source="dhcpv4_vendor", method="exact", certainty=0.85,
                    platform="Android", platform_version="17"))
    assert v.platform == "Android" and v.platform_version == "17"
