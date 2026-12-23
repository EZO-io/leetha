"""A device's own _device-info goodbye still tells us its model.

macOS sends a _device-info goodbye (TTL 0) before sleeping; on the test VM
that was the only time one MacBook Air sent its model.
"""
from leetha.mdns.analysis import SELF_ASSUMED, FOREIGN, Claim
from leetha.mdns.attributor import MdnsAttributor

MAC = "c0:95:6d:22:e8:bc"


def _claim(path=SELF_ASSUMED):
    return Claim(kind="instance", key="macbook air._device-info._tcp.local",
                 service_type="_device-info._tcp", label="MacBook Air",
                 instance="MacBook Air._device-info._tcp.local",
                 txt={"model": "MacBookAir10,1", "osxvers": "25"},
                 goodbye=True, path_hint=path, reason="response")


def test_own_device_info_goodbye_gives_the_model_but_no_hostname():
    ev = MdnsAttributor()._goodbye_device_facts("", MAC, _claim(), reporter_private=False)
    assert any(e.model for e in ev)
    assert all(e.hostname is None for e in ev)


def test_relayed_or_proxied_goodbye_is_not_used():
    a = MdnsAttributor()
    assert a._goodbye_device_facts("", MAC, _claim(FOREIGN), reporter_private=False) == []
    a.sleep_proxies.add(("", MAC))
    assert a._goodbye_device_facts("", MAC, _claim(), reporter_private=False) == []


def test_private_mac_reporter_goodbye_is_not_used():
    assert MdnsAttributor()._goodbye_device_facts("", MAC, _claim(), reporter_private=True) == []
