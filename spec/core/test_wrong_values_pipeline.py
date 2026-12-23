"""Pipeline-level regressions from WRONG_VALUES_OLD_CODE.md."""
import asyncio

import leetha.processors  # noqa: F401  (processor auto-discovery)

from leetha.capture.banner.matchers import match_banner
from leetha.capture.banner.ports import service_for_port
from leetha.capture.packets import CapturedPacket
from leetha.core.pipeline import Pipeline
from leetha.store.store import Store


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _ssdp(ssdp_type):
    return CapturedPacket(
        protocol="ssdp", hw_addr="d0:ab:d5:00:00:01", ip_addr="192.168.0.131",
        fields={"ssdp_type": ssdp_type, "server": None,
                "st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                "usn": None, "location": None})


def test_msearch_for_a_gateway_does_not_make_the_searcher_a_router():
    async def go():
        store = Store(":memory:")
        await store.initialize()
        await Pipeline(store).process(_ssdp("m-search"))
        v = await store.verdicts.find_by_addr("d0:ab:d5:00:00:01")
        await store.close()
        return v
    v = _run(go())
    assert v is None or v.category != "router"


def test_vmware_auth_daemon_banner_is_captured_and_matched():
    assert service_for_port(902) is not None
    m = match_banner(service_for_port(902),
                     b"220 VMware Authentication Daemon Version 1.10: SSL Required, "
                     b"ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , VMXARGS supported\r\n")
    assert m and m["service"] == "vmware_authd" and m["version"] == "1.10"
