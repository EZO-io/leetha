"""Pipeline with record_sightings=False (leetha --service --no-web)."""
import asyncio

import leetha.processors  # trigger auto-discovery
import leetha.rules.discovery  # trigger rule auto-discovery

from leetha.core.pipeline import Pipeline
from leetha.store.store import Store
from leetha.capture.packets import CapturedPacket


def test_no_sightings_but_host_and_verdict_saved():
    async def _test():
        store = Store(":memory:")
        await store.initialize()
        try:
            pipeline = Pipeline(store, record_sightings=False)
            await pipeline.process(CapturedPacket(
                protocol="dhcpv4", hw_addr="aa:bb:cc:dd:ee:ff",
                ip_addr="192.168.1.100",
                fields={"hostname": "DESKTOP-ABC123", "opt55": "1,3,6,15",
                         "opt60": "MSFT 5.0"}))
            assert await store.sightings.for_host("aa:bb:cc:dd:ee:ff") == []
            assert await store.hosts.find_by_addr("aa:bb:cc:dd:ee:ff") is not None
            assert await store.verdicts.find_by_addr("aa:bb:cc:dd:ee:ff") is not None
        finally:
            # A store left open keeps pytest from exiting.
            await store.close()
    asyncio.run(_test())
