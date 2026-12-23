"""AddrConflictRule recency check across a UTC day boundary (plan §6.1)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import leetha.rules.drift as drift
from leetha.rules.drift import AddrConflictRule
from leetha.store.models import Host
from leetha.store.store import Store


async def test_conflict_detected_across_day_boundary(monkeypatch):
    store = Store(":memory:")
    await store.initialize()
    fake_now = datetime(2026, 12, 19, 0, 2, tzinfo=timezone.utc)

    class _DT(datetime):
        @classmethod
        def now(cls, tz=None):
            return fake_now

    monkeypatch.setattr(drift, "datetime", _DT)
    drift._addr_conflict_last_fired.clear()
    other = Host(hw_addr="aa:00:00:00:00:02", ip_addr="10.0.0.5",
                 last_active=fake_now - timedelta(minutes=3))   # 23:59 the day before
    await store.hosts.upsert(other)
    me = Host(hw_addr="aa:00:00:00:00:01", ip_addr="10.0.0.5", last_active=fake_now)
    finding = await AddrConflictRule().evaluate(me, None, store)
    assert finding is not None

    drift._addr_conflict_last_fired.clear()
    stale = Host(hw_addr="aa:00:00:00:00:03", ip_addr="10.0.0.6",
                 last_active=fake_now - timedelta(minutes=10))
    await store.hosts.upsert(stale)
    me2 = Host(hw_addr="aa:00:00:00:00:04", ip_addr="10.0.0.6", last_active=fake_now)
    assert await AddrConflictRule().evaluate(me2, None, store) is None
    await store.close()
