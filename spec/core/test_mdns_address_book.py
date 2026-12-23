"""AddressBook bindings and the arp_history fallback (plan §6.1)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from leetha.mdns.attributor import AddressBook, MdnsAttributor

A, B, PROXY = "aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"


def _book(excluded=()):
    return AddressBook(lambda link, mac: mac in excluded)


def test_single_owner_binds_two_owners_do_not():
    b = _book()
    b.observe("l", "10.0.0.5", A, 0)
    assert b.lookup("l", "10.0.0.5", 10) == A
    b.observe("l", "10.0.0.5", B, 20)
    assert b.lookup("l", "10.0.0.5", 30) is None


def test_zero_address_and_window():
    b = _book()
    assert b.observe("l", "0.0.0.0", A, 0) is False
    assert b.lookup("l", "0.0.0.0", 1) is None
    b.observe("l", "10.0.0.5", A, 0)
    assert b.lookup("l", "10.0.0.5", 16 * 60) is None


def test_excluded_mac_and_previous_owner():
    b = _book(excluded={PROXY})
    b.observe("l", "10.0.0.5", A, 0)
    b.observe("l", "10.0.0.5", PROXY, 60)
    assert b.lookup("l", "10.0.0.5", 120) == A
    assert b.lookup("l", "10.0.0.5", 60 + 16 * 60) == A      # takeover -> previous owner
    assert b.lookup("l", "10.0.0.5", 3 * 3600) is None       # but only for 2 h


def test_multi_ip_mac_is_excluded():
    b = _book()
    for i in range(5):
        b.observe("l", f"10.0.0.{10 + i}", PROXY, i)
    assert b.lookup("l", "10.0.0.14", 10) is None


def test_links_are_separate():
    b = _book()
    b.observe("l1", "10.0.0.5", A, 0)
    assert b.lookup("l2", "10.0.0.5", 1) is None


async def test_dhcp_offer_does_not_bind_ack_does(kit, ns):
    await kit.dhcp_ack("00:11:22:33:44:01", A, "192.168.0.101", msg_type=2)
    assert kit.pipeline._mdns.book.lookup(ns.LINK, "192.168.0.101", ns.T0.timestamp()) is None
    await kit.dhcp_ack("00:11:22:33:44:01", A, "192.168.0.101", msg_type=5)
    assert kit.pipeline._mdns.book.lookup(ns.LINK, "192.168.0.101", ns.T0.timestamp()) == A


async def test_gateway_arp_never_binds(kit, ns):
    gw = "00:11:22:33:44:01"
    kit.pipeline._gateway_macs.add(gw)
    await kit.arp(gw, "192.168.0.1")
    assert kit.pipeline._mdns.book.lookup(ns.LINK, "192.168.0.1", ns.T0.timestamp()) is None


async def _arp_history(store, rows):
    conn = store.connection
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS arp_history (mac TEXT, ip TEXT, interface TEXT,"
        " first_seen TEXT, last_seen TEXT, packet_count INTEGER DEFAULT 1,"
        " is_gratuitous INTEGER DEFAULT 0, PRIMARY KEY (mac, ip, interface))")
    for mac, ip, iface, last in rows:
        await conn.execute("INSERT INTO arp_history (mac, ip, interface, first_seen, last_seen)"
                           " VALUES (?, ?, ?, ?, ?)", (mac, ip, iface, last, last))
    await conn.commit()


async def test_arp_history_fallback_single_recent_row(kit):
    now = datetime.now(timezone.utc)
    await _arp_history(kit.store, [(A, "10.0.0.5", "eth0", (now - timedelta(minutes=5)).isoformat())])
    attr = MdnsAttributor(kit.store)
    assert await attr._arp_history_owner("eth0", "10.0.0.5") == A
    assert await attr._arp_history_owner("eth1", "10.0.0.5") is None


async def test_arp_history_fallback_rejects_two_macs_and_stale_rows(kit):
    now = datetime.now(timezone.utc)
    await _arp_history(kit.store, [
        (A, "10.0.0.6", "eth0", (now - timedelta(minutes=5)).isoformat()),
        (B, "10.0.0.6", "eth0", (now - timedelta(minutes=6)).isoformat()),
        (A, "10.0.0.7", "eth0", (now - timedelta(minutes=45)).isoformat()),
    ])
    attr = MdnsAttributor(kit.store)
    assert await attr._arp_history_owner("eth0", "10.0.0.6") is None
    assert await attr._arp_history_owner("eth0", "10.0.0.7") is None


async def test_arp_history_cutoff_is_correct_across_a_utc_day_boundary(kit, monkeypatch):
    """Stored values are ISO with 'T' and '+00:00'. A row from 23:50 the
    previous day is 20 minutes old at 00:10 and must still count."""
    import leetha.mdns.attributor as mod
    fake_now = datetime(2026, 12, 19, 0, 10, tzinfo=timezone.utc)

    class _DT(datetime):
        @classmethod
        def now(cls, tz=None):
            return fake_now

    monkeypatch.setattr(mod, "datetime", _DT)
    await _arp_history(kit.store, [(A, "10.0.0.8", "eth0",
                                    datetime(2026, 12, 18, 23, 50, tzinfo=timezone.utc).isoformat()),
                                   (B, "10.0.0.9", "eth0",
                                    datetime(2026, 12, 18, 23, 30, tzinfo=timezone.utc).isoformat())])
    attr = MdnsAttributor(kit.store)
    assert await attr._arp_history_owner("eth0", "10.0.0.8") == A
    assert await attr._arp_history_owner("eth0", "10.0.0.9") is None   # 40 min old


async def test_arp_history_negative_cache(kit):
    attr = MdnsAttributor(kit.store)
    assert await attr._arp_history_owner("eth0", "10.0.0.20") is None   # table missing
    now = datetime.now(timezone.utc)
    await _arp_history(kit.store, [(A, "10.0.0.20", "eth0", now.isoformat())])
    assert await attr._arp_history_owner("eth0", "10.0.0.20") is None   # cached negative
