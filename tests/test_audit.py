import sqlite3

import pytest

from trustrail import audit, store


def test_chain_verifies_and_records_policy_changes(conn):
    assert audit.verify(conn)["ok"]
    v, cfg = store.get_policy(conn)
    store.set_policy(conn, store.DEFAULT_TENANT, {**cfg, "amount_tolerance_pct": 10}, "admin", "Loosen for test")
    conn.commit()
    res = audit.verify(conn)
    assert res["ok"] and res["count"] > 1
    last = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert last["action"] == "policy_changed" and "amount_tolerance_pct" in last["detail"]


def test_audit_rows_cannot_be_edited_or_deleted(conn):
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit SET actor='someone else' WHERE id=1")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit WHERE id=1")


def test_tampering_below_the_triggers_is_detected(conn):
    conn.execute("DROP TRIGGER audit_no_update")  # an attacker with raw database access
    conn.execute("UPDATE audit SET actor='someone else' WHERE id=2")
    res = audit.verify(conn)
    assert not res["ok"] and res["broken_at"] == 2
