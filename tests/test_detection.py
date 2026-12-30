import json

import pytest

from trustrail import engine, nacha, workflow


def run(conn, sc):
    res = engine.scan(conn, nacha.parse_file(sc.text, sc.name), raw_text=sc.text, mode="review", actor="test")
    ids = [b["batch_id"] for b in res["batches"]]
    rows = conn.execute(
        f"SELECT a.id, a.severity, a.score, a.signals, e.individual_id FROM alerts a LEFT JOIN entries e "
        f"ON e.id=a.entry_id WHERE a.batch_id IN ({','.join('?' * len(ids))})", ids).fetchall()
    out = [dict(r, codes=[s["code"] for s in json.loads(r["signals"])]) for r in rows]
    return res, out


def test_clean_payroll_with_new_hire_has_no_alerts(conn, scenario):
    res, alerts = run(conn, scenario["clean_payroll"])
    assert alerts == [] and res["batches"][0]["status"] == "clear"


def test_payroll_diversion_flags_every_victim(conn, scenario):
    sc = scenario["payroll_diversion"]
    _, alerts = run(conn, sc)
    by_id = {a["individual_id"]: a for a in alerts}
    assert set(by_id) == set(sc.expected["attack_ids"])
    for a in by_id.values():
        assert a["severity"] == "callback_required"
        assert {"D1", "D2", "D4"} <= set(a["codes"])


def test_vendor_bec_caught_even_though_amount_is_normal(conn, scenario):
    _, alerts = run(conn, scenario["vendor_bec"])
    assert len(alerts) == 1 and alerts[0]["individual_id"] == "V102"
    assert alerts[0]["severity"] == "callback_required" and alerts[0]["codes"] == ["D1"]
    assert "dollar-threshold" in json.loads(alerts[0]["signals"])[0]["reason"]


def test_compromised_originator_is_flagged_at_batch_level(conn, scenario):
    _, alerts = run(conn, scenario["compromised_originator"])
    batch_level = [a for a in alerts if a["individual_id"] is None]
    assert len(batch_level) == 1 and batch_level[0]["severity"] == "callback_required"
    assert {"D3", "D5"} <= set(batch_level[0]["codes"])
    assert sum(1 for a in alerts if "D4" in a["codes"]) == 5  # five payees share one account


def test_callback_verification_makes_new_account_trusted(conn, scenario):
    res, alerts = run(conn, scenario["legit_bank_switch"])
    assert len(alerts) == 1
    bid, aid = res["batches"][0]["batch_id"], alerts[0]["id"]
    trusted = lambda: conn.execute("SELECT trusted FROM entries WHERE individual_id='G1001' AND batch_id=?",  # noqa: E731
                                   (bid,)).fetchone()[0]
    assert trusted() == 0
    workflow.disposition(conn, aid, "callback_verified", "analyst", verified_with="Employee, number on file")
    assert trusted() == 1
    assert conn.execute("SELECT status FROM batches WHERE id=?", (bid,)).fetchone()[0] == "approved"


def test_suspected_fraud_holds_batch_and_keeps_entry_out_of_history(conn, scenario):
    res, alerts = run(conn, scenario["vendor_bec"])
    bid = res["batches"][0]["batch_id"]
    workflow.disposition(conn, alerts[0]["id"], "suspected_fraud", "analyst", note="Vendor denies sending new details")
    assert conn.execute("SELECT status FROM batches WHERE id=?", (bid,)).fetchone()[0] == "held"
    assert conn.execute("SELECT trusted FROM entries WHERE individual_id='V102' AND batch_id=?", (bid,)).fetchone()[0] == 0


def test_dispositions_are_validated(conn, scenario):
    _, alerts = run(conn, scenario["vendor_bec"])
    aid = alerts[0]["id"]
    with pytest.raises(ValueError):
        workflow.disposition(conn, aid, "callback_verified", "analyst")  # nobody was called
    with pytest.raises(ValueError):
        workflow.disposition(conn, aid, "suspected_fraud", "analyst")  # no note
    workflow.disposition(conn, aid, "cleared", "analyst")
    with pytest.raises(ValueError):
        workflow.disposition(conn, aid, "cleared", "analyst")  # already decided


def test_same_file_twice_raises_duplicate_alert(conn, scenario):
    sc = scenario["clean_payroll"]
    run(conn, sc)
    _, alerts = run(conn, sc)
    assert alerts and all("D0" in a["codes"] for a in alerts)


def test_tampered_control_totals_raise_integrity_alert(conn, scenario):
    sc = scenario["clean_payroll"]
    lines = sc.text.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith("8"))
    lines[i] = lines[i][:32] + "000000000001" + lines[i][44:]
    tampered = "\n".join(lines) + "\n"
    res = engine.scan(conn, nacha.parse_file(tampered, "tampered.ach"), raw_text=tampered, mode="review")
    assert res["alerts"] == 1
    assert "D0" in conn.execute("SELECT signals FROM alerts ORDER BY id DESC LIMIT 1").fetchone()[0]
