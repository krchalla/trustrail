"""Alert dispositions (callback verification and decisions) and batch status."""
from __future__ import annotations

from . import audit, store

DISPOSITIONS = {
    "callback_verified": "Callback verified: payment is legitimate",
    "cleared": "Cleared: no action needed",
    "suspected_fraud": "Suspected fraud: hold",
    "escalated": "Escalated for further review",
}
LEGIT = {"callback_verified", "cleared"}


def disposition(conn, alert_id: int, choice: str, by: str, note: str = "", verified_with: str = "",
                tenant: str = store.DEFAULT_TENANT) -> None:
    if choice not in DISPOSITIONS:
        raise ValueError("Unknown disposition")
    by, note, verified_with = by.strip(), note.strip(), verified_with.strip()
    if not by:
        raise ValueError("Enter who is recording this decision")
    if choice == "callback_verified" and not verified_with:
        raise ValueError("Record who you spoke with, using a phone number already on file")
    if choice in ("suspected_fraud", "escalated") and not note:
        raise ValueError("A note is required for this decision")
    alert = conn.execute("SELECT * FROM alerts WHERE id=? AND tenant=?", (alert_id, tenant)).fetchone()
    if not alert:
        raise ValueError("Alert not found")
    if alert["status"] != "open":
        raise ValueError("This alert already has a decision")
    conn.execute(
        "UPDATE alerts SET status=?, disposition=?, disposed_by=?, verified_with=?, disposed_note=?, "
        "disposed_ts=? WHERE id=?", (choice, choice, by, verified_with, note, store.now(), alert_id))
    audit.log(conn, tenant, by, "alert_disposition", "alert", alert_id,
              {"batch_id": alert["batch_id"], "disposition": choice, "verified_with": verified_with, "note": note})
    recompute_batch(conn, alert["batch_id"])
    conn.commit()


def recompute_batch(conn, batch_id: int) -> str:
    alerts = conn.execute("SELECT * FROM alerts WHERE batch_id=?", (batch_id,)).fetchall()
    if not alerts:
        return "clear"
    statuses = [a["status"] for a in alerts]
    if "suspected_fraud" in statuses:
        status = "held"
    elif "open" in statuses:
        status = "pending_review"
    elif "escalated" in statuses:
        status = "escalated"
    else:
        status = "approved"
    conn.execute("UPDATE batches SET status=? WHERE id=?", (status, batch_id))
    # Trust: entries become part of history only once every alert touching them is resolved as legitimate.
    batch_ok = all(a["status"] in LEGIT for a in alerts if a["entry_id"] is None)
    conn.execute("UPDATE entries SET trusted=? WHERE batch_id=?", (1 if batch_ok else 0, batch_id))
    if batch_ok:
        for a in alerts:
            if a["entry_id"] is not None and a["status"] not in LEGIT:
                conn.execute("UPDATE entries SET trusted=0 WHERE id=?", (a["entry_id"],))
    return status
