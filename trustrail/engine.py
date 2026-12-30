"""Scan a parsed file: run detectors, group signals into alerts, persist everything."""
from __future__ import annotations

import hashlib
import json

from . import audit, detectors, store
from .nacha import ParsedFile, payee_key

SEVERITY_RANK = {"clear": 0, "review": 1, "callback_required": 2}


def _make_alert(entry_idx, sigs, policy):
    score = min(100, sum(s.weight for s in sigs))
    if score < policy["score_review"]:
        return None
    severity = "callback_required" if score >= policy["score_callback"] else "review"
    ordered = sorted(sigs, key=lambda s: -s.weight)
    return {"entry_idx": entry_idx, "score": score, "severity": severity,
            "signals": [{"code": s.code, "detector": s.detector, "weight": s.weight, "reason": s.reason}
                        for s in ordered]}


def group_signals(signals, policy) -> list[dict]:
    by_entry: dict[int, list] = {}
    batch_level = []
    for s in signals:
        if s.entry_idx is None:
            batch_level.append(s)
        else:
            by_entry.setdefault(s.entry_idx, []).append(s)
    alerts = []
    for idx, sigs in by_entry.items():
        if all(s.supporting for s in sigs):
            continue
        a = _make_alert(idx, sigs, policy)
        if a:
            alerts.append(a)
    if batch_level:
        a = _make_alert(None, batch_level, policy)
        if a:
            alerts.append(a)
    alerts.sort(key=lambda a: -a["score"])
    return alerts


def scan(conn, parsed: ParsedFile, *, raw_text: str, tenant: str = store.DEFAULT_TENANT,
         mode: str = "review", actor: str = "system") -> dict:
    """mode='history' loads trusted baseline data without alerting; mode='review' scores the file."""
    _, policy = store.get_policy(conn, tenant)
    hist = store.History(conn, tenant)
    sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    dup = hist.file_seen(sha) if mode == "review" else None
    ts = store.now()
    file_date = parsed.created.date().isoformat() if parsed.created else ""
    file_id = conn.execute(
        "INSERT INTO files(tenant, filename, sha256, uploaded_ts, mode, file_created, warnings) "
        "VALUES (?,?,?,?,?,?,?)",
        (tenant, parsed.filename, sha, ts, mode, file_date, json.dumps(parsed.warnings))).lastrowid

    file_accounts: dict = {}
    for b in parsed.batches:
        for e in b.entries:
            if e.is_credit:
                file_accounts.setdefault((e.rtn, e.account), {})[payee_key(b, e)] = e.name

    summaries = []
    for b in parsed.batches:
        alerts = []
        if mode == "review":
            ctx = detectors.Context(parsed, b, hist, policy, file_accounts, duplicate_of=dup)
            signals = []
            for d in detectors.DETECTORS:
                signals.extend(d.run(ctx))
            alerts = group_signals(signals, policy)
        severity = max((a["severity"] for a in alerts), key=SEVERITY_RANK.get, default="clear")
        status = "baseline" if mode == "history" else ("pending_review" if alerts else "clear")
        batch_id = conn.execute(
            "INSERT INTO batches(tenant, file_id, company_id, company_name, sec, description, effective_date, "
            "file_date, batch_number, entry_count, total_credit, total_debit, score, severity, status, uploaded_ts) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (tenant, file_id, b.company_id, b.company_name, b.sec, b.description,
             b.effective_date.isoformat() if b.effective_date else "", file_date, b.batch_number,
             len(b.entries), b.total_credit, b.total_debit, max((a["score"] for a in alerts), default=0),
             severity, status, ts)).lastrowid
        entry_ids = {}
        for e in b.entries:
            entry_ids[e.idx] = conn.execute(
                "INSERT INTO entries(tenant, batch_id, idx, payee_key, name, individual_id, txn_code, rtn, "
                "account, amount_cents, trace, trusted) VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",
                (tenant, batch_id, e.idx, payee_key(b, e), e.name, e.individual_id, e.txn_code, e.rtn,
                 e.account, e.amount_cents, e.trace)).lastrowid
        has_batch_level = any(a["entry_idx"] is None for a in alerts)
        if has_batch_level:
            conn.execute("UPDATE entries SET trusted=0 WHERE batch_id=?", (batch_id,))
        for a in alerts:
            entry_id = entry_ids.get(a["entry_idx"]) if a["entry_idx"] is not None else None
            if entry_id:
                conn.execute("UPDATE entries SET trusted=0 WHERE id=?", (entry_id,))
            alert_id = conn.execute(
                "INSERT INTO alerts(tenant, batch_id, entry_id, score, severity, signals, status, created_ts) "
                "VALUES (?,?,?,?,?,?,'open',?)",
                (tenant, batch_id, entry_id, a["score"], a["severity"], json.dumps(a["signals"]), ts)).lastrowid
            a["id"] = alert_id
            audit.log(conn, tenant, actor, "alert_raised", "alert", alert_id,
                      {"batch_id": batch_id, "severity": a["severity"], "score": a["score"],
                       "codes": [s["code"] for s in a["signals"]]})
        summaries.append({"batch_id": batch_id, "company": b.company_name, "entries": len(b.entries),
                          "severity": severity, "status": status, "alerts": len(alerts)})
    if mode == "review":
        audit.log(conn, tenant, actor, "file_scanned", "file", file_id,
                  {"filename": parsed.filename, "sha256": sha, "batches": len(parsed.batches),
                   "entries": parsed.entry_count, "warnings": len(parsed.warnings)})
    conn.commit()
    return {"file_id": file_id, "batches": summaries, "warnings": parsed.warnings,
            "alerts": sum(s["alerts"] for s in summaries)}
