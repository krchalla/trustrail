"""Evidence pack: summary metrics, CSV exports and a PDF, generated from system records."""
from __future__ import annotations

import csv
import io
import json
import statistics
from collections import Counter
from datetime import datetime

from . import audit, detectors, store, workflow

DISCLAIMER = ("This pack is generated from system records to support the institution's own fraud-monitoring "
              "program and its periodic review. It does not by itself establish compliance with the Nacha "
              "Operating Rules. In this demo, all data is synthetic.")

ANNUAL_REVIEW_CHECKLIST = [
    "Reviewed the monitoring process and the detectors in use against current fraud patterns "
    "(business email compromise, vendor and payroll impersonation, mule accounts).",
    "Reviewed thresholds and the policy change history; the reasons for each change are documented.",
    "Reviewed alert volumes, outcomes and the share of alerts resolved as legitimate; thresholds adjusted if needed.",
    "Confirmed callbacks use contact details already on file, never details supplied in the request or file.",
    "Reviewed escalation, return and fund-recovery procedures with ACH operations staff.",
    "Confirmed relevant staff training is current.",
    "Reviewed third-party and vendor arrangements that touch ACH origination or receipt.",
    "Recorded the outcome of this review and any follow-up actions.",
]


def summary(conn, tenant: str = store.DEFAULT_TENANT) -> dict:
    one = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
    alerts = conn.execute(
        "SELECT a.*, b.company_name FROM alerts a JOIN batches b ON b.id=a.batch_id WHERE a.tenant=?",
        (tenant,)).fetchall()
    by_sev = Counter(a["severity"] for a in alerts)
    by_status = Counter(a["status"] for a in alerts)
    resolved = [a for a in alerts if a["status"] != "open"]
    legit = [a for a in resolved if a["status"] in workflow.LEGIT]
    mins = []
    for a in resolved:
        try:
            dt = datetime.fromisoformat(a["disposed_ts"]) - datetime.fromisoformat(a["created_ts"])
            mins.append(dt.total_seconds() / 60)
        except (TypeError, ValueError):
            pass
    fired = Counter()
    for a in alerts:
        for code in {s["code"] for s in json.loads(a["signals"])}:
            fired[code] += 1
    version, config = store.get_policy(conn, tenant)
    return {
        "generated": store.now(),
        "tenant": store.tenant_name(conn, tenant),
        "files": one("SELECT COUNT(*) FROM files WHERE tenant=? AND mode='review'", tenant),
        "batches": one("SELECT COUNT(*) FROM batches WHERE tenant=? AND status!='baseline'", tenant),
        "entries": one("SELECT COALESCE(SUM(entry_count),0) FROM batches WHERE tenant=? AND status!='baseline'", tenant),
        "baseline_batches": one("SELECT COUNT(*) FROM batches WHERE tenant=? AND status='baseline'", tenant),
        "alerts_total": len(alerts),
        "by_severity": dict(by_sev),
        "by_status": dict(by_status),
        "open": by_status.get("open", 0),
        "resolved": len(resolved),
        "legit_pct": round(100 * len(legit) / len(resolved)) if resolved else None,
        "median_minutes": round(statistics.median(mins), 1) if mins else None,
        "detectors": [{"code": d.code, "name": d.name, "description": d.description, "fired": fired.get(d.code, 0)}
                      for d in detectors.DETECTORS],
        "policy_version": version,
        "policy": config,
        "policy_history": [dict(r) for r in conn.execute(
            "SELECT version, created_ts, created_by, note FROM policies WHERE tenant=? ORDER BY version DESC", (tenant,))],
        "audit": audit.verify(conn),
        "checklist": ANNUAL_REVIEW_CHECKLIST,
        "disclaimer": DISCLAIMER,
    }


ALERT_FIELDS = ["alert_id", "raised", "originator", "batch_id", "effective_date", "payee", "payee_id",
                "amount", "severity", "score", "detectors", "reasons", "status", "decided_by",
                "verified_with", "decision_note", "decided"]


def alert_rows(conn, tenant: str = store.DEFAULT_TENANT) -> list[dict]:
    rows = conn.execute(
        "SELECT a.*, b.company_name, b.effective_date, e.name AS ename, e.individual_id, e.amount_cents "
        "FROM alerts a JOIN batches b ON b.id=a.batch_id LEFT JOIN entries e ON e.id=a.entry_id "
        "WHERE a.tenant=? ORDER BY a.id", (tenant,)).fetchall()
    out = []
    for r in rows:
        sigs = json.loads(r["signals"])
        out.append({
            "alert_id": r["id"], "raised": r["created_ts"], "originator": r["company_name"],
            "batch_id": r["batch_id"], "effective_date": r["effective_date"],
            "payee": r["ename"] or "(batch-level)", "payee_id": r["individual_id"] or "",
            "amount": f"{r['amount_cents'] / 100:.2f}" if r["amount_cents"] is not None else "",
            "severity": r["severity"], "score": r["score"],
            "detectors": ";".join(s["code"] for s in sigs),
            "reasons": " | ".join(s["reason"] for s in sigs),
            "status": r["status"], "decided_by": r["disposed_by"] or "", "verified_with": r["verified_with"] or "",
            "decision_note": r["disposed_note"] or "", "decided": r["disposed_ts"] or "",
        })
    return out


def to_csv(rows: list[dict], fields: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def audit_rows(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id")]


AUDIT_FIELDS = ["id", "ts", "tenant", "actor", "action", "object_type", "object_id", "detail", "prev_hash", "hash"]


def render_pdf(s: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=8.5, leading=11)

    def table(data, widths=None):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 8.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8ECF1")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B8C0CC")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=0.8 * inch, rightMargin=0.8 * inch,
                            topMargin=0.8 * inch, bottomMargin=0.8 * inch, title="Monitoring evidence pack")
    story = [Paragraph("ACH fraud monitoring: evidence pack", styles["Title"]),
             Paragraph(f"{s['tenant']} &middot; generated {s['generated']} UTC", styles["Normal"]),
             Spacer(1, 6), Paragraph(s["disclaimer"], small), Spacer(1, 10),
             Paragraph("Activity summary", styles["Heading2"])]
    story.append(table([
        ["Files scanned", s["files"]], ["Batches scanned", s["batches"]], ["Entries scanned", s["entries"]],
        ["Alerts raised", s["alerts_total"]], ["Alerts open", s["open"]], ["Alerts resolved", s["resolved"]],
        ["Resolved as legitimate", f"{s['legit_pct']}%" if s["legit_pct"] is not None else "n/a"],
        ["Median time to decision (minutes)", s["median_minutes"] if s["median_minutes"] is not None else "n/a"],
    ], [3.2 * inch, 1.5 * inch]))
    story += [Spacer(1, 10), Paragraph("Detectors in use", styles["Heading2"])]
    story.append(table([["Code", "Detector", "What it looks for", "Alerts"]] + [
        [d["code"], Paragraph(d["name"], small), Paragraph(d["description"], small), d["fired"]]
        for d in s["detectors"]], [0.5 * inch, 1.5 * inch, 3.9 * inch, 0.6 * inch]))
    story += [Spacer(1, 10), Paragraph(f"Active policy (version {s['policy_version']})", styles["Heading2"])]
    story.append(table([["Setting", "Value"]] + [[k, v] for k, v in s["policy"].items()], [3.2 * inch, 1.5 * inch]))
    story += [Spacer(1, 10), Paragraph("Policy change history", styles["Heading2"])]
    story.append(table([["Version", "When (UTC)", "By", "Note"]] + [
        [h["version"], h["created_ts"], h["created_by"], Paragraph(h["note"] or "", small)]
        for h in s["policy_history"]], [0.6 * inch, 1.6 * inch, 1.2 * inch, 3.1 * inch]))
    a = s["audit"]
    verdict = f"verified: {a['count']} records, no breaks" if a["ok"] else f"BROKEN at record {a['broken_at']}"
    story += [Spacer(1, 10), Paragraph("Audit log integrity", styles["Heading2"]),
              Paragraph(f"Hash chain {verdict}.", styles["Normal"]),
              Spacer(1, 10), Paragraph("Annual review checklist (to be completed by the institution)", styles["Heading2"])]
    for item in s["checklist"]:
        story.append(Paragraph("&#9744; " + item, small))
    story += [Spacer(1, 14), Paragraph("Reviewed by: ______________________   Title: ______________   "
                                       "Date: ____________", styles["Normal"])]
    doc.build(story)
    return buf.getvalue()
