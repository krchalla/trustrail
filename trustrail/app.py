"""Flask web UI."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request, url_for)

from . import audit, demo, detectors, engine, nacha, reports, store, workflow, auth

LABELS = {
    "callback_required": "Callback required", "review": "Review", "clear": "Clear",
    "baseline": "Baseline", "pending_review": "Pending review", "approved": "Approved", "held": "Held",
    "escalated": "Escalated", "open": "Open", "callback_verified": "Callback verified", "cleared": "Cleared",
    "suspected_fraud": "Suspected fraud",
}


def create_app(db_path: str | None = None, data_dir: str | None = None) -> Flask:
    app = Flask(__name__)
   # app.secret_key = os.environ.get("TRUSTRAIL_SECRET", "demo-only-not-a-secret")
    app.secret_key = os.environ.get("TRUSTRAIL_SECRET") or secrets.token_hex(32)
    app.config["DB"] = db_path or os.environ.get("TRUSTRAIL_DB", "trustrail.db")
    app.config["DATA"] = data_dir or os.environ.get("TRUSTRAIL_DATA", "demo_data")
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

    auth.init_auth(app)

    if not os.path.exists(app.config["DB"]):
        demo.init_demo(app.config["DB"], app.config["DATA"])

    def db():
        if "db" not in g:
            g.db = store.connect(app.config["DB"])
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.template_filter("money")
    def money_f(cents):
        return detectors.money(cents or 0)

    @app.template_filter("mask")
    def mask_f(a):
        return detectors.mask(a or "")

    @app.template_filter("label")
    def label_f(v):
        return LABELS.get(v, v)

    @app.template_filter("when")
    def when_f(ts):
        return (ts or "").replace("T", " ").replace("+00:00", " UTC")

    @app.context_processor
    def inject():
        c = db()
        return {"tenant_name": store.tenant_name(c),
                "open_alerts": c.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0],
                "dispositions": workflow.DISPOSITIONS}

    def scenarios():
        p = Path(app.config["DATA"]) / "scenarios.json"
        return json.loads(p.read_text()) if p.exists() else []

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def dashboard():
        c = db()
        rs = reports.summary(c)
        batches = c.execute("SELECT * FROM batches WHERE status!='baseline' ORDER BY id DESC LIMIT 25").fetchall()
        held = c.execute("SELECT COUNT(*) FROM batches WHERE status='held'").fetchone()[0]
        return render_template("dashboard.html", s=rs, batches=batches, held=held, scenarios=scenarios())

    @app.post("/upload")
    def upload():
        f = request.files.get("file")
        if not f or not f.filename:
            flash("Choose a NACHA file first.")
            return redirect(url_for("dashboard"))
        text = f.read().decode("utf-8", errors="replace")
        return _scan(text, os.path.basename(f.filename))

    @app.post("/demo/scenario/<key>")
    def run_scenario(key):
        item = next((s for s in scenarios() if s["key"] == key), None)
        if not item:
            abort(404)
        text = (Path(app.config["DATA"]) / "scenarios" / item["file"]).read_text()
        return _scan(text, item["file"])

    def _scan(text: str, filename: str):
        parsed = nacha.parse_file(text, filename)
        if not parsed.batches:
            flash("No NACHA batches found in that file: " + "; ".join(parsed.warnings[:3]))
            return redirect(url_for("dashboard"))
        res = engine.scan(db(), parsed, raw_text=text, mode="review", actor="analyst")
        n = res["alerts"]
        flash(f"Scanned {filename}: {len(res['batches'])} batch(es), {n} alert(s)."
              + (f" {len(res['warnings'])} file warning(s)." if res["warnings"] else ""))
        return redirect(url_for("batch", batch_id=res["batches"][0]["batch_id"]))

    @app.get("/batch/<int:batch_id>")
    def batch(batch_id):
        c = db()
        b = c.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
        if not b:
            abort(404)
        f = c.execute("SELECT * FROM files WHERE id=?", (b["file_id"],)).fetchone()
        entries = c.execute(
            "SELECT e.*, a.id AS alert_id, a.severity AS alert_severity FROM entries e "
            "LEFT JOIN alerts a ON a.entry_id=e.id WHERE e.batch_id=? ORDER BY e.idx", (batch_id,)).fetchall()
        alerts = []
        for a in c.execute("SELECT * FROM alerts WHERE batch_id=? ORDER BY score DESC, id", (batch_id,)):
            d = dict(a)
            d["signals"] = json.loads(a["signals"])
            d["entry"] = c.execute("SELECT * FROM entries WHERE id=?", (a["entry_id"],)).fetchone() if a["entry_id"] else None
            alerts.append(d)
        return render_template("batch.html", b=b, f=f, entries=entries, alerts=alerts,
                               warnings=json.loads(f["warnings"] or "[]"))

    @app.post("/alert/<int:alert_id>/disposition")
    def alert_disposition(alert_id):
        c = db()
        a = c.execute("SELECT batch_id FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not a:
            abort(404)
        try:
            workflow.disposition(c, alert_id, request.form.get("disposition", ""), request.form.get("by", ""),
                                 request.form.get("note", ""), request.form.get("verified_with", ""))
            flash("Decision recorded and added to the audit log.")
        except ValueError as e:
            flash(str(e))
        return redirect(url_for("batch", batch_id=a["batch_id"]) + f"#alert-{alert_id}")

    @app.get("/alerts")
    def alerts():
        show = request.args.get("show", "open")
        where = "WHERE a.status='open'" if show == "open" else ""
        rows = db().execute(
            "SELECT a.*, b.company_name, b.effective_date, e.name AS ename, e.amount_cents FROM alerts a "
            "JOIN batches b ON b.id=a.batch_id LEFT JOIN entries e ON e.id=a.entry_id "
            f"{where} ORDER BY (a.status='open') DESC, a.score DESC, a.id DESC").fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["codes"] = [s["code"] for s in json.loads(r["signals"])]
            items.append(d)
        return render_template("alerts.html", items=items, show=show)

    @app.route("/policy", methods=["GET", "POST"])
    def policy():
        c = db()
        version, config = store.get_policy(c)
        if request.method == "POST":
            new, errors = dict(config), []
            for key, label, typ, _ in store.POLICY_FIELDS:
                try:
                    new[key] = typ(request.form[key])
                    if new[key] < 0:
                        raise ValueError
                except (KeyError, ValueError):
                    errors.append(f"'{label}' needs a non-negative number.")
            if new["score_review"] >= new["score_callback"]:
                errors.append("The review score must be lower than the callback score.")
            if not request.form.get("by", "").strip() or not request.form.get("note", "").strip():
                errors.append("Enter who is changing the policy and why; both go in the audit log.")
            if errors:
                for e in errors:
                    flash(e)
            elif new == config:
                flash("No changes to save.")
            else:
                v = store.set_policy(c, store.DEFAULT_TENANT, new, request.form["by"].strip(),
                                     request.form["note"].strip())
                c.commit()
                flash(f"Policy version {v} saved. It applies to files scanned from now on.")
                return redirect(url_for("policy"))
            version, config = store.get_policy(c)
        history = c.execute("SELECT * FROM policies ORDER BY version DESC").fetchall()
        return render_template("policy.html", version=version, config=config, fields=store.POLICY_FIELDS,
                               history=history, detectors=detectors.DETECTORS)

    @app.get("/audit")
    def audit_log():
        c = db()
        rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
        return render_template("audit.html", rows=rows, check=audit.verify(c))

    @app.get("/report")
    def report():
        return render_template("report.html", s=reports.summary(db()))

    @app.get("/report.pdf")
    def report_pdf():
        pdf = reports.render_pdf(reports.summary(db()))
        return Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": "attachment; filename=evidence-pack.pdf"})

    def _csv(text: str, name: str):
        return Response(text, mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})

    @app.get("/export/alerts.csv")
    def export_alerts():
        return _csv(reports.to_csv(reports.alert_rows(db()), reports.ALERT_FIELDS), "alerts.csv")

    @app.get("/export/audit.csv")
    def export_audit():
        return _csv(reports.to_csv(reports.audit_rows(db()), reports.AUDIT_FIELDS), "audit-log.csv")

    @app.post("/demo/reset")
    def reset():
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()
        demo.init_demo(app.config["DB"], app.config["DATA"])
        flash("Demo reset: baseline history reloaded and all alerts, decisions and the audit log cleared.")
        return redirect(url_for("dashboard"))

    return app
