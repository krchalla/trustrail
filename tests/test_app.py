import shutil

import pytest

from trustrail.app import create_app


@pytest.fixture()
def client(env, tmp_path):
    db = tmp_path / "app.db"
    shutil.copy(env["db"], db)
    app = create_app(str(db), env["data"])
    app.config["TESTING"] = True
    #return app.test_client()
    c = app.test_client()
    with c.session_transaction() as s:
        s["user"] = "tester"
    return c

def test_login_required(client):
    with client.session_transaction() as s:
        s.clear()
    r = client.get("/alerts")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert client.get("/login").status_code == 200
    
def test_pages_render(client):
    for url in ("/", "/alerts", "/policy", "/audit", "/report"):
        assert client.get(url).status_code == 200, url


def test_scenario_to_decision_flow(client):
    r = client.post("/demo/scenario/vendor_bec")
    assert r.status_code == 302
    page = client.get(r.headers["Location"]).get_data(as_text=True)
    assert "Callback required" in page and "SUMMIT OFFICE SUPPLY" in page and "dollar-threshold" in page
    alert_id = int(page.split('id="alert-')[1].split('"')[0])

    # incomplete decision is rejected with a message, nothing recorded
    client.post(f"/alert/{alert_id}/disposition", data={"disposition": "callback_verified", "by": "A"})
    queue = client.get("/alerts").get_data(as_text=True)
    assert "Record who you spoke with" in queue and "Callback required" in queue

    client.post(f"/alert/{alert_id}/disposition",
                data={"disposition": "callback_verified", "by": "A", "verified_with": "Vendor AP contact, number on file"})
    assert "Chain verified" in client.get("/audit").get_data(as_text=True)
    assert "No open alerts" in client.get("/alerts").get_data(as_text=True)


def test_exports_and_pdf(client):
    client.post("/demo/scenario/payroll_diversion")
    csv = client.get("/export/alerts.csv")
    assert csv.status_code == 200 and "alert_id" in csv.get_data(as_text=True)
    assert client.get("/export/audit.csv").status_code == 200
    pdf = client.get("/report.pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")


def test_policy_change_requires_reason_and_creates_version(client):
    form = dict(min_history=3, amount_tolerance_pct=8, payroll_short_lead_days=1, cadence_tolerance_days=3,
                min_batches_for_baseline=3, spike_ratio_review=2, spike_ratio_high=3, name_drift_threshold=0.6,
                score_review=25, score_callback=60)
    client.post("/policy", data={**form, "by": "Admin", "note": ""})
    assert "version 1" in client.get("/policy").get_data(as_text=True)
    client.post("/policy", data={**form, "by": "Admin", "note": "Annual tuning"})
    assert "version 2" in client.get("/policy").get_data(as_text=True)


def test_upload_rejects_non_nacha(client):
    import io
    r = client.post("/upload", data={"file": (io.BytesIO(b"hello"), "x.txt")}, content_type="multipart/form-data",
                    follow_redirects=True)
    assert "No NACHA batches found" in r.get_data(as_text=True)
