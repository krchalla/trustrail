"""SQLite persistence: schema, versioned policy, and history queries used by detectors.

Demo note: account numbers are stored in clear text because the data is synthetic.
A production build should encrypt or tokenize them.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from . import audit

DEFAULT_TENANT = "demo"
TENANT_NAME = "Maple Valley Credit Union (demo)"

DEFAULT_POLICY = {
    "min_history": 3,
    "amount_tolerance_pct": 5,
    "payroll_short_lead_days": 1,
    "cadence_tolerance_days": 3,
    "min_batches_for_baseline": 3,
    "spike_ratio_review": 2.0,
    "spike_ratio_high": 3.0,
    "name_drift_threshold": 0.6,
    "score_review": 25,
    "score_callback": 60,
}

# key, label, type, help
POLICY_FIELDS = [
    ("min_history", "Minimum prior payments to treat a payee as recurring", int,
     "A payee needs at least this many trusted prior entries before an account change is flagged."),
    ("amount_tolerance_pct", "'Same amount' tolerance (%)", float,
     "An account change at an amount within this percentage of the usual amount scores highest."),
    ("payroll_short_lead_days", "Short-notice payroll window (days)", int,
     "Payroll account changes submitted this close to pay date get extra weight."),
    ("cadence_tolerance_days", "Cadence tolerance (days)", int,
     "How far a batch can drift from the originator's usual schedule before it is flagged."),
    ("min_batches_for_baseline", "Minimum prior batches for timing and volume baselines", int,
     "Originators with fewer prior batches are not scored on timing or volume."),
    ("spike_ratio_review", "Volume spike: review at (x median)", float, "Batch total or entry count vs median."),
    ("spike_ratio_high", "Volume spike: high at (x median)", float, "Batch total or entry count vs median."),
    ("name_drift_threshold", "Name similarity floor (0 to 1)", float,
     "Supporting signal only; never raises an alert by itself."),
    ("score_review", "Score that creates a review alert", int, "Alerts below this score are not raised."),
    ("score_callback", "Score that requires a callback", int, "At or above this score a callback is required."),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS policies(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, version INTEGER, config TEXT,
  created_ts TEXT, created_by TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, filename TEXT, sha256 TEXT,
  uploaded_ts TEXT, mode TEXT, file_created TEXT, warnings TEXT);
CREATE TABLE IF NOT EXISTS batches(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, file_id INTEGER, company_id TEXT,
  company_name TEXT, sec TEXT, description TEXT, effective_date TEXT, file_date TEXT,
  batch_number TEXT, entry_count INTEGER, total_credit INTEGER, total_debit INTEGER,
  score INTEGER DEFAULT 0, severity TEXT DEFAULT 'clear', status TEXT, uploaded_ts TEXT);
CREATE TABLE IF NOT EXISTS entries(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, batch_id INTEGER, idx INTEGER,
  payee_key TEXT, name TEXT, individual_id TEXT, txn_code TEXT, rtn TEXT, account TEXT,
  amount_cents INTEGER, trace TEXT, trusted INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, batch_id INTEGER, entry_id INTEGER,
  score INTEGER, severity TEXT, signals TEXT, status TEXT DEFAULT 'open', disposition TEXT,
  disposed_by TEXT, verified_with TEXT, disposed_note TEXT, disposed_ts TEXT, created_ts TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, tenant TEXT, actor TEXT, action TEXT,
  object_type TEXT, object_id TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
CREATE INDEX IF NOT EXISTS ix_entries_payee ON entries(tenant, payee_key);
CREATE INDEX IF NOT EXISTS ix_entries_acct ON entries(tenant, rtn, account);
CREATE INDEX IF NOT EXISTS ix_batches_company ON batches(tenant, company_id, sec, description);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    if not conn.execute("SELECT 1 FROM tenants WHERE id=?", (DEFAULT_TENANT,)).fetchone():
        conn.execute("INSERT INTO tenants VALUES (?,?)", (DEFAULT_TENANT, TENANT_NAME))
        set_policy(conn, DEFAULT_TENANT, DEFAULT_POLICY, "system", "Initial default policy")
    conn.commit()


def tenant_name(conn, tenant: str = DEFAULT_TENANT) -> str:
    r = conn.execute("SELECT name FROM tenants WHERE id=?", (tenant,)).fetchone()
    return r["name"] if r else tenant


def get_policy(conn, tenant: str = DEFAULT_TENANT) -> tuple[int, dict]:
    r = conn.execute("SELECT version, config FROM policies WHERE tenant=? ORDER BY version DESC LIMIT 1",
                     (tenant,)).fetchone()
    if not r:
        return 0, dict(DEFAULT_POLICY)
    return r["version"], {**DEFAULT_POLICY, **json.loads(r["config"])}


def set_policy(conn, tenant: str, config: dict, by: str, note: str = "") -> int:
    version, old = get_policy(conn, tenant)
    version += 1
    conn.execute("INSERT INTO policies(tenant, version, config, created_ts, created_by, note) VALUES (?,?,?,?,?,?)",
                 (tenant, version, json.dumps(config, sort_keys=True), now(), by, note))
    changed = {k: [old.get(k), v] for k, v in config.items() if old.get(k) != v}
    audit.log(conn, tenant, by, "policy_changed", "policy", version, {"note": note, "changed": changed})
    return version


class History:
    """Read-only view of trusted history, used by detectors."""

    def __init__(self, conn: sqlite3.Connection, tenant: str):
        self.conn, self.tenant = conn, tenant

    def payee_rows(self, key: str) -> list[dict]:
        q = ("SELECT e.rtn, e.account, e.amount_cents, e.name, b.effective_date FROM entries e "
             "JOIN batches b ON b.id=e.batch_id WHERE e.tenant=? AND e.payee_key=? AND e.trusted=1 "
             "ORDER BY b.effective_date, e.id")
        return [dict(r) for r in self.conn.execute(q, (self.tenant, key))]

    def account_payees(self, rtn: str, account: str) -> dict[str, str]:
        q = "SELECT DISTINCT payee_key, name FROM entries WHERE tenant=? AND rtn=? AND account=? AND trusted=1"
        return {r["payee_key"]: r["name"] for r in self.conn.execute(q, (self.tenant, rtn, account))}

    def company_batches(self, company_id: str, sec: str, description: str) -> list[dict]:
        q = ("SELECT effective_date, file_date, total_credit, total_debit, entry_count FROM batches "
             "WHERE tenant=? AND company_id=? AND sec=? AND description=? "
             "AND status IN ('baseline','clear','approved') ORDER BY effective_date")
        return [dict(r) for r in self.conn.execute(q, (self.tenant, company_id, sec, description))]

    def file_seen(self, sha: str) -> str | None:
        r = self.conn.execute("SELECT uploaded_ts FROM files WHERE tenant=? AND sha256=? LIMIT 1",
                              (self.tenant, sha)).fetchone()
        return r["uploaded_ts"] if r else None
