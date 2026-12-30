"""Append-only, hash-chained audit log.

Each record's hash covers the previous record's hash, so editing or deleting any past
record breaks the chain and is detected by verify().
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _hash(prev: str, rec: dict) -> str:
    return hashlib.sha256((prev + _canon(rec)).encode("utf-8")).hexdigest()


def log(conn, tenant: str, actor: str, action: str, object_type: str = "", object_id="",
        detail: dict | None = None) -> str:
    row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = row[0] if row else GENESIS
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tenant": tenant,
        "actor": actor,
        "action": action,
        "object_type": object_type,
        "object_id": str(object_id),
        "detail": _canon(detail or {}),
    }
    h = _hash(prev, rec)
    conn.execute(
        "INSERT INTO audit(ts, tenant, actor, action, object_type, object_id, detail, prev_hash, hash) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (rec["ts"], tenant, actor, action, object_type, rec["object_id"], rec["detail"], prev, h),
    )
    return h


def verify(conn) -> dict:
    prev = GENESIS
    count = 0
    for r in conn.execute("SELECT * FROM audit ORDER BY id"):
        rec = {k: r[k] for k in ("ts", "tenant", "actor", "action", "object_type", "object_id", "detail")}
        if r["prev_hash"] != prev or _hash(prev, rec) != r["hash"]:
            return {"ok": False, "count": count, "broken_at": r["id"]}
        prev = r["hash"]
        count += 1
    return {"ok": True, "count": count, "broken_at": None}
