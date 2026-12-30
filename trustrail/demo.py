"""Initialise a demo database: synthetic baseline history plus scripted scenario files."""
from __future__ import annotations

import os

from . import audit, engine, generate, nacha, store


def init_demo(db_path: str, data_dir: str, seed: int = 42) -> dict:
    if os.path.exists(db_path):
        os.remove(db_path)
    ds = generate.generate(seed)
    generate.write_dataset(ds, data_dir)
    conn = store.connect(db_path)
    store.init_db(conn)
    entries = 0
    for f in ds.baseline:
        parsed = nacha.parse_file(f.text, f.name)
        engine.scan(conn, parsed, raw_text=f.text, mode="history", actor="system")
        entries += parsed.entry_count
    audit.log(conn, store.DEFAULT_TENANT, "system", "baseline_loaded", "demo", seed,
              {"files": len(ds.baseline), "entries": entries, "synthetic": True})
    conn.commit()
    conn.close()
    return {"files": len(ds.baseline), "entries": entries, "scenarios": len(ds.scenarios)}
