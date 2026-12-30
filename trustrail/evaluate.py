"""Measure the detectors on synthetic scenarios.

These numbers describe how the rules behave on data this project generated. They are a
regression check, not evidence of real-world performance.
"""
from __future__ import annotations

import os
import shutil
import tempfile

from . import demo, engine, generate, nacha, store, workflow


def _alerts_for(conn, batch_ids):
    marks = ",".join("?" * len(batch_ids))
    return conn.execute(
        f"SELECT a.id, a.severity, a.entry_id, e.individual_id FROM alerts a LEFT JOIN entries e ON e.id=a.entry_id "
        f"WHERE a.batch_id IN ({marks})", batch_ids).fetchall()


def run(seeds=range(5), verbose: bool = True) -> dict:
    m = dict(seeds=0, attack_entries=0, attack_callback=0, attack_any=0, batch_attacks=0, batch_attacks_callback=0,
             legit_changes=0, legit_flagged=0, clean_entries=0, clean_alerts=0, scenario_entries=0, scenario_alerts=0)
    tmp = tempfile.mkdtemp(prefix="trustrail-eval-")
    try:
        for seed in seeds:
            template = os.path.join(tmp, f"base-{seed}.db")
            demo.init_demo(template, os.path.join(tmp, f"data-{seed}"), seed)
            ds = generate.generate(seed)
            m["seeds"] += 1

            for sc in ds.scenarios:
                path = os.path.join(tmp, "work.db")
                shutil.copy(template, path)
                conn = store.connect(path)
                parsed = nacha.parse_file(sc.text, sc.name)
                res = engine.scan(conn, parsed, raw_text=sc.text, mode="review", actor="eval")
                alerts = _alerts_for(conn, [b["batch_id"] for b in res["batches"]])
                flagged = {a["individual_id"] for a in alerts if a["individual_id"]}
                callback = {a["individual_id"] for a in alerts if a["individual_id"] and a["severity"] == "callback_required"}
                exp = sc.expected
                m["scenario_entries"] += parsed.entry_count
                m["scenario_alerts"] += len(alerts)
                m["attack_entries"] += len(exp["attack_ids"])
                m["attack_callback"] += len(set(exp["attack_ids"]) & callback)
                m["attack_any"] += len(set(exp["attack_ids"]) & flagged)
                m["legit_changes"] += len(exp["legit_change_ids"])
                m["legit_flagged"] += len(set(exp["legit_change_ids"]) & flagged)
                if exp["batch_attack"]:
                    m["batch_attacks"] += 1
                    m["batch_attacks_callback"] += any(a["entry_id"] is None and a["severity"] == "callback_required"
                                                       for a in alerts)
                if exp["clean"]:
                    m["clean_entries"] += parsed.entry_count
                    m["clean_alerts"] += len(alerts)
                conn.close()

            # Clean follow-on traffic: analysts clear any alert, so history keeps growing realistically.
            path = os.path.join(tmp, "holdout.db")
            shutil.copy(template, path)
            conn = store.connect(path)
            for f in ds.holdout:
                parsed = nacha.parse_file(f.text, f.name)
                res = engine.scan(conn, parsed, raw_text=f.text, mode="review", actor="eval")
                m["clean_entries"] += parsed.entry_count
                for a in _alerts_for(conn, [b["batch_id"] for b in res["batches"]]):
                    m["clean_alerts"] += 1
                    workflow.disposition(conn, a["id"], "cleared", "eval")
            conn.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    m["alerts_per_1000_clean_entries"] = round(1000 * m["clean_alerts"] / m["clean_entries"], 2) if m["clean_entries"] else 0
    if verbose:
        print(f"Synthetic evaluation over {m['seeds']} seed(s). Regression check only; not real-world performance.\n")
        print(f"  Account-change attack entries flagged 'callback required': {m['attack_callback']}/{m['attack_entries']}")
        print(f"  Account-change attack entries flagged at any level:        {m['attack_any']}/{m['attack_entries']}")
        print(f"  Compromised-originator batches flagged 'callback required': {m['batch_attacks_callback']}/{m['batch_attacks']}")
        print(f"  Legitimate bank switches flagged (expected, callback resolves): {m['legit_flagged']}/{m['legit_changes']}")
        print(f"  Alerts on clean traffic: {m['clean_alerts']} of {m['clean_entries']} entries "
              f"({m['alerts_per_1000_clean_entries']} per 1,000 entries)")
    return m
