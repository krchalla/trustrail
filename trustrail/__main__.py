"""Command line: python -m trustrail <command>."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import demo, engine, evaluate, generate, nacha, store


def _common(p):
    p.add_argument("--db", default=os.environ.get("TRUSTRAIL_DB", "trustrail.db"))
    p.add_argument("--data", default=os.environ.get("TRUSTRAIL_DATA", "demo_data"))
    p.add_argument("--seed", type=int, default=42)


def _serve(db, data, host, port):
    from .app import create_app
    print(f"TrustRail demo (synthetic data) on http://{host}:{port}")
    create_app(db, data).run(host=host, port=port, debug=False)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="trustrail", description="Explainable ACH fraud monitoring demo")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("demo", help="load synthetic history (if needed) and start the web app")
    _common(p)
    p.add_argument("--fresh", action="store_true", help="rebuild the demo database first")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)

    p = sub.add_parser("init", help="rebuild the demo database and scenario files")
    _common(p)

    p = sub.add_parser("serve", help="start the web app on an existing database")
    _common(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)

    p = sub.add_parser("generate", help="write synthetic NACHA files to a folder")
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=42)

    p = sub.add_parser("scan", help="scan a NACHA file against the demo database and print alerts")
    p.add_argument("file")
    p.add_argument("--db", default=os.environ.get("TRUSTRAIL_DB", "trustrail.db"))

    p = sub.add_parser("evaluate", help="measure detection on synthetic scenarios across several seeds")
    p.add_argument("--seeds", type=int, default=5)

    a = ap.parse_args(argv)
    if a.cmd == "init":
        print(demo.init_demo(a.db, a.data, a.seed))
    elif a.cmd == "demo":
        if a.fresh or not os.path.exists(a.db):
            print("Loading synthetic baseline:", demo.init_demo(a.db, a.data, a.seed))
        _serve(a.db, a.data, a.host, a.port)
    elif a.cmd == "serve":
        _serve(a.db, a.data, a.host, a.port)
    elif a.cmd == "generate":
        ds = generate.generate(a.seed)
        out = generate.write_dataset(ds, a.out)
        print(f"Wrote {len(ds.baseline)} baseline files and {len(ds.scenarios)} scenarios to {out}")
    elif a.cmd == "scan":
        text = Path(a.file).read_text()
        conn = store.connect(a.db)
        res = engine.scan(conn, nacha.parse_file(text, Path(a.file).name), raw_text=text, mode="review", actor="cli")
        for w in res["warnings"]:
            print("warning:", w)
        for b in res["batches"]:
            print(f"{b['company']}: {b['severity']} ({b['alerts']} alert(s))")
            for r in conn.execute("SELECT a.score, a.severity, a.signals, e.name FROM alerts a LEFT JOIN entries e "
                                  "ON e.id=a.entry_id WHERE a.batch_id=? ORDER BY a.score DESC", (b["batch_id"],)):
                print(f"  [{r['severity']} {r['score']}] {r['name'] or 'batch-level'}")
                for s in json.loads(r["signals"]):
                    print(f"     +{s['weight']} {s['code']}: {s['reason']}")
    elif a.cmd == "evaluate":
        evaluate.run(range(a.seeds), verbose=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
