# TrustRail™: explainable ACH fraud monitoring (demo)

Explainable ACH fraud monitoring for small banks and credit unions, built around the credit-push
fraud monitoring requirements in the 2026 Nacha Operating Rules.

> **Personal demo project on synthetic data.** TrustRail is my independent work. All names, accounts
> and routing numbers are fictional. Results here are not real-world performance, and this tool does
> not by itself make an institution compliant with the Nacha rules. The institution owns its
> compliance program.

## The problem

This first version tackles one of these problems: risky payee account changes in outbound ACH files.
Business email compromise, vendor impersonation and payroll diversion often keep the **normal dollar
amount** and change only the **destination account**. Rules based only on dollar thresholds, such as
"flag any ACH over $50,000," can easily miss them. Smaller institutions may not have the data science
staff or budget for enterprise fraud tools, yet the 2026 Nacha rules call for risk-based monitoring.

TrustRail compares each outgoing payment with the institution's payment history and explains, in plain
English, why a payment looks risky. A person makes the final decision.

## What it does

Drop an outbound NACHA file into the app before it is transmitted. TrustRail compares every entry with
the institution's payment history and returns alerts with **plain-English reasons**, a recommended
**callback step**, and a recorded **decision**. Everything feeds an **evidence pack** for the
institution's own annual review.

- NACHA parser and writer (file, batch, entry, addenda and control records, control-total checks)
- Seven rule-based detectors, each explainable on its own (below)
- Alert queue with callback verification, hold and escalation; nothing is ever auto-blocked
- Versioned policy: every threshold change records who and why
- Tamper-evident audit log (hash chain plus database triggers)
- Evidence pack: PDF, printable page, alerts CSV and audit CSV
- Synthetic data generator with scripted attack scenarios, and a regression evaluation

## Screenshots

*All data shown is synthetic.*

### Dashboard
![TrustRail dashboard listing scanned batches](docs/dashboard.png)

### Alert with plain-English reasons
![Alert showing why a payee account change was flagged](docs/alert.png)

### Audit log
![Hash-chained audit log of scans and decisions](docs/audit-log.png)

### Policy
![Hash-chained audit log of scans and decisions](docs/policy.png)

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m trustrail demo                              # http://127.0.0.1:5000
```

The first run loads six months of synthetic history. In the app, run the demo scenarios from the
dashboard, open an alert, and record a decision.

```bash
python -m pytest                       # 21 tests
python -m trustrail evaluate --seeds 10 # detection regression on synthetic data
python -m trustrail generate ./files    # write synthetic NACHA files
python -m trustrail scan file.ach       # scan a file from the terminal
```

## Detectors

| Code | Detector | Looks for |
| --- | --- | --- |
| D0 | File integrity | Control totals that do not match entries; duplicate files |
| D1 | Payee account change | Recurring payee paid to a never-used account; highest when the amount is unchanged |
| D2 | Payroll change on short notice | Payroll destination changes on files submitted unusually close to pay date |
| D3 | Timing anomaly | Same Day ACH from an originator that normally submits ahead; off-cycle batches |
| D4 | Shared destination | One account receiving entries for several unrelated payees (mule pattern) |
| D5 | Originator volume spike | Batch total or count far above the originator's median |
| D6 | Name drift | Receiver name differs from history (supporting evidence only) |

Each detector returns weighted signals with a reason. Weights add to a 0 to 100 score; the policy sets
the score for a review alert and for a required callback. Detectors are plug-ins
(`trustrail/detectors.py`): add a class with `run(ctx) -> list[Signal]` and register it.

## Architecture

Solid boxes are built and tested. Dashed boxes are **planned, not built**.

```mermaid
flowchart LR
  F[NACHA file] --> P[Parser]
  P --> E[Scan engine]
  E --> D[Detector plug-ins D0 to D6]
  D --> E
  E --> A[Alerts]
  A --> W[Analyst workflow: callback and decision]
  W -->|legitimate only| H[(Trusted history, SQLite)]
  H --> E
  POL[Versioned policy] --> E
  E --> L[(Hash-chained audit log)]
  W --> L
  L --> R[Evidence pack: PDF and CSV]

  subgraph Planned agent layer
    O[Orchestrator and harness]
    X[Alert assistant]
    RF[Returns and refunds assistant]
    CS[Customer service assistant]
    O -.-> X
    O -.-> RF
    O -.-> CS
  end
  A -.-> O
  O -.-> L
  classDef planned stroke-dasharray: 5 5
  class O,X,RF,CS planned
```

| Module | Responsibility |
| --- | --- |
| `nacha.py` | Parse and write NACHA files, check control totals |
| `engine.py` | Run detectors, score signals, save alerts |
| `detectors.py` | One class per detector, each returning weighted reasons |
| `workflow.py` | Record decisions, set batch status, decide what history to trust |
| `store.py` | SQLite schema, versioned policy, history queries |
| `audit.py` | Append-only, hash-chained log |
| `reports.py` | Evidence pack and CSV exports |
| `app.py`, `__main__.py` | Web UI and command line |
| `generate.py`, `demo.py`, `evaluate.py` | Synthetic data, demo setup, regression check |

### Design choices

- **Detection stays deterministic.** Every alert lists the rules and weights behind it.
- **People decide.** The tool warns and records. It never blocks or returns a payment.
- **Fraud does not become normal.** Only unflagged or cleared payments enter trusted history.

## Planned agent layer (not built)

| Agent | Job | Limit |
| --- | --- | --- |
| Alert assistant | Explain a flag, draft callback notes | Cannot record a decision |
| Returns and refunds assistant | Check a case, prepare a request | A person approves; moves no money |
| Customer service assistant | Answer status questions, open cases | Verified users, their own data only |

The orchestrator and harness give each agent an allow-list of tools, mask account numbers before any
model call, write every action to the audit log, and hand off to a person on failure or doubt. Agents do
not change detector scores. Each needs its own test set, including prompt-injection cases from free-text
fields such as payee names and addenda, before it is enabled. Authentication comes first.

## Limitations (read before showing this to anyone)

- **Synthetic data only.** The scenarios and the rules were written together, so a perfect score on the
  built-in evaluation proves the code does what it was designed to do, not that the rules work on real
  traffic. Clean synthetic traffic contains no legitimate account changes after baseline, so the
  zero-false-positive result is not a real alert rate. In production, alert volume will be driven mainly by
  how often payees legitimately change accounts.
- **Outbound files only.** Receiver-side (RDFI) credit monitoring needs account titles and outbound
  activity from the core system, which a NACHA file does not contain. Not built.
- **No real integration.** Upload and web UI only; no SFTP, API, authentication or multi-user roles. The
  schema carries a tenant id, but the app runs a single demo tenant.
- **Demo-grade security.** Account numbers are stored in clear text and the app has no login. Do not
  load real customer data.
- **Audit log limits.** The hash chain detects edits and mid-log deletions. It does not detect removal of the
  newest records by someone who can drop the database triggers.
- **No machine learning yet.** Deliberately. A model trained on synthetic data would only learn the
  generator. Planned: baselines and a ranking model trained on real analyst decisions, with SHAP
  explanations.

## Roadmap

1. Return and NOC file ingestion linked to scored batches, to create real labels
2. Per-originator statistical baselines, then a ranking model on decisions
3. RDFI incoming-credit monitoring once core data access exists
4. Authentication, roles, encryption and a hosted multi-tenant deployment
5. Agent layer, starting with the alert assistant 
6. Refunds and customer service workflows 


## License

The code is MIT licensed (see `LICENSE`). If you may offer this
commercially later, decide on the license first: a permissive license cannot be withdrawn from versions
already released.

## Trademark

TrustRail™ is a trademark of Krishna K. Challa. The MIT license covers the code, not the TrustRail name.
See `TRADEMARK.md`.

**Contact:** [Krishna Challa on LinkedIn](https://www.linkedin.com/in/krishna-challa-324796a/)