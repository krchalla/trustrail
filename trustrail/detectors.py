"""Detector plug-ins.

Every detector implements run(ctx) -> list[Signal]. A signal carries a weight (points of risk)
and a plain-English reason, so every alert is explainable without a model. Future detectors
(statistical baselines, ML models, graph features) plug in through the same interface.
"""
from __future__ import annotations

import difflib
import statistics
from dataclasses import dataclass, field
from datetime import date

from .nacha import Batch, ParsedFile, integrity_issues, normalize_name, payee_key


def money(cents) -> str:
    return f"${cents / 100:,.2f}"


def mask(account: str) -> str:
    a = account.strip()
    return "****" + a[-4:] if len(a) > 4 else a


@dataclass
class Signal:
    code: str
    detector: str
    weight: int
    reason: str
    entry_idx: int | None = None  # None = batch-level
    supporting: bool = False  # never raises an alert on its own


@dataclass
class Context:
    parsed: ParsedFile
    batch: Batch
    history: object
    policy: dict
    file_accounts: dict
    duplicate_of: str | None = None
    _cache: dict = field(default_factory=dict)

    def key(self, entry) -> str:
        return payee_key(self.batch, entry)

    @property
    def lead_days(self) -> int | None:
        created, eff = self.parsed.created, self.batch.effective_date
        if created is None or eff is None:
            return None
        return (eff - created.date()).days

    def hist_batches(self) -> list[dict]:
        if "hb" not in self._cache:
            b = self.batch
            self._cache["hb"] = self.history.company_batches(b.company_id, b.sec, b.description)
        return self._cache["hb"]

    def changed(self) -> dict[int, dict]:
        """Credit entries going to an account never seen for an established payee."""
        if "changed" not in self._cache:
            out = {}
            tol = self.policy["amount_tolerance_pct"] / 100
            for e in self.batch.entries:
                if not e.is_credit or e.amount_cents <= 0:
                    continue
                rows = self.history.payee_rows(self.key(e))
                if len(rows) < self.policy["min_history"]:
                    continue
                if (e.rtn, e.account) in {(r["rtn"], r["account"]) for r in rows}:
                    continue
                med = statistics.median(r["amount_cents"] for r in rows)
                within = med > 0 and abs(e.amount_cents - med) / med <= tol
                out[e.idx] = {"rows": rows, "median": med, "within": within, "last": rows[-1]}
            self._cache["changed"] = out
        return self._cache["changed"]


DETECTORS: list = []


def register(cls):
    DETECTORS.append(cls())
    return cls


class Detector:
    code = ""
    name = ""
    description = ""

    def run(self, ctx: Context) -> list[Signal]:  # pragma: no cover - interface
        raise NotImplementedError


def _d(s: str) -> date:
    return date.fromisoformat(s)


@register
class FileIntegrity(Detector):
    code = "D0"
    name = "File integrity"
    description = "Batch control totals must match the entries; the same file should not arrive twice."

    def run(self, ctx):
        out = []
        issues = integrity_issues(ctx.batch)
        if issues:
            out.append(Signal(self.code, self.name, 50,
                              "Batch control totals do not match the entries: " + "; ".join(issues) + ".", None))
        if ctx.duplicate_of:
            out.append(Signal(self.code, self.name, 40,
                              f"This exact file was already received on {ctx.duplicate_of[:10]}.", None))
        return out


@register
class PayeeAccountChange(Detector):
    code = "D1"
    name = "Payee account change"
    description = ("A recurring payee is paid to an account never used for them before. Scores highest when "
                   "the amount is unchanged, which is how hijacked vendor and payroll payments look.")

    def run(self, ctx):
        out = []
        tol = ctx.policy["amount_tolerance_pct"]
        for idx, info in ctx.changed().items():
            e = ctx.batch.entries[idx]
            last = info["last"]
            n = len(info["rows"])
            base = (f"Recurring payee '{e.name}' (paid {n} times before, last to RTN {last['rtn']}, "
                    f"account {mask(last['account'])}) is now paid to a new account "
                    f"(RTN {e.rtn}, {mask(e.account)}). ")
            if info["within"]:
                out.append(Signal(self.code, self.name, 60,
                                  base + f"The amount {money(e.amount_cents)} is within {tol:g}% of the usual "
                                         f"{money(info['median'])}, so a dollar-threshold rule would not catch it.", idx))
            else:
                out.append(Signal(self.code, self.name, 35,
                                  base + f"The amount {money(e.amount_cents)} also differs from the usual "
                                         f"{money(info['median'])}.", idx))
        return out


@register
class PayrollShortNotice(Detector):
    code = "D2"
    name = "Payroll change on short notice"
    description = "A payroll destination changes on a file submitted unusually close to pay date."

    def run(self, ctx):
        out = []
        lead = ctx.lead_days
        if ctx.batch.sec != "PPD" or lead is None or lead > ctx.policy["payroll_short_lead_days"]:
            return out
        leads = [(_d(h["effective_date"]) - _d(h["file_date"])).days
                 for h in ctx.hist_batches() if h["file_date"] and h["effective_date"]]
        usual = statistics.median(leads) if leads else None
        if usual is not None and usual <= lead:
            return out
        for idx in ctx.changed():
            e = ctx.batch.entries[idx]
            tail = f" (usual: {usual:g} days)" if usual is not None else ""
            out.append(Signal(self.code, self.name, 15,
                              f"The destination for '{e.name}' changed on a payroll file submitted {lead} day(s) "
                              f"before the pay date{tail}.", idx))
        return out


@register
class TimingAnomaly(Detector):
    code = "D3"
    name = "Timing anomaly"
    description = "Same Day ACH from an originator that normally submits ahead, or a batch off its usual cadence."

    def run(self, ctx):
        p, out = ctx.policy, []
        hist = ctx.hist_batches()
        if len(hist) < p["min_batches_for_baseline"]:
            return out
        eff, lead = ctx.batch.effective_date, ctx.lead_days
        leads = [(_d(h["effective_date"]) - _d(h["file_date"])).days
                 for h in hist if h["file_date"] and h["effective_date"]]
        if lead == 0 and leads and min(leads) >= 1:
            out.append(Signal(self.code, self.name, 25,
                              "Same Day ACH: the effective date equals the file date, but this originator "
                              f"normally submits {statistics.median(leads):g} day(s) ahead."))
        dates = sorted(_d(h["effective_date"]) for h in hist if h["effective_date"])
        if eff and len(dates) >= 3:
            gaps = [(b - a).days for a, b in zip(dates, dates[1:])]
            med, gap = statistics.median(gaps), (eff - dates[-1]).days
            if abs(gap - med) > p["cadence_tolerance_days"]:
                out.append(Signal(self.code, self.name, 25,
                                  f"Off-cycle batch: effective {gap} day(s) after the previous one; this "
                                  f"originator's usual cadence is {med:g} days."))
        return out


@register
class SharedDestination(Detector):
    code = "D4"
    name = "Shared destination account"
    description = "One account receives entries for several unrelated payees (a common mule pattern)."

    def run(self, ctx):
        out = []
        for e in ctx.batch.entries:
            if not e.is_credit:
                continue
            me = ctx.key(e)
            others = dict(ctx.history.account_payees(e.rtn, e.account))
            others.update(ctx.file_accounts.get((e.rtn, e.account), {}))
            others.pop(me, None)
            if not others:
                continue
            names = sorted(set(others.values()))
            shown = ", ".join(names[:3]) + (", ..." if len(names) > 3 else "")
            out.append(Signal(self.code, self.name, 40 if len(others) >= 2 else 30,
                              f"Account {mask(e.account)} (RTN {e.rtn}) also receives entries for "
                              f"{len(others)} other payee(s): {shown}.", e.idx))
        return out


@register
class VolumeSpike(Detector):
    code = "D5"
    name = "Originator volume spike"
    description = "Batch total or entry count far above this originator's median."

    def run(self, ctx):
        p, hist = ctx.policy, ctx.hist_batches()
        if len(hist) < p["min_batches_for_baseline"]:
            return []
        b = ctx.batch
        totals = [max(h["total_credit"], h["total_debit"]) for h in hist]
        counts = [h["entry_count"] for h in hist]
        med_t, med_c = statistics.median(totals), statistics.median(counts)
        cur_t = max(b.total_credit, b.total_debit)
        if med_t <= 0 or med_c <= 0:
            return []
        rt, rc = cur_t / med_t, len(b.entries) / med_c
        ratio = max(rt, rc)
        if ratio < p["spike_ratio_review"]:
            return []
        weight = 45 if ratio >= p["spike_ratio_high"] else 30
        return [Signal(self.code, self.name, weight,
                       f"Batch total {money(cur_t)} ({rt:.1f}x) and {len(b.entries)} entries ({rc:.1f}x) versus "
                       f"this originator's median of {money(med_t)} and {med_c:g} entries over "
                       f"{len(hist)} prior batches.")]


@register
class NameDrift(Detector):
    code = "D6"
    name = "Name drift"
    description = "The receiver name differs from history. Supporting evidence only; never alerts alone."

    def run(self, ctx):
        out = []
        for e in ctx.batch.entries:
            if not e.is_credit:
                continue
            rows = ctx.history.payee_rows(ctx.key(e))
            if len(rows) < ctx.policy["min_history"]:
                continue
            prior = rows[-1]["name"]
            ratio = difflib.SequenceMatcher(None, normalize_name(prior), normalize_name(e.name)).ratio()
            if ratio < ctx.policy["name_drift_threshold"]:
                out.append(Signal(self.code, self.name, 10,
                                  f"Receiver name '{e.name}' differs from '{prior}' on earlier entries "
                                  f"(similarity {ratio:.2f}).", e.idx, supporting=True))
        return out
