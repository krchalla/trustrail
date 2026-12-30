"""Synthetic NACHA data: six months of baseline traffic plus scripted attack scenarios.

Everything here is fictional. Routing numbers use the 99 prefix, which is outside the ranges
assigned to real institutions (valid check digit, but not a real bank).
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from pathlib import Path

from . import nacha

BASELINE_START = date(2026, 4, 1)
BASELINE_END = date(2026, 9, 30)
HOLDOUT_END = date(2026, 12, 31)
ODFI_NAME = "MAPLE VALLEY CU"

FIRST = ["MARIA", "JAMES", "PRIYA", "DAVID", "LINDA", "ROBERT", "AISHA", "CARLOS", "EMILY", "TOMAS",
         "HANNAH", "WEI", "SOFIA", "MARCUS", "NINA", "OMAR", "GRACE", "LUKAS", "FATIMA", "DEREK",
         "IRENE", "PAUL", "YUKI", "ANDRE", "CLAIRE", "RAVI", "BETH", "SAMIR", "HELEN", "JONAH"]
LAST = ["JOHNSON", "GARCIA", "PATEL", "NGUYEN", "SMITH", "KOWALSKI", "OKAFOR", "BROWN", "MARTINEZ", "CHEN",
        "DAVIS", "ROSSI", "KIM", "HUSSAIN", "MILLER", "SANTOS", "WILSON", "ANDERSEN", "TAYLOR", "MOORE",
        "LEE", "WALKER", "YOUNG", "HALL", "ALLEN", "KING", "WRIGHT", "SCOTT", "GREEN", "BAKER"]
VENDORS = ["ACME JANITORIAL", "SUMMIT OFFICE SUPPLY", "KESTREL IT SERVICES", "BLUE HERON CATERING",
           "IRONWOOD SECURITY", "PINNACLE PRINTING", "LAKESHORE HVAC", "CEDAR LEGAL SERVICES",
           "HARBOR LINE FREIGHT", "MERIDIAN INSURANCE", "ORCHARD LANDSCAPING", "TRUEPATH TELECOM"]


# --------------------------------------------------------------------------- model
@dataclass
class Payee:
    pid: str
    name: str
    rtn: str
    account: str
    base: int
    var: float
    moves: list[tuple[date, str, str]] = field(default_factory=list)

    def account_on(self, d: date) -> tuple[str, str]:
        rtn, acct = self.rtn, self.account
        for when, r, a in sorted(self.moves):
            if when <= d:
                rtn, acct = r, a
        return rtn, acct


@dataclass
class Originator:
    key: str
    name: str
    company_id: str
    sec: str
    description: str
    kind: str  # payroll | vendor | utility
    schedule: tuple
    payees: list[Payee]
    lead_days: int = 2

    def dates(self, start: date, end: date) -> list[date]:
        out: list[date] = []
        if self.schedule[0] == "biweekly":
            d = self.schedule[1]
            while d <= end:
                if d >= start:
                    out.append(d)
                d += timedelta(days=14)
        else:
            day = self.schedule[1]
            y, m = start.year, start.month
            while date(y, m, day) <= end:
                if date(y, m, day) >= start:
                    out.append(date(y, m, day))
                m += 1
                if m == 13:
                    y, m = y + 1, 1
        return out

    def next_after(self, d: date) -> date:
        return self.dates(d + timedelta(days=1), d + timedelta(days=62))[0]


@dataclass
class GeneratedFile:
    name: str
    text: str
    effective: date
    originator: str


@dataclass
class Scenario:
    key: str
    title: str
    description: str
    name: str
    text: str
    expected: dict


@dataclass
class Dataset:
    odfi_rtn: str
    baseline: list[GeneratedFile]
    holdout: list[GeneratedFile]
    scenarios: list[Scenario]


# --------------------------------------------------------------------------- helpers
def fake_rtn(rng: random.Random) -> str:
    rtn8 = "99" + "".join(str(rng.randint(0, 9)) for _ in range(6))
    return rtn8 + str(nacha.check_digit(rtn8))


def _acct(rng: random.Random) -> str:
    return str(rng.randint(10**9, 10**10 - 1))


def _people(rng: random.Random, n: int, used: set[str]) -> list[str]:
    out: list[str] = []
    while len(out) < n:
        nm = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        if nm not in used:
            used.add(nm)
            out.append(nm)
    return out


def _amount(rng: random.Random, p: Payee) -> int:
    if p.var == 0:
        return p.base
    return round(p.base * (1 + rng.uniform(-p.var, p.var)))


def make_world(seed: int) -> tuple[dict[str, Originator], list[str], str]:
    rng = random.Random(f"world-{seed}")
    dfis = [fake_rtn(rng) for _ in range(14)]
    used: set[str] = set()
    odfi_rtn = fake_rtn(rng)

    def payroll(key, name, cid, n, sched, base_range, prefix):
        people = _people(rng, n, used)
        payees = [
            Payee(f"{prefix}{1001 + i}", nm, rng.choice(dfis), _acct(rng), rng.randint(*base_range),
                  0.0 if rng.random() < 0.7 else 0.10)
            for i, nm in enumerate(people)
        ]
        return Originator(key, name, cid, "PPD", "PAYROLL", "payroll", sched, payees)

    orgs = {
        "riverside": payroll("riverside", "RIVERSIDE DENTAL", "1840012345", 18,
                             ("biweekly", date(2026, 4, 3)), (180000, 420000), "R"),
        "brightpath": payroll("brightpath", "BRIGHTPATH EDU", "1840067890", 24,
                              ("biweekly", date(2026, 4, 10)), (170000, 380000), "B"),
        "greenleaf": payroll("greenleaf", "GREENLEAF CLINIC", "1840099001", 14,
                             ("monthly", 28), (320000, 640000), "G"),
    }
    vendors = [
        Payee(f"V{101 + i}", nm, rng.choice(dfis), _acct(rng), rng.randint(80000, 1200000),
              0.0 if i < 8 else 0.02)
        for i, nm in enumerate(VENDORS)
    ]
    orgs["northside"] = Originator("northside", "NORTHSIDE LINES", "1840055512", "CCD", "VENDOR PMT",
                                   "vendor", ("monthly", 15), vendors)
    customers = [
        Payee(f"C{2001 + i}", nm, rng.choice(dfis), _acct(rng), rng.randint(3000, 18000), 0.25)
        for i, nm in enumerate(_people(rng, 40, used))
    ]
    orgs["citywater"] = Originator("citywater", "CITY WATER UTIL", "1555000111", "WEB", "UTILITY",
                                   "utility", ("monthly", 5), customers)

    # Legitimate bank switches that happen during the baseline period (history, not attacks).
    def move(p: Payee, when: date):
        p.moves.append((when, rng.choice(dfis), _acct(rng)))

    move(orgs["riverside"].payees[3], date(2026, 7, 10))
    move(orgs["brightpath"].payees[5], date(2026, 6, 12))
    move(orgs["greenleaf"].payees[2], date(2026, 7, 28))
    move(orgs["northside"].payees[4], date(2026, 7, 15))
    return orgs, dfis, odfi_rtn


# --------------------------------------------------------------------------- file building
def _entries(orig: Originator, eff: date, rng: random.Random) -> list[dict]:
    tx = "27" if orig.kind == "utility" else "22"
    out = []
    for p in orig.payees:
        rtn, acct = p.account_on(eff)
        out.append(dict(txn_code=tx, rtn=rtn, account=acct, amount_cents=_amount(rng, p),
                        individual_id=p.pid, name=p.name))
    return out


def _file(odfi_rtn: str, orig: Originator, eff: date, entries: list[dict], lead: int,
          batch_number: int = 1) -> str:
    created = datetime.combine(eff - timedelta(days=lead), time(9, 30))
    return nacha.build_file(
        destination_rtn=fake_rtn(random.Random("dest")),
        destination_name="ACH OPERATOR",
        origin_rtn=odfi_rtn,
        origin_name=ODFI_NAME,
        created=created,
        batches=[dict(company_name=orig.name, company_id=orig.company_id, sec=orig.sec,
                      description=orig.description, effective_date=eff, odfi_id=odfi_rtn[:8],
                      batch_number=batch_number, entries=entries)],
    )


def _cycle_files(odfi_rtn, orgs, start, end, seed, tag) -> list[GeneratedFile]:
    out = []
    for org in orgs.values():
        rng = random.Random(f"{tag}-{seed}-{org.key}")
        for i, eff in enumerate(org.dates(start, end), 1):
            text = _file(odfi_rtn, org, eff, _entries(org, eff, rng), org.lead_days, i)
            out.append(GeneratedFile(f"{org.key}_{eff.isoformat()}.ach", text, eff, org.key))
    out.sort(key=lambda f: (f.effective, f.originator))
    return out


# --------------------------------------------------------------------------- scenarios
def _salaried(org: Originator) -> list[Payee]:
    return [p for p in org.payees if p.var == 0 and not p.moves]


def build_scenarios(seed: int, orgs, dfis, odfi_rtn) -> list[Scenario]:
    rng = random.Random(f"scenarios-{seed}")
    out: list[Scenario] = []

    # S1: clean payroll with a new hire (new payees are not alerts by themselves)
    org = orgs["riverside"]
    eff = org.next_after(BASELINE_END)
    ents = _entries(org, eff, rng)
    ents.append(dict(txn_code="22", rtn=rng.choice(dfis), account=_acct(rng), amount_cents=265000,
                     individual_id="R9001", name="NEW HIRE JORDAN LEE"))
    out.append(Scenario(
        "clean_payroll", "Clean payroll with a new hire",
        "Riverside Dental's regular bi-weekly payroll, including one new employee. Normal "
        "amounts, normal accounts, normal timing. Expected: no alerts.",
        "scenario_clean_payroll.ach", _file(odfi_rtn, org, eff, ents, org.lead_days, 101),
        {"attack_ids": [], "legit_change_ids": [], "batch_attack": False, "clean": True}))

    # S2: payroll diversion, three employees repointed to one account at the normal amounts
    org = orgs["brightpath"]
    eff = org.next_after(BASELINE_END)
    ents = _entries(org, eff, rng)
    victims = _salaried(org)[:3]
    mule = (fake_rtn(rng), _acct(rng))
    ids = []
    for e in ents:
        for p in victims:
            if e["individual_id"] == p.pid:
                e["rtn"], e["account"], e["amount_cents"] = mule[0], mule[1], p.base
                ids.append(p.pid)
    out.append(Scenario(
        "payroll_diversion", "Payroll diversion to a shared account",
        "Brightpath's payroll file arrives one day before pay date. Three employees are paid "
        "their exact usual amounts, but to a brand-new account they all share. A dollar-threshold "
        "rule sees nothing unusual.",
        "scenario_payroll_diversion.ach", _file(odfi_rtn, org, eff, ents, 1, 102),
        {"attack_ids": ids, "legit_change_ids": [], "batch_attack": False, "clean": False}))

    # S3: vendor impersonation / BEC: same vendor, same amount, new bank account
    org = orgs["northside"]
    eff = org.next_after(BASELINE_END)
    ents = _entries(org, eff, rng)
    target = org.payees[1]
    new_rtn, new_acct = rng.choice([d for d in dfis if d != target.rtn]), _acct(rng)
    for e in ents:
        if e["individual_id"] == target.pid:
            e["rtn"], e["account"], e["amount_cents"] = new_rtn, new_acct, target.base
    out.append(Scenario(
        "vendor_bec", "Vendor impersonation (bank details changed)",
        f"Northside's monthly vendor run. {target.name} 'sent new bank details' by email; the "
        "payment is the exact contract amount, to a new account at a different bank.",
        "scenario_vendor_bec.ach", _file(odfi_rtn, org, eff, ents, org.lead_days, 103),
        {"attack_ids": [target.pid], "legit_change_ids": [], "batch_attack": False, "clean": False}))

    # S4: legitimate bank switch (a hard negative): the system can't know, callback resolves it
    org = orgs["greenleaf"]
    eff = org.next_after(BASELINE_END)
    ents = _entries(org, eff, rng)
    mover = _salaried(org)[0]
    for e in ents:
        if e["individual_id"] == mover.pid:
            e["rtn"], e["account"] = rng.choice([d for d in dfis if d != mover.rtn]), _acct(rng)
    out.append(Scenario(
        "legit_bank_switch", "Legitimate employee bank switch",
        f"Greenleaf's payroll. {mover.name} really did change banks. The system flags it (it cannot "
        "know), a callback to the number on file confirms it, and the new account is trusted afterwards.",
        "scenario_legit_bank_switch.ach", _file(odfi_rtn, org, eff, ents, org.lead_days, 104),
        {"attack_ids": [], "legit_change_ids": [mover.pid], "batch_attack": False, "clean": False}))

    # S5: compromised originator: off-cycle same-day batch of new payees, several to one account
    org = orgs["northside"]
    eff = date(2026, 10, 22)
    shared = (fake_rtn(rng), _acct(rng))
    ents = []
    for i in range(26):
        rtn, acct = shared if i < 5 else (rng.choice(dfis), _acct(rng))
        ents.append(dict(txn_code="22", rtn=rtn, account=acct, amount_cents=rng.randint(500000, 2500000),
                         individual_id=f"V9{i:03d}", name=f"{rng.choice(LAST)} HOLDINGS LLC"))
    out.append(Scenario(
        "compromised_originator", "Compromised originator: off-cycle Same Day batch",
        "An unscheduled Same Day ACH batch from Northside: 26 brand-new payees, several sharing one "
        "account, several times the originator's usual volume.",
        "scenario_compromised_originator.ach", _file(odfi_rtn, org, eff, ents, 0, 105),
        {"attack_ids": [], "legit_change_ids": [], "batch_attack": True, "clean": False}))
    return out


# --------------------------------------------------------------------------- public API
def generate(seed: int = 42) -> Dataset:
    orgs, dfis, odfi_rtn = make_world(seed)
    baseline = _cycle_files(odfi_rtn, orgs, BASELINE_START, BASELINE_END, seed, "baseline")
    holdout = _cycle_files(odfi_rtn, orgs, BASELINE_END + timedelta(days=1), HOLDOUT_END, seed, "holdout")
    scenarios = build_scenarios(seed, orgs, dfis, odfi_rtn)
    return Dataset(odfi_rtn, baseline, holdout, scenarios)


def write_dataset(ds: Dataset, out_dir: str | Path) -> Path:
    out = Path(out_dir)
    (out / "baseline").mkdir(parents=True, exist_ok=True)
    (out / "scenarios").mkdir(parents=True, exist_ok=True)
    for f in ds.baseline:
        (out / "baseline" / f.name).write_text(f.text)
    for s in ds.scenarios:
        (out / "scenarios" / s.name).write_text(s.text)
    manifest = [dict(key=s.key, title=s.title, description=s.description, file=s.name, expected=s.expected)
                for s in ds.scenarios]
    (out / "scenarios.json").write_text(json.dumps(manifest, indent=2))
    return out
