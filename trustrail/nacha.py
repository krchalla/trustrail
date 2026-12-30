"""Minimal NACHA (94-character fixed-width) writer and parser.

Covers the record types needed for monitoring: file header (1), batch header (5),
entry detail (6), addenda (7), batch control (8) and file control (9).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime

LINE = 94
_WEIGHTS = (3, 7, 1, 3, 7, 1, 3, 7)


# --------------------------------------------------------------------------- helpers
def check_digit(rtn8: str) -> int:
    total = sum(int(d) * w for d, w in zip(rtn8, _WEIGHTS))
    return (10 - total % 10) % 10


def valid_rtn(rtn9: str) -> bool:
    return len(rtn9) == 9 and rtn9.isdigit() and check_digit(rtn9[:8]) == int(rtn9[8])


def normalize_name(name: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^A-Z0-9 ]", "", name.upper())).strip()


def _int(s: str, default: int = 0) -> int:
    s = s.strip()
    return int(s) if s.isdigit() else default


def _yymmdd(s: str) -> date | None:
    s = s.strip()
    if len(s) != 6 or not s.isdigit():
        return None
    try:
        return date(2000 + int(s[:2]), int(s[2:4]), int(s[4:6]))
    except ValueError:
        return None


# --------------------------------------------------------------------------- model
@dataclass
class Entry:
    idx: int
    txn_code: str
    rdfi_id: str
    check: str
    account: str
    amount_cents: int
    individual_id: str
    name: str
    trace: str
    addenda: list[str] = field(default_factory=list)

    @property
    def rtn(self) -> str:
        return self.rdfi_id + self.check

    @property
    def is_credit(self) -> bool:
        return len(self.txn_code) == 2 and self.txn_code[-1] in "234"

    @property
    def is_debit(self) -> bool:
        return len(self.txn_code) == 2 and self.txn_code[-1] in "789"


@dataclass
class Batch:
    service_class: str
    company_name: str
    company_id: str
    sec: str
    description: str
    effective_date: date | None
    odfi_id: str
    batch_number: str
    entries: list[Entry] = field(default_factory=list)
    control: dict = field(default_factory=dict)

    @property
    def total_credit(self) -> int:
        return sum(e.amount_cents for e in self.entries if e.is_credit)

    @property
    def total_debit(self) -> int:
        return sum(e.amount_cents for e in self.entries if e.is_debit)

    @property
    def entry_addenda_count(self) -> int:
        return len(self.entries) + sum(len(e.addenda) for e in self.entries)

    @property
    def entry_hash(self) -> int:
        return sum(_int(e.rdfi_id) for e in self.entries) % 10**10


@dataclass
class ParsedFile:
    filename: str = ""
    created: datetime | None = None
    destination: str = ""
    origin: str = ""
    destination_name: str = ""
    origin_name: str = ""
    batches: list[Batch] = field(default_factory=list)
    control: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def entry_count(self) -> int:
        return sum(len(b.entries) for b in self.batches)


def payee_key(batch: Batch, entry: Entry) -> str:
    """Stable identity for a recurring payee within an originator."""
    ident = entry.individual_id.strip() or normalize_name(entry.name)
    return f"{batch.company_id}|{ident}"


def integrity_issues(batch: Batch) -> list[str]:
    c = batch.control
    if not c:
        return ["batch control record (type 8) is missing"]
    issues = []
    if c["count"] != batch.entry_addenda_count:
        issues.append(f"entry/addenda count {c['count']} vs {batch.entry_addenda_count} in file")
    if c["hash"] != batch.entry_hash:
        issues.append(f"entry hash {c['hash']} vs {batch.entry_hash} computed")
    if c["debit"] != batch.total_debit:
        issues.append(f"total debits {c['debit'] / 100:,.2f} vs {batch.total_debit / 100:,.2f} computed")
    if c["credit"] != batch.total_credit:
        issues.append(f"total credits {c['credit'] / 100:,.2f} vs {batch.total_credit / 100:,.2f} computed")
    return issues


# --------------------------------------------------------------------------- parser
def _split_lines(text: str) -> list[str]:
    text = text.replace("\r", "")
    lines = [ln for ln in text.split("\n") if ln != ""]
    if len(lines) == 1 and len(lines[0]) > LINE and len(lines[0]) % LINE == 0:
        s = lines[0]
        lines = [s[i : i + LINE] for i in range(0, len(s), LINE)]
    return lines


def _created(d: str, t: str) -> datetime | None:
    t = t if t.strip().isdigit() and len(t.strip()) == 4 else "0000"
    try:
        return datetime.strptime(d + t, "%y%m%d%H%M")
    except ValueError:
        return None


def parse_file(text: str, filename: str = "") -> ParsedFile:
    pf = ParsedFile(filename=filename)
    batch: Batch | None = None
    entry: Entry | None = None
    for n, raw in enumerate(_split_lines(text), 1):
        line = raw
        if len(line) != LINE:
            pf.warnings.append(f"Line {n}: expected {LINE} characters, found {len(line)}")
            line = line.ljust(LINE)[:LINE]
        rt = line[0]
        if rt == "1":
            pf.destination = line[3:13].strip()
            pf.origin = line[13:23].strip()
            pf.created = _created(line[23:29], line[29:33])
            pf.destination_name = line[40:63].strip()
            pf.origin_name = line[63:86].strip()
        elif rt == "5":
            batch = Batch(
                service_class=line[1:4],
                company_name=line[4:20].strip(),
                company_id=line[40:50].strip(),
                sec=line[50:53].strip(),
                description=line[53:63].strip(),
                effective_date=_yymmdd(line[69:75]),
                odfi_id=line[79:87],
                batch_number=line[87:94].strip(),
            )
            pf.batches.append(batch)
            entry = None
        elif rt == "6":
            if batch is None:
                pf.warnings.append(f"Line {n}: entry detail outside a batch")
                continue
            entry = Entry(
                idx=len(batch.entries),
                txn_code=line[1:3],
                rdfi_id=line[3:11],
                check=line[11],
                account=line[12:29].strip(),
                amount_cents=_int(line[29:39]),
                individual_id=line[39:54].strip(),
                name=line[54:76].strip(),
                trace=line[79:94],
            )
            if not valid_rtn(entry.rtn):
                pf.warnings.append(f"Line {n}: routing number {entry.rtn} fails the check-digit test")
            batch.entries.append(entry)
        elif rt == "7":
            if entry is None:
                pf.warnings.append(f"Line {n}: addenda outside an entry")
            else:
                entry.addenda.append(line[3:83].strip())
        elif rt == "8":
            if batch is None:
                pf.warnings.append(f"Line {n}: batch control outside a batch")
            else:
                batch.control = {
                    "count": _int(line[4:10]),
                    "hash": _int(line[10:20]),
                    "debit": _int(line[20:32]),
                    "credit": _int(line[32:44]),
                }
        elif rt == "9":
            if line.strip("9") == "":
                continue  # block padding
            pf.control = {
                "batches": _int(line[1:7]),
                "blocks": _int(line[7:13]),
                "entries": _int(line[13:21]),
                "hash": _int(line[21:31]),
                "debit": _int(line[31:43]),
                "credit": _int(line[43:55]),
            }
        else:
            pf.warnings.append(f"Line {n}: unknown record type {rt!r}")
    if not pf.batches:
        pf.warnings.append("No batches found; is this a NACHA file?")
    return pf


# --------------------------------------------------------------------------- writer
def _a(value, width: int) -> str:
    return str(value).upper()[:width].ljust(width)


def _n(value, width: int) -> str:
    s = str(int(value))
    if len(s) > width:
        raise ValueError(f"{value} does not fit in {width} digits")
    return s.zfill(width)


def build_file(
    destination_rtn: str,
    destination_name: str,
    origin_rtn: str,
    origin_name: str,
    created: datetime,
    batches: list[dict],
) -> str:
    """Build a NACHA file. Each batch dict: company_name, company_id, sec, description,
    effective_date, odfi_id (8 digits), batch_number, entries[txn_code, rtn, account,
    amount_cents, individual_id, name]."""
    lines = [
        "1"
        + "01"
        + " "
        + destination_rtn
        + " "
        + origin_rtn
        + created.strftime("%y%m%d%H%M")
        + "A"
        + "094"
        + "10"
        + "1"
        + _a(destination_name, 23)
        + _a(origin_name, 23)
        + " " * 8
    ]
    file_hash = file_debit = file_credit = file_entries = 0
    for b in batches:
        odfi = b["odfi_id"]
        lines.append(
            "5"
            + "200"
            + _a(b["company_name"], 16)
            + " " * 20
            + _a(b["company_id"], 10)
            + _a(b["sec"], 3)
            + _a(b["description"], 10)
            + " " * 6
            + b["effective_date"].strftime("%y%m%d")
            + " " * 3
            + "1"
            + odfi
            + _n(b["batch_number"], 7)
        )
        b_hash = b_debit = b_credit = 0
        for seq, e in enumerate(b["entries"], 1):
            rtn = e["rtn"]
            amount = int(e["amount_cents"])
            lines.append(
                "6"
                + e["txn_code"]
                + rtn[:8]
                + rtn[8]
                + _a(e["account"], 17)
                + _n(amount, 10)
                + _a(e["individual_id"], 15)
                + _a(e["name"], 22)
                + "  "
                + "0"
                + odfi
                + _n(seq, 7)
            )
            b_hash += int(rtn[:8])
            if e["txn_code"][-1] in "234":
                b_credit += amount
            else:
                b_debit += amount
        count = len(b["entries"])
        lines.append(
            "8"
            + "200"
            + _n(count, 6)
            + _n(b_hash % 10**10, 10)
            + _n(b_debit, 12)
            + _n(b_credit, 12)
            + _a(b["company_id"], 10)
            + " " * 19
            + " " * 6
            + odfi
            + _n(b["batch_number"], 7)
        )
        file_hash += b_hash
        file_debit += b_debit
        file_credit += b_credit
        file_entries += count
    body_lines = len(lines) + 1  # + file control
    blocks = -(-body_lines // 10)
    lines.append(
        "9"
        + _n(len(batches), 6)
        + _n(blocks, 6)
        + _n(file_entries, 8)
        + _n(file_hash % 10**10, 10)
        + _n(file_debit, 12)
        + _n(file_credit, 12)
        + " " * 39
    )
    while len(lines) % 10:
        lines.append("9" * LINE)
    assert all(len(ln) == LINE for ln in lines), "internal error: record is not 94 characters"
    return "\n".join(lines) + "\n"
