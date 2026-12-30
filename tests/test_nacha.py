import random
from datetime import date, datetime

from trustrail import generate, nacha


def _file(entries, **kw):
    batch = dict(company_name="TEST CO", company_id="1234567890", sec="PPD", description="PAYROLL",
                 effective_date=date(2026, 10, 2), odfi_id="99123456", batch_number=1, entries=entries)
    return nacha.build_file("990000013", "OPERATOR", "991234569", "BANK", datetime(2026, 9, 30, 9, 30), [batch])


def _entries():
    rng = random.Random(1)
    return [dict(txn_code="22", rtn=generate.fake_rtn(rng), account=f"{rng.randint(10**9, 10**10 - 1)}",
                 amount_cents=100000 + i * 1234, individual_id=f"E{i}", name=f"PERSON {i}") for i in range(7)]


def test_fake_rtns_have_valid_check_digits():
    rng = random.Random(3)
    assert all(nacha.valid_rtn(generate.fake_rtn(rng)) for _ in range(50))
    assert not nacha.valid_rtn("991234560" if nacha.check_digit("99123456") != 0 else "991234561")


def test_round_trip_and_format():
    text = _file(_entries())
    lines = text.splitlines()
    assert len(lines) % 10 == 0 and all(len(ln) == 94 for ln in lines)
    pf = nacha.parse_file(text, "t.ach")
    assert pf.warnings == []
    assert pf.created == datetime(2026, 9, 30, 9, 30)
    b = pf.batches[0]
    assert (b.company_name, b.sec, b.description, b.effective_date) == ("TEST CO", "PPD", "PAYROLL", date(2026, 10, 2))
    assert [e.amount_cents for e in b.entries] == [100000 + i * 1234 for i in range(7)]
    assert b.entries[3].name == "PERSON 3" and b.entries[3].is_credit
    assert nacha.integrity_issues(b) == []


def test_tampered_amount_breaks_control_totals():
    text = _file(_entries())
    lines = text.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith("6"))
    lines[i] = lines[i][:29] + "0009999999" + lines[i][39:]
    b = nacha.parse_file("\n".join(lines), "t.ach").batches[0]
    assert any("total credits" in x for x in nacha.integrity_issues(b))


def test_bad_input_is_reported_not_raised():
    pf = nacha.parse_file("this is not a nacha file\n", "x.txt")
    assert pf.batches == [] and pf.warnings
