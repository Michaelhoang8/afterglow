"""Every rule against its own cases: a real event from the recording that it
must catch, and hand-written near-misses it must leave alone. Needs no dataset."""
import sqlite3
import uuid
from pathlib import Path

import pytest
import yaml

from afterglow.engine import install_regexp, load_rules, run_rule

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "tests" / "cases"
RULES = load_rules()
BY_STEM = {r.path.stem: r for r in RULES}
PLAN = yaml.safe_load((ROOT / "steps.yml").read_text())
STEP_IDS = {s["id"] for block in PLAN.values() for s in block["steps"]}


def table(events):
    db = sqlite3.connect(":memory:")
    install_regexp(db)
    cols = sorted({k for e in events for k in e})
    db.execute("CREATE TABLE events (rowid INTEGER PRIMARY KEY, day TEXT, ts TEXT, "
               + ", ".join(f'"{c}" NUMERIC' for c in cols) + ")")
    for i, e in enumerate(events, 1):
        names = ", ".join(f'"{k}"' for k in e)
        db.execute(f"INSERT INTO events (rowid, day, ts, {names}) VALUES (?, 'case', '2020-05-02 00:00:{i:02d}', "
                   + ", ".join("?" * len(e)) + ")", (i, *e.values()))
    return db


@pytest.mark.parametrize("stem", sorted(BY_STEM))
def test_rule_catches_its_sample_and_ignores_near_misses(stem):
    case = yaml.safe_load((CASES / f"{stem}.yml").read_text())
    match = [m["event"] for m in case["match"]]
    near = [n["event"] for n in case["no_match"]]
    assert match and near, "every rule needs a sample to catch and a near-miss to ignore"
    db = table(match + near)
    hits = {h["rowid"] for h in run_rule(db, BY_STEM[stem])}
    expected = set(range(1, len(match) + 1))
    missed = expected - hits
    noise = hits - expected
    assert not missed, f"did not catch {[case['match'][i - 1]['source'] for i in missed]}"
    assert not noise, f"fired on near-misses: {[case['no_match'][i - len(match) - 1]['why'] for i in noise]}"


def test_every_rule_has_a_case_file():
    assert sorted(p.stem for p in CASES.glob("*.yml")) == sorted(BY_STEM)


@pytest.mark.parametrize("stem", sorted(BY_STEM))
def test_rule_metadata(stem):
    r = BY_STEM[stem]
    assert uuid.UUID(r.id)
    assert r.level in ("informational", "low", "medium", "high", "critical")
    assert r.techniques, "map the rule to at least one ATT&CK technique"
    assert r.tactics, "and to at least one tactic"
    assert r.steps and set(r.steps) <= STEP_IDS, f"unknown emulation steps {set(r.steps) - STEP_IDS}"
    assert r.falsepositives, "say what else could trigger it"
    assert r.path.parent.name in r.tactics, "rules live in the folder of their first tactic"


def test_rule_ids_and_titles_are_unique():
    assert len({r.id for r in RULES}) == len(RULES)
    assert len({r.title for r in RULES}) == len(RULES)
