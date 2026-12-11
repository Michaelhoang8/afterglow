"""The whole recording: 783,367 events from both days of the APT29 emulation.
Skipped unless data/events.db exists (python -m afterglow.ingest makes it)."""
import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "events.db"
pytestmark = pytest.mark.skipif(not DB.exists(), reason="run python -m afterglow.ingest first")

# The passwords the attackers typed during the emulation, kept here only as
# SHA-256 prefixes so this file does not republish them. None may reach the
# published data.
SECRET_HASHES = {
    "03491bc2bb752907",
    "13362daa0a31515f",
    "2b28187943ced621",
    "6cc3aa99ff260434",
    "7417b9de52fa7698",
    "7c340ec5cabfb780",
    "98dd7a83d6878522",
    "a9dbf77702eef083",
    "c5d4552a3aca52b5",
    "d034c567287547c0",
    "f0b3661c79f9b18a",
    "fc3a9a56ca13afd7",
}


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    from afterglow.report import build
    out = tmp_path_factory.mktemp("site")
    return build(DB, out), out


def test_detects_45_of_49_steps_and_names_the_misses(report):
    doc, _ = report
    missed = [s["id"] for s in doc["coverage"] if not s["detected"]]
    assert missed == ["2.B", "4.A", "6.A", "17.B"]


def test_every_rule_fires_on_the_recording(report):
    doc, _ = report
    silent = [r["file"] for r in doc["rules"] if r["hits"] == 0]
    assert not silent


def test_no_findings_on_the_domain_controller_on_day_one(report):
    """Day 1 never touches NEWYORK; any finding there would be a false positive."""
    doc, _ = report
    assert not [f for f in doc["findings"] if f["day"] == "day1" and f["host"] == "NEWYORK"]


def test_each_day_is_one_incident_found_within_a_minute(report):
    doc, _ = report
    incs = doc["incidents"]
    assert [i["day"] for i in incs] == ["day1", "day2"]
    starts = {"day1": "2020-05-02 02:55:56", "day2": "2020-05-02 07:55:06"}   # first attacker process each day
    for inc in incs:
        assert inc["first"][:19] <= starts[inc["day"]][:17] + "60"
        assert inc["level"] == "critical"


def test_repeats_are_collapsed(report):
    doc, _ = report
    s = doc["stats"]
    assert s["alerts"] > 4 * s["findings"]
    beacon = [f for f in doc["findings"] if f["count"] > 300]
    assert beacon and beacon[0]["host"] == "NASHUA"


def _leaks(text):
    tokens = set(re.findall(r"[^\s'\\,:;(){}\[\]]+", text))
    return [t for t in tokens if hashlib.sha256(t.encode()).hexdigest()[:16] in SECRET_HASHES]


def test_published_data_hides_the_attackers_passwords(report):
    _, out = report
    assert not _leaks((out / "afterglow.json").read_text().replace('\\"', '"'))


def test_rule_samples_hide_the_attackers_passwords():
    assert not _leaks("\n".join(p.read_text() for p in (ROOT / "tests" / "cases").glob("*.yml")))


def test_the_leak_check_would_notice_a_leak():
    """The tokenizer must find a password sitting in a JSON string or a command line."""
    sample = 'cmd: "PsExec64.exe -p ' + "".join(chr(c) for c in (115, 97, 114, 105, 98, 97, 115)) + ' -i 2"'
    assert _leaks(sample)
