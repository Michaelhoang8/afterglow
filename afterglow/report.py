"""Run every rule, correlate the alerts, score coverage against the emulation
plan, and write the console's data to site/data/.

usage: python -m afterglow.report [--db data/events.db]
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from .correlate import ProcessIndex, cluster, incidents, mask, short_host
from .engine import LEVELS, connect, detect, load_rules

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "site" / "data"
TECHNIQUES = json.loads((Path(__file__).parent / "attack_techniques.json").read_text())
# ATT&CK's current tactics. Recent releases split Defense Evasion into Stealth and Defense
# Impairment; the grid places each technique where ATT&CK itself now puts it.
TACTIC_ORDER = ["initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment",
                "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration"]
HOSTS = ["SCRANTON", "NASHUA", "UTICA", "NEWYORK"]
BUCKET_SECONDS = 15
TEXT_LIMIT = 1600


def clip(v, n=TEXT_LIMIT):
    v = mask(v)
    if isinstance(v, str) and len(v) > n:
        return v[:n] + f" … [{len(v) - n:,} more characters]"
    return v


def heat(db, days):
    """Events per host per 15-second slice, the console's thermal strip."""
    out = {}
    for day in days:
        lo, hi = db.execute("SELECT min(ts), max(ts) FROM events WHERE day=?", (day,)).fetchone()
        start = datetime.strptime(lo[:19], "%Y-%m-%d %H:%M:%S").replace(second=0)
        end = datetime.strptime(hi[:19], "%Y-%m-%d %H:%M:%S")
        n = int((end - start).total_seconds() // BUCKET_SECONDS) + 1
        rows = {h: [0] * n for h in HOSTS}
        for host, ts, count in db.execute(
                "SELECT Hostname, substr(ts,1,19), count(*) FROM events WHERE day=? GROUP BY 1,2", (day,)):
            i = int((datetime.strptime(ts, "%Y-%m-%d %H:%M:%S") - start).total_seconds() // BUCKET_SECONDS)
            rows.setdefault(short_host(host), [0] * n)[i] += count
        out[day] = {"start": start.strftime("%Y-%m-%d %H:%M:%S"),
                    "end": (start + timedelta(seconds=n * BUCKET_SECONDS)).strftime("%Y-%m-%d %H:%M:%S"),
                    "bucket": BUCKET_SECONDS, "hosts": rows}
    return out


def build(db_path: Path, out: Path = OUT) -> dict:
    db = connect(db_path)
    rules = load_rules()
    by_rule = {r.id: r for r in rules}
    alerts = detect(db, rules)
    days = {a["day"] for a in alerts}
    procs = ProcessIndex(db, days)
    findings = cluster(alerts, procs)
    incs = incidents(findings, procs)

    plan = yaml.safe_load((ROOT / "steps.yml").read_text())
    coverage = []
    for day, block in plan.items():
        for step in block["steps"]:
            lo, hi = step.get("window") or (None, None)
            evidence = [f for f in findings
                        if f["day"] == day and f["host"] in step["hosts"] and step["id"] in by_rule[f["rule_id"]].steps
                        and (lo is None or f["last"][11:19] >= lo) and (hi is None or f["first"][11:19] <= hi)]
            first = min((max(f["first"], f["first"][:11] + lo) if lo else f["first"] for f in evidence), default=None)
            coverage.append({**step, "day": day, "detected": bool(evidence),
                             "findings": [f["id"] for f in evidence], "first": first})

    hits = Counter(a["rule_id"] for a in alerts)
    rule_findings = Counter(f["rule_id"] for f in findings)
    rules_out = [{
        "id": r.id, "file": str(r.path.relative_to(ROOT)), "title": r.title, "level": r.level,
        "description": r.description, "tactics": r.tactics, "techniques": r.techniques, "steps": r.steps,
        "falsepositives": r.falsepositives, "yaml": r.source, "sql": r.sql,
        "hits": hits[r.id], "findings": rule_findings[r.id],
    } for r in rules]

    matrix = []
    fired = {t for f in findings for t in f["techniques"]}
    used = {t for r in rules for t in r.techniques}
    for tactic in TACTIC_ORDER:
        techs = sorted(t for t in used if tactic in (TECHNIQUES.get(t, {}).get("tactics") or []))
        matrix.append({"tactic": tactic, "techniques": [
            {"id": t, "name": TECHNIQUES[t]["name"], "fired": t in fired,
             "rules": [r.id for r in rules if t in r.techniques]} for t in techs]})

    findings_out = []
    for f in findings:
        e = f["event"]
        fields = {k: clip(v) for k, v in e.items()
                  if v not in (None, "") and k not in ("rule_id", "rule", "level", "techniques", "rowid")}
        findings_out.append({k: f[k] for k in ("id", "rule_id", "rule", "level", "techniques", "day", "host",
                                                 "process", "first", "last", "count")} | {"event": fields})

    for inc in incs:
        for node in inc["tree"]:
            node["cmd"] = clip(node.get("cmd"), 400)

    per_day = {d: c for d, c in db.execute("SELECT day, count(*) FROM events GROUP BY day")}
    per_host = Counter()
    for h, c in db.execute("SELECT Hostname, count(*) FROM events GROUP BY Hostname"):
        per_host[short_host(h)] += c
    stats = {
        "events": sum(per_day.values()), "events_per_day": per_day, "events_per_host": dict(per_host),
        "rules": len(rules), "alerts": len(alerts), "findings": len(findings), "incidents": len(incs),
        "steps": len(coverage), "steps_detected": sum(s["detected"] for s in coverage),
        "techniques_fired": len(fired), "techniques_in_rules": len({t for r in rules for t in r.techniques}),
        "levels": dict(Counter(f["level"] for f in findings)),
    }
    doc = {"stats": stats, "plan": {d: {"title": b["title"], "summary": b["summary"]} for d, b in plan.items()},
           "coverage": coverage, "rules": rules_out, "matrix": matrix, "findings": findings_out,
           "incidents": incs, "heat": heat(db, sorted(per_day))}
    out.mkdir(parents=True, exist_ok=True)
    (out / "afterglow.json").write_text(json.dumps(doc, separators=(",", ":"), default=str))
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", type=Path, default=ROOT / "data" / "events.db")
    a = ap.parse_args()
    doc = build(a.db)
    s = doc["stats"]
    print(f"{s['events']:,} events, {s['rules']} rules -> {s['alerts']:,} alerts -> {s['findings']} findings "
          f"-> {s['incidents']} incidents")
    print(f"emulation steps detected: {s['steps_detected']} of {s['steps']}")
    for step in doc["coverage"]:
        mark = "x" if step["detected"] else " "
        print(f"  [{mark}] {step['id']:5} {step['does'][:80]}")


if __name__ == "__main__":
    main()
