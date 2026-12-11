"""Compile Sigma rules to SQL and run them against the event store.

Every rule in rules/ is a standard Sigma rule. pySigma compiles it, with the
Sysmon and Windows log-source pipelines, into one SQLite query against the
`events` table. A rule's hits become alerts.

Rules may carry one extra key, `related_steps`: the steps of the APT29
emulation plan the rule is meant to catch. The coverage report uses it.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# what an alert keeps from the event that triggered it
ALERT_FIELDS = ("rowid", "day", "ts", "Hostname", "Channel", "EventID", "ProcessGuid", "ParentProcessGuid",
                "SourceProcessGuid", "ProcessId", "ExecutionProcessID", "Image", "ParentImage", "CommandLine", "User",
                "TargetFilename", "TargetObject", "Details", "TargetImage", "SourceImage", "GrantedAccess",
                "DestinationIp", "DestinationPort", "ScriptBlockText", "ServiceName", "ServiceFileName",
                "Destination", "Consumer", "ObjectName", "SubjectUserName", "TargetUserName", "IpAddress")


@dataclass
class Rule:
    id: str
    title: str
    level: str
    description: str
    tags: list[str]
    steps: list[str]
    falsepositives: list[str]
    path: Path
    sql: str
    source: str
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)


def backend() -> sqliteBackend:
    return sqliteBackend(processing_pipeline=sysmon_pipeline() + windows_logsource_pipeline(), table="events")


def load_rules(folder: Path = RULES) -> list[Rule]:
    rules = []
    b = backend()
    for path in sorted(folder.rglob("*.yml")):
        source = path.read_text()
        doc = yaml.safe_load(source)
        steps = [str(s) for s in doc.pop("related_steps", [])]
        sql = b.convert(SigmaCollection.from_dicts([doc]))[0]
        tags = doc.get("tags", [])
        rules.append(Rule(
            id=str(doc["id"]), title=doc["title"], level=doc.get("level", "medium"),
            description=" ".join(doc.get("description", "").split()), tags=tags, steps=steps,
            falsepositives=doc.get("falsepositives", []), path=path, sql=sql, source=source,
            techniques=[t.split(".", 1)[1].upper() for t in tags if t.startswith("attack.t")],
            tactics=[t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not t.startswith("attack.t")],
        ))
    return rules


def connect(path) -> sqlite3.Connection:
    """Open an event store, with the REGEXP function Sigma's |re modifier compiles to."""
    db = sqlite3.connect(path)
    install_regexp(db)
    return db


def install_regexp(db: sqlite3.Connection) -> None:
    cache: dict[str, re.Pattern] = {}

    def regexp(pattern, value):
        if value is None:
            return False
        rx = cache.get(pattern) or cache.setdefault(pattern, re.compile(pattern))
        return rx.search(str(value)) is not None

    db.create_function("REGEXP", 2, regexp, deterministic=True)


def columns(db: sqlite3.Connection, table: str = "events") -> set[str]:
    return {r[1].lower() for r in db.execute(f'PRAGMA table_info("{table}")')}


def run_rule(db: sqlite3.Connection, rule: Rule, table_cols: set[str] | None = None) -> list[dict]:
    """Rows the rule matches, as dicts of ALERT_FIELDS. A field the data never has means no match."""
    cols = table_cols if table_cols is not None else columns(db)
    keep = ", ".join(f'"{c}"' if c.lower() in cols else f'NULL AS "{c}"' for c in ALERT_FIELDS)
    sql = rule.sql.replace("SELECT *", f"SELECT {keep}", 1) + " ORDER BY ts"
    try:
        cur = db.execute(sql)
    except sqlite3.OperationalError as e:
        if "no such column" in str(e):
            return []
        raise
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row)) for row in cur]


def detect(db: sqlite3.Connection, rules: list[Rule]) -> list[dict]:
    """All alerts, oldest first."""
    cols = columns(db)
    alerts = []
    for rule in rules:
        for hit in run_rule(db, rule, cols):
            hit["rule_id"] = rule.id
            hit["rule"] = rule.title
            hit["level"] = rule.level
            hit["techniques"] = rule.techniques
            alerts.append(hit)
    alerts.sort(key=lambda a: (a["ts"], a["rowid"]))
    return alerts
