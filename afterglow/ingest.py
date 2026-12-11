"""Load the OTRF APT29 evaluation logs into SQLite.

The recordings come from the Open Threat Research Forge Security-Datasets
project: the host logs (Sysmon, Windows Security, PowerShell and others)
captured while MITRE's APT29 emulation plan ran against a small Windows
domain, day 1 and day 2.

Each event becomes one row of the `events` table. Every field in the
recording becomes a column, so a Sigma rule can name any Windows or Sysmon
field and the SQL it compiles to will find it.

usage: python -m afterglow.ingest [--zips DIR] [--db data/events.db]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sqlite3
import sys
import urllib.request
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/compound/apt29/{day}/apt29_evals_{day}_manual.zip"
DAYS = ("day1", "day2")
LAB_UTC_OFFSET = timedelta(hours=4)   # EDT -> UTC
SKIP = {"Message", "@version", "tags", "port", "host", "EventReceivedTime", "SourceModuleName",
        "SourceModuleType", "EventIdx", "EventCountTotal"}


# a few fields arrive spelled two ways (TargetProcessGUID / TargetProcessGuid);
# SQLite column names ignore case, so they share one column under Sysmon's spelling
CANONICAL = {"sourceprocessguid": "SourceProcessGuid", "targetprocessguid": "TargetProcessGuid",
             "ipaddress": "IpAddress"}


def column(name: str) -> str:
    c = re.sub(r"[^A-Za-z0-9_@]", "", name)
    return CANONICAL.get(c.lower(), c)


def event_time(e: dict) -> str:
    """UTC time the event happened, as 'YYYY-MM-DD HH:MM:SS.mmm'.

    Sysmon's UtcTime is exact to the millisecond. For other channels,
    EventTime is the endpoint's local clock, Eastern Daylight Time in this
    lab. @timestamp is not used: it is when the collector received the
    event, three to eight minutes late, which would scramble the timeline.
    """
    t = e.get("UtcTime")
    if t and re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", t):
        return t[:23]
    local = datetime.strptime(e["EventTime"], "%Y-%m-%d %H:%M:%S")
    return (local + LAB_UTC_OFFSET).strftime("%Y-%m-%d %H:%M:%S.000")


def records(zips: Path | None):
    for day in DAYS:
        if zips:
            data = (zips / f"apt29_evals_{day}_manual.zip").read_bytes()
        else:
            print(f"downloading {day} ...", file=sys.stderr)
            data = urllib.request.urlopen(SOURCE.format(day=day), timeout=600).read()
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            name = next(n for n in z.namelist() if n.endswith(".json"))
            with z.open(name) as fh:
                for line in io.TextIOWrapper(fh, encoding="utf-8"):
                    if line.strip():
                        yield day, json.loads(line)


def ingest(db_path: Path, zips: Path | None) -> int:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    db = sqlite3.connect(db_path)
    db.execute("PRAGMA journal_mode=OFF")
    db.execute("PRAGMA synchronous=OFF")
    db.execute("CREATE TABLE events (rowid INTEGER PRIMARY KEY, day TEXT, ts TEXT)")
    columns: dict[str, str] = {}
    batch: list[tuple] = []
    batch_cols: list[str] = []
    n = 0

    def flush():
        if not batch:
            return
        placeholders = ",".join("?" * (len(batch_cols) + 2))
        db.executemany(f'INSERT INTO events (day, ts, {",".join(chr(34) + c + chr(34) for c in batch_cols)}) '
                       f"VALUES ({placeholders})", batch)
        batch.clear()

    for day, e in records(zips):
        row = {}
        for k, v in e.items():
            if k in SKIP or v is None or v == "":
                continue
            c = column(k)
            if c in ("ts", "day", "rowid") or not c:
                continue
            row[c] = v if isinstance(v, (int, float)) else str(v)
        if row.get("Channel") == "security":
            row["Channel"] = "Security"
        fixed = {}
        for c, v in row.items():
            key = c.lower()
            if key not in columns:
                # NUMERIC affinity: "3" is stored and compared as the number 3, the way
                # a Sigma rule writes it, while paths and hex values stay text
                db.execute(f'ALTER TABLE events ADD COLUMN "{c}" NUMERIC')
                columns[key] = c
            fixed[columns[key]] = v
        row = fixed
        cols = sorted(row)
        if cols != batch_cols or len(batch) >= 5000:
            flush()
            batch_cols = cols
        batch.append((day, event_time(e), *[row[c] for c in cols]))
        n += 1
    flush()
    for c in ("ts", "Hostname", "EventID", "ProcessGuid", "ParentProcessGuid"):
        db.execute(f'CREATE INDEX "ix_{c}" ON events ("{c}")')
    db.commit()
    db.close()
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zips", type=Path, help="folder holding the two downloaded zips (default: download)")
    ap.add_argument("--db", type=Path, default=ROOT / "data" / "events.db")
    a = ap.parse_args()
    n = ingest(a.db, a.zips)
    print(f"{n:,} events -> {a.db}")


if __name__ == "__main__":
    main()
