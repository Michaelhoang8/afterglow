"""Turn alerts into incidents an analyst can read.

1. Every alert is pinned to the process that caused it. Sysmon events carry
   a ProcessGuid. PowerShell script blocks carry only a process ID, which is
   resolved to the process with that ID that most recently started on the
   same computer.
2. Repeats collapse: the same rule firing on the same process becomes one
   alert with a count (an implant beaconing 348 times is one finding).
3. Each alerted process is traced up its family tree. The tree, with every
   ancestor kept, is the attack's storyline on that computer.
4. Alerts form one incident while they keep coming less than an hour apart,
   across computers. Here each day's emulation becomes one incident.
"""
from __future__ import annotations

import re
import sqlite3
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

from .engine import LEVELS

GAP_MINUTES = 60
# where a storyline starts: processes that launch everything a user or the system runs
SESSION_ROOTS = ("\\explorer.exe", "\\services.exe", "\\wininit.exe", "\\smss.exe", "\\svchost.exe", "\\winlogon.exe")

SECRET_PATTERNS = [
    # PsExec -p password / -p "password"
    (re.compile(r'(?i)(\s-p\s+)("[^"]*"|\S+)'), r"\1******"),
    # -Password "..." / -Password '...'
    (re.compile(r'(?i)(-Password\s+)("[^"]*"|\'[^\']*\'|\S+)'), r"\1******"),
    # net use ... /user:name password
    (re.compile(r'(?i)(/user:\S+\s+)("[^"]*"|\S+)'), r"\1******"),
    # ConvertTo-SecureString -String "..."
    (re.compile(r'(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]*"|\'[^\']*\')'), r"\1******"),
    # net user /add name password  and  net user name password /add
    (re.compile(r'(?i)(\bnet1?(?:\.exe)?"?\s+user\s+/add\s+\S+\s+)(\S+)'), r"\1******"),
    (re.compile(r'(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?!/)\S+\s+)(?!/)(\S+)(?=\s+/add)'), r"\1******"),
    # rar -hpPASSWORD
    (re.compile(r'(?i)(\s-hp)(\S+)'), r"\1******"),
    # pwd: / password = in emulation notes or scripts
    (re.compile(r'(?i)(\$password\s*=\s*)("[^"]*"|\'[^\']*\')'), r"\1******"),
]


def mask(text):
    """Hide passwords that attackers typed into command lines and scripts."""
    if not isinstance(text, str):
        return text
    for rx, repl in SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def _t(ts: str) -> datetime:
    return datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")


def short_host(h: str | None) -> str:
    return (h or "?").split(".")[0]


class ProcessIndex:
    """Process creations (Sysmon 1) for the hosts and days that have alerts."""

    def __init__(self, db: sqlite3.Connection, days: set[str]):
        self.by_guid: dict[str, dict] = {}
        self.by_pid: dict[tuple, list] = defaultdict(list)
        q = ("SELECT day, ts, Hostname, ProcessGuid, ParentProcessGuid, ProcessId, Image, CommandLine, User, "
             "ParentImage, ParentCommandLine, ParentProcessId, IntegrityLevel FROM events "
             "WHERE EventID=1 AND Channel='Microsoft-Windows-Sysmon/Operational' AND day IN (%s) ORDER BY ts"
             % ",".join("?" * len(days)))
        for row in db.execute(q, sorted(days)):
            day, ts, host, guid, pguid, pid, image, cmd, user, pimage, pcmd, ppid, integrity = row
            p = {"guid": guid, "parent": pguid, "pid": pid, "ts": ts, "host": short_host(host), "day": day,
                 "image": image, "cmd": cmd, "user": user, "integrity": integrity}
            self.by_guid[guid] = p
            self.by_pid[(p["host"], pid)].append((ts, guid))
            # remember parents even when their own start predates the recording
            if pguid and pguid not in self.by_guid:
                self.by_guid[pguid] = {"guid": pguid, "parent": None, "pid": ppid, "ts": None, "host": short_host(host),
                                       "day": day, "image": pimage, "cmd": pcmd, "user": None, "integrity": None,
                                       "inferred": True}

    def resolve_pid(self, host: str, pid, ts: str) -> str | None:
        starts = self.by_pid.get((host, pid))
        if not starts:
            return None
        i = bisect_right(starts, (ts, "￿"))
        return starts[i - 1][1] if i else None

    def lineage(self, guid: str) -> list[str]:
        """The process and its ancestors, up to and including the first session root."""
        chain, seen = [], set()
        while guid and guid in self.by_guid and guid not in seen:
            seen.add(guid)
            chain.append(guid)
            p = self.by_guid[guid]
            if (p["image"] or "").lower().endswith(SESSION_ROOTS) and len(chain) > 1:
                break
            guid = p["parent"]
        return chain


def process_of(alert: dict, procs: ProcessIndex) -> str | None:
    host = short_host(alert["Hostname"])
    if alert["EventID"] == 10:
        return alert.get("SourceProcessGuid")
    if alert.get("ProcessGuid"):
        return alert["ProcessGuid"]
    pid = alert.get("ExecutionProcessID") or alert.get("ProcessId")
    if pid:
        return procs.resolve_pid(host, pid, alert["ts"])
    return None


def cluster(alerts: list[dict], procs: ProcessIndex) -> list[dict]:
    """Collapse repeats of a rule on one process (or, with no process, one host) into one finding."""
    groups: dict[tuple, dict] = {}
    for a in alerts:
        guid = process_of(a, procs)
        host = short_host(a["Hostname"])
        key = (a["rule_id"], guid or host, a["day"])
        g = groups.get(key)
        if g is None:
            groups[key] = g = {"rule_id": a["rule_id"], "rule": a["rule"], "level": a["level"],
                               "techniques": a["techniques"], "day": a["day"], "host": host, "process": guid,
                               "first": a["ts"], "last": a["ts"], "count": 0, "event": a}
        g["count"] += 1
        g["last"] = max(g["last"], a["ts"])
    findings = sorted(groups.values(), key=lambda g: (g["first"], g["rule"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"F{i:03d}"
    return findings


def incidents(findings: list[dict], procs: ProcessIndex) -> list[dict]:
    out: list[dict] = []
    current: list[dict] = []
    for f in findings:
        if current and (_t(f["first"]) - _t(max(c["last"] for c in current))).total_seconds() > GAP_MINUTES * 60:
            out.append(current)
            current = []
        current.append(f)
    if current:
        out.append(current)

    result = []
    for n, group in enumerate(out, 1):
        nodes: dict[str, dict] = {}
        for f in group:
            if f["process"]:
                for guid in procs.lineage(f["process"]):
                    p = procs.by_guid[guid]
                    nodes.setdefault(guid, {**p, "findings": []})
                if f["process"] in nodes:
                    nodes[f["process"]]["findings"].append(f["id"])
        guids = set(nodes)
        for node in nodes.values():
            if node["parent"] not in guids:
                node["parent"] = None
        level = max((f["level"] for f in group), key=lambda l: LEVELS[l])
        techniques = sorted({t for f in group for t in f["techniques"]})
        result.append({
            "id": f"INC-{n:02d}",
            "day": group[0]["day"],
            "first": min(f["first"] for f in group),
            "last": max(f["last"] for f in group),
            "hosts": sorted({f["host"] for f in group}, key=lambda h: min(x["first"] for x in group if x["host"] == h)),
            "level": level,
            "findings": [f["id"] for f in group],
            "techniques": techniques,
            "tree": sorted(nodes.values(), key=lambda p: (p["ts"] or "", p["guid"])),
        })
    return result
