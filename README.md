# afterglow

**A security team only sees an attack through the logs it leaves behind. This
project takes the real Windows logs from a recorded two-day intrusion modelled
on APT29, a state-backed hacking group, and runs them through 48 detection
rules I wrote to catch it. It catches 45 of the 49 attack steps, and the page
says why the other four slipped through.**

[**Open the console →**](https://michaelhoang8.github.io/afterglow/)

![Exploring the intrusion in the console](docs/media/demo.webp)

## What's on the page

**The thermal timeline.** Each computer's log volume over the attack's half
hour, cold to warm, with every detection glowing on top. Hover a glow to see
what fired, and click it to see the evidence.

![Thermal timeline of day 1](docs/media/timeline.png)

**The attack, step by step.** Every step of the emulation plan, from the fake
document to the forged Golden Ticket, marked caught (with the rules and the
time) or missed (with the reason). A step only counts as caught when a rule
written for it fires on the right computer, in the right time window.

![Steps of day 1](docs/media/steps.png)

**What the analyst sees.** The 469 raw alerts become 91 findings and 2
incidents. Repeats are grouped: an implant beaconing 348 times is one finding.
Every finding is pinned to the process that caused it and traced up its family
tree, from Explorer opening the fake document all the way to Mimikatz on the
domain controller.

![The incident's process tree with a finding open](docs/media/incident.png)

**ATT&CK coverage and the rules.** The 54 MITRE ATT&CK techniques the rules
cover, and every rule with its Sigma source, the SQL it compiles to, and how
often it fired.

![ATT&CK coverage](docs/media/coverage.png)

## How it works

```
OTRF APT29 recordings ─▶ ingest ─▶ SQLite (783,367 events)
                                        │
rules/*.yml (Sigma) ─▶ pySigma ─▶ SQL ──┘─▶ alerts ─▶ correlate ─▶ findings, incidents
                                                                        │
steps.yml (the emulation plan) ─────────────────────────────▶ coverage ┴─▶ site/data
```

- **Data:** the APT29 day 1 and day 2 host logs from the
  [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) project
  (Sysmon, Windows Security, PowerShell script blocks), recorded while MITRE's
  ATT&CK Evaluations emulation plan ran against a four-computer Windows domain.
  `afterglow/ingest.py` loads every field of every event into one SQLite table.
  It uses the endpoint's own clock, because the collector's timestamp runs 3 to
  8 minutes late.
- **Rules:** 48 standard [Sigma](https://sigmahq.io) rules in `rules/`, one
  folder per tactic, each mapped to ATT&CK techniques and to the emulation steps
  it is meant to catch. pySigma compiles them, with its Sysmon and Windows
  pipelines, to SQL. All 48 run over the whole recording in about two seconds.
- **Correlation** (`afterglow/correlate.py`): each alert is pinned to a
  process. PowerShell script blocks carry only a process ID, so it is matched
  to the process with that ID that most recently started on the same machine.
  Repeats collapse into findings, the process lineage becomes the storyline, and
  alerts less than an hour apart form an incident.
- **Masking:** the attackers typed passwords into command lines (PsExec,
  `net use`, `net user /add`, and a WinRM helper). Everything published replaces
  them with `******`, and a test fails if any of them leak.

## Tests

```
$ python -m pytest -q
106 passed
```

- **Every rule against its own cases** (`tests/cases/`). Each rule has a real
  event from the recording that it must catch, and hand-written near-misses it
  must ignore: Defender scanning LSASS, a Run key for Teams, an installer
  writing to the Startup folder, and so on. These tests run without the dataset.
- **The whole recording** (`tests/test_dataset.py`). These check that:
  - exactly the four known steps are missed;
  - every rule fires;
  - there are no findings on the domain controller on day 1, when the attack
    never touched it;
  - each day becomes one critical incident, found within a minute;
  - the beacons collapse into one finding;
  - no password reaches the published data.

## The four misses

| Step | What happened | Why the rules don't see it |
|---|---|---|
| 2.B | Stolen zip sent out over the implant's connection | Host logs show the connection, not what went through it. That's a job for network monitoring. |
| 4.A | Tools unpacked into Program Files | Looks the same as normal admin work. A rule here would mostly flag real admins. |
| 6.A | Browser passwords read by a renamed tool | This Sysmon version did not record the original file name, and the password file had no audit rule. |
| 17.B | A document copied into a staging folder | Too ordinary to flag on its own. The zip that followed was caught. |

## Run it

```
pip install -r requirements.txt
python -m afterglow.ingest           # downloads the two recordings (57 MB zipped) into data/events.db
python -m afterglow.report           # runs the rules, writes site/data/afterglow.json
python -m pytest -q
python -m http.server -d site
```

## Honest scope

- The attack is a lab emulation, not a real breach: MITRE's APT29 plan, run by
  OTRF against test machines. The users and passwords belong to that lab.
- The rules were written knowing what happened. They are tuned to this
  recording and have only been checked for false alarms on this recording's
  background activity, not on a real network's normal traffic. The near-miss
  tests and the clean domain controller are a start, not proof.
- Coverage is scored against the emulation plan's steps using my own
  computer-and-time mapping (`steps.yml`), not MITRE's official evaluation
  criteria.
- Rule tags use Sigma's tactic names, including Defense Evasion. The coverage
  grid follows ATT&CK's current layout, where that tactic is split into Stealth
  and Defense Impairment.
- No live systems, no SIEM: the "SIEM" is SQLite, and the console is a static
  page.
