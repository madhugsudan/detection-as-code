# Detection-as-Code

Sigma detection rules for Windows attacks, **automatically tested in CI** against real attack logs, converted to Splunk and Elastic queries, mapped to MITRE ATT&CK, and paired with a Python triage tool that turns detections into incident timelines.

```
attack datasets ─▶ Sigma rules ─▶ CI tests (Chainsaw) ─▶ Splunk / Elastic queries
                                       │
                                       ├─▶ ATT&CK coverage heatmap + Pages dashboard
                                       └─▶ triage CLI ─▶ incident reports
```

## Repository layout
| Path | Contents |
|---|---|
| `rules/` | Sigma rules, one per behavior, tagged with ATT&CK |
| `tests/` | One `*.test.yml` per rule: samples it must and must not fire on |
| `datasets/` | Attack and benign logs (fetched, not committed) |
| `tools/` | Test runner, coverage builder, Chainsaw and dataset installers |
| `triage/` | Triage CLI that builds an incident report from detections |
| `coverage/` | Generated ATT&CK Navigator layer |
| `docs/` | Generated GitHub Pages dashboard |
| `incident-reports/` | Written investigations (start from `TEMPLATE.md`) |

## Quick start
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
./tools/install_chainsaw.sh      # ~20 MB
./tools/fetch_datasets.sh        # ~300 MB
python tools/run_tests.py        # test every rule
python tools/coverage.py         # build heatmap + dashboard
python triage/triage.py --logs "datasets/EVTX-ATTACK-SAMPLES/Credential Access" --out out/report.md
```

## Adding a detection
1. Find a sample: `python tools/find_samples.py lsass`
2. Write `rules/windows/<name>.yml` (copy an existing rule; generate a new UUID for `id`)
3. Write `tests/<name>.test.yml` pointing at the attack sample and a benign sample
4. `sigma check rules/ && python tools/run_tests.py`
5. Commit; CI re-runs everything and refreshes the dashboard

## Detections
| Rule | ATT&CK | Level |
|---|---|---|
| Encoded PowerShell Command Line | T1059.001, T1027 | high |
| LSASS Memory Access for Credential Dumping | T1003.001 | high |
| Windows Security Event Log Cleared | T1685.005 | high |
| Scheduled Task Created via schtasks.exe | T1053.005 | medium |
| Registry Run Key Persistence | T1547.001 | medium |
| Suspicious Service Installed | T1543.003, T1569.002 | high |
| Member Added to Local Administrators Group | T1098.007 | high |

## Results
_Fill in as you go: number of rules, techniques covered, false positives found and tuned, screenshot of the Navigator heatmap._
