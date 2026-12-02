# Datasets

Large log files are **not committed**. Fetch them with:

```bash
./tools/fetch_datasets.sh
```

| Folder | Source | Use |
|---|---|---|
| `EVTX-ATTACK-SAMPLES/` | github.com/sbousseaden/EVTX-ATTACK-SAMPLES | Attack logs organized by ATT&CK tactic (must_match tests) |
| `benign/` | Your own Windows export, or benign samples from OTRF Security-Datasets | Normal activity (must_not_match tests) |

To export a benign baseline on a Windows machine:

```powershell
wevtutil epl Security C:\temp\benign_security.evtx
wevtutil epl "Microsoft-Windows-Sysmon/Operational" C:\temp\benign_sysmon.evtx
```

Optional: OTRF Security-Datasets (github.com/OTRF/Security-Datasets) has full multi-step attack recordings (e.g. APT29 emulation), good for the incident reports. Download only the files you need.
