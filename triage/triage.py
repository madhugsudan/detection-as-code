#!/usr/bin/env python3
"""Triage CLI: run all rules on a log file or folder, then build an incident
timeline with ATT&CK mapping and extracted IOCs, written as a Markdown report.

Usage:
  python triage/triage.py --logs path/to/logs.evtx --out out/report.md
  python triage/triage.py --from-json chainsaw_output.json --out out/report.md

Optional enrichment: set VT_API_KEY / ABUSEIPDB_API_KEY env vars (TODO, see enrich()).
"""
import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from chainsaw_util import ROOT, hunt  # noqa: E402

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def event_fields(det):
    """Flatten the Windows event inside a chainsaw detection into one dict."""
    doc = det.get("document", {}).get("data", {})
    ev = doc.get("Event", doc)
    fields = dict(ev.get("System", {}) or {})
    for section in ("EventData", "UserData"):
        data = ev.get(section) or {}
        if not isinstance(data, dict):
            continue
        # UserData nests fields one level down, e.g. UserData.LogFileCleared.SubjectUserName
        for k, v in data.items():
            if isinstance(v, dict) and not k.endswith("_attributes"):
                fields.update(v)
            elif not k.endswith("_attributes"):
                fields[k] = v
    return fields


def host_of(f):
    return f.get("Computer") or f.get("Hostname") or "unknown-host"


def user_of(f):
    for k in ("User", "SubjectUserName", "TargetUserName"):
        if f.get(k):
            return f[k]
    return "-"


def summary_of(f):
    for k in ("CommandLine", "Image", "SourceImage", "TargetImage"):
        if f.get(k):
            return str(f[k])[:160]
    return ""


def extract_iocs(dets):
    ips, hashes = Counter(), Counter()
    for d in dets:
        blob = json.dumps(d.get("document", {}))
        for ip in IP_RE.findall(blob):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (addr.is_loopback or addr.is_unspecified or addr.is_link_local):
                ips[ip] += 1
        for h in HASH_RE.findall(blob):
            hashes[h.lower()] += 1
    return ips, hashes


def enrich(ips, hashes):
    """TODO: look up IPs on AbuseIPDB and hashes on VirusTotal (free API keys).
    Return {ioc: "verdict text"}. Never send internal/private IPs."""
    return {}


def techniques(det):
    return [t.split(".", 1)[1].upper() for t in det.get("tags", []) or []
            if t.startswith("attack.t")]


def build_report(dets, source):
    dets = sorted(dets, key=lambda d: d.get("timestamp", ""))
    by_host = defaultdict(list)
    for d in dets:
        by_host[host_of(event_fields(d))].append(d)
    rules = Counter(d.get("name", "?") for d in dets)
    techs = sorted({t for d in dets for t in techniques(d)})
    ips, hashes = extract_iocs(dets)
    verdicts = enrich(ips, hashes)

    lines = [f"# Triage report: `{source}`", "",
             "## Summary", "",
             f"- **Detections:** {len(dets)} from {len(rules)} rules",
             f"- **Hosts:** {', '.join(sorted(by_host)) or 'none'}",
             f"- **ATT&CK techniques:** {', '.join(techs) or 'none'}",
             f"- **First / last event:** {dets[0].get('timestamp', '?') if dets else '-'} / "
             f"{dets[-1].get('timestamp', '?') if dets else '-'}", "",
             "## Rules fired", "", "| Rule | Level | Hits |", "|---|---|---|"]
    levels = {d.get("name"): d.get("level", "") for d in dets}
    for name, n in sorted(rules.items(), key=lambda x: (LEVEL_ORDER.get(levels[x[0]], 9), -x[1])):
        lines.append(f"| {name} | {levels[name]} | {n} |")

    for host, hd in sorted(by_host.items()):
        lines += ["", f"## Timeline: {host}", "",
                  "| Time | Rule | ATT&CK | User | Detail |", "|---|---|---|---|---|"]
        for d in hd:
            f = event_fields(d)
            detail = summary_of(f).replace("|", "\\|")
            lines.append(f"| {d.get('timestamp', '')} | {d.get('name', '')} | "
                         f"{', '.join(techniques(d))} | {user_of(f)} | `{detail}` |")

    lines += ["", "## IOCs", ""]
    if not ips and not hashes:
        lines.append("None extracted.")
    for ip, n in ips.most_common():
        lines.append(f"- IP `{ip}` ({n}x) {verdicts.get(ip, '')}")
    for h, n in hashes.most_common(20):
        lines.append(f"- Hash `{h}` ({n}x) {verdicts.get(h, '')}")

    lines += ["", "## Analyst notes", "",
              "- [ ] True positive / false positive?",
              "- [ ] Initial access vector:",
              "- [ ] Scope (other hosts/users affected):",
              "- [ ] Containment and remediation:", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--logs", help=".evtx file or folder to hunt")
    src.add_argument("--from-json", help="existing chainsaw --json output")
    ap.add_argument("--rules", default=str(ROOT / "rules"))
    ap.add_argument("--out", default=str(ROOT / "out/report.md"))
    args = ap.parse_args()

    if args.logs:
        dets, source = hunt(args.logs, args.rules), args.logs
    else:
        dets, source = json.loads(Path(args.from_json).read_text()), args.from_json
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_report(dets, source))
    print(f"{len(dets)} detections -> {out}")


if __name__ == "__main__":
    main()
