#!/usr/bin/env python3
"""Build ATT&CK coverage outputs from the rules' tags:
  coverage/navigator_layer.json   load in https://mitre-attack.github.io/attack-navigator/
  docs/index.html                 rule catalogue for GitHub Pages
"""
import html
import json
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LEVEL_SCORE = {"informational": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}


def load_rules():
    rules = []
    for p in sorted((ROOT / "rules").rglob("*.yml")):
        r = yaml.safe_load(p.read_text())
        tags = r.get("tags", [])
        r["_path"] = p.relative_to(ROOT).as_posix()
        r["_techniques"] = [t.split(".", 1)[1].upper() for t in tags if t.startswith("attack.t")]
        r["_tactics"] = [t.split(".", 1)[1] for t in tags
                         if t.startswith("attack.") and not t.startswith("attack.t")]
        rules.append(r)
    return rules


def navigator_layer(rules):
    by_tech = defaultdict(list)
    for r in rules:
        for t in r["_techniques"]:
            by_tech[t].append(r)
    techniques = [{
        "techniqueID": t,
        "score": max(LEVEL_SCORE.get(r.get("level"), 1) for r in rs),
        "comment": "; ".join(r["title"] for r in rs),
        "enabled": True,
    } for t, rs in sorted(by_tech.items())]
    return {
        "name": "Detection-as-Code coverage",
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "20"},
        "domain": "enterprise-attack",
        "description": f"{len(rules)} rules covering {len(by_tech)} techniques",
        "techniques": techniques,
        "gradient": {"colors": ["#fde68a", "#f97316", "#b91c1c"], "minValue": 1, "maxValue": 4},
        "showTacticRowBackground": True,
    }, by_tech


def html_page(rules, by_tech):
    rows = "\n".join(
        f"<tr><td>{html.escape(r['title'])}</td><td>{html.escape(r.get('level', ''))}</td>"
        f"<td>{html.escape(', '.join(r['_techniques']))}</td>"
        f"<td>{html.escape(', '.join(r['_tactics']))}</td>"
        f"<td><code>{html.escape(r['_path'])}</code></td></tr>" for r in rules)
    tactics = sorted({t for r in rules for t in r["_tactics"]})
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Detection Coverage</title>
<style>
:root{{--bg:#fff;--fg:#1f2328;--muted:#656d76;--line:#d0d7de;--head:#f6f8fa}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--muted:#8d96a0;--line:#30363d;--head:#161b22}}}}
body{{font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px 16px;background:var(--bg);color:var(--fg)}}
main{{max-width:1000px;margin:auto}}.stats{{display:flex;gap:24px;flex-wrap:wrap;color:var(--muted)}}
.stats b{{display:block;font-size:28px;color:var(--fg)}}
.wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;margin-top:24px}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{background:var(--head)}}code{{font-size:13px}}
</style></head><body><main>
<h1>Detection Coverage</h1>
<div class="stats"><div><b>{len(rules)}</b>rules</div><div><b>{len(by_tech)}</b>ATT&amp;CK techniques</div>
<div><b>{len(tactics)}</b>tactics</div></div>
<div class="wrap"><table><thead><tr><th>Rule</th><th>Level</th><th>Techniques</th><th>Tactics</th><th>File</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<p style="color:var(--muted)">Heatmap: load <code>coverage/navigator_layer.json</code> in MITRE ATT&amp;CK Navigator.</p>
</main></body></html>"""


def main():
    rules = load_rules()
    layer, by_tech = navigator_layer(rules)
    (ROOT / "coverage").mkdir(exist_ok=True)
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "coverage/navigator_layer.json").write_text(json.dumps(layer, indent=2))
    (ROOT / "docs/index.html").write_text(html_page(rules, by_tech))
    print(f"{len(rules)} rules, {len(by_tech)} techniques -> coverage/navigator_layer.json, docs/index.html")


if __name__ == "__main__":
    main()
