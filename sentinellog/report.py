"""JSON and self-contained HTML report rendering."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def to_html(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    rows = []
    for item in report.get("findings", []):
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('severity', '')))}</td>"
            f"<td>{html.escape(str(item.get('category', '')))}</td>"
            f"<td><code>{html.escape(str(item.get('source_ip', '')))}</code></td>"
            f"<td>{html.escape(str(item.get('message', '')))}</td>"
            f"<td>{int(item.get('evidence_count', 0))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5">No findings detected.</td></tr>')

    metrics = [
        ("Events parsed", "total_events"),
        ("Failed attempts", "failed_attempts"),
        ("Successful attempts", "successful_attempts"),
        ("Unique source IPs", "unique_source_ips"),
        ("Findings", "findings"),
    ]
    cards = "".join(
        f'<div class="card"><span>{label}</span><strong>{int(summary.get(key, 0))}</strong></div>'
        for label, key in metrics
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelLog security report</title>
<style>
:root {{ color-scheme: dark; font-family: system-ui,sans-serif; }}
body {{ margin:0; padding:2rem; background:#101827; color:#e5edf7; }}
main {{ max-width:1100px; margin:auto; }} .muted {{ color:#9fb0c5; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:1rem; margin:2rem 0; }}
.card {{ padding:1rem; border:1px solid #2d4058; border-radius:12px; background:#172437; }}
.card span {{ display:block; color:#9fb0c5; }} .card strong {{ display:block; font-size:1.8rem; margin-top:.4rem; }}
table {{ width:100%; border-collapse:collapse; background:#172437; }}
th,td {{ text-align:left; padding:.8rem; border-bottom:1px solid #2d4058; vertical-align:top; }}
th {{ color:#9fb0c5; }} code {{ overflow-wrap:anywhere; }}
.notice {{ margin-top:2rem; padding:1rem; border-left:4px solid #d6a64f; background:#202b39; }}
</style></head><body><main>
<h1>SentinelLog</h1><p class="muted">Defensive Linux authentication log analysis</p>
<section class="cards">{cards}</section><h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Category</th><th>Source IP</th><th>Observation</th><th>Evidence</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="notice">Heuristic indicators are not proof of compromise. Validate findings against original logs before taking action.</p>
</main></body></html>"""


def write_reports(report: dict[str, Any], json_path: str | Path | None, html_path: str | Path | None) -> None:
    if json_path:
        Path(json_path).write_text(to_json(report) + "\n", encoding="utf-8")
    if html_path:
        Path(html_path).write_text(to_html(report), encoding="utf-8")
