"""Self-contained HTML evidence page generator with strict escaping."""

import html
from pathlib import Path

from phishing_triage.parser import ParsedEmail
from phishing_triage.verdict import Verdict

_VERDICT_COLORS = {
    "phishing": "#b91c1c",
    "cannot tell": "#b45309",
    "clean": "#15803d",
}


def render_evidence_html(filename: str, parsed: ParsedEmail, verdict: Verdict) -> str:
    """Render a self-contained, escaped HTML evidence page for one .eml file."""
    esc = html.escape
    color = _VERDICT_COLORS[verdict.label]
    reasons_html = "".join(f"<li>{esc(r)}</li>" for r in verdict.reasons)
    urls_html = (
        "".join(f"<li><code>{esc(u)}</code></li>" for u in parsed.url_hosts)
        if parsed.url_hosts
        else "<li><em>None extracted</em></li>"
    )
    date_display = esc(parsed.date_raw) if parsed.date_raw else "<em>Missing</em>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Triage Evidence: {esc(filename)}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; color: #111827; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.65rem; border-radius: 4px; color: #fff; background: {color}; font-weight: 600; text-transform: uppercase; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
    th {{ width: 220px; color: #4b5563; }}
    code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 3px; }}
  </style>
</head>
<body>
  <h1>Triage Evidence: {esc(filename)}</h1>
  <p><span class="badge">{esc(verdict.label)}</span></p>
  <h2>Reasons</h2>
  <ul>{reasons_html}</ul>
  <h2>Headers</h2>
  <table>
    <tr><th>Subject</th><td>{esc(parsed.subject)}</td></tr>
    <tr><th>From</th><td><code>{esc(parsed.from_address)}</code></td></tr>
    <tr><th>Return-Path</th><td><code>{esc(parsed.return_path_address)}</code></td></tr>
    <tr><th>Mailing List</th><td>{"Yes" if parsed.is_mailing_list else "No"}</td></tr>
    <tr><th>Date (unverified)</th><td>{date_display}</td></tr>
    <tr><th>Top-most Authentication-Results</th><td><code>{esc(parsed.top_auth_results or "None")}</code></td></tr>
  </table>
  <h2>URL Hosts</h2>
  <ul>{urls_html}</ul>
</body>
</html>
"""


def write_triage_index(
    out_dir: Path,
    entries: list[tuple[str, str, Verdict]],
) -> Path:
    """Write a ranked index.html triage queue linking to each evidence page."""
    esc = html.escape
    rows = "".join(
        f"<tr><td><strong>{esc(v.label)}</strong></td>"
        f"<td><a href=\"{esc(report_name)}\">{esc(eml_name)}</a></td>"
        f"<td>{esc('; '.join(v.reasons))}</td></tr>"
        for eml_name, report_name, v in entries
    )
    index_path = out_dir / "index.html"
    index_path.write_text(
        f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Phishing Triage Queue</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid #e5e7eb; }}
  </style>
</head>
<body>
  <h1>Phishing Triage Queue ({len(entries)} messages)</h1>
  <table>
    <thead><tr><th>Verdict</th><th>Message</th><th>Reasons</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>
""",
        encoding="utf-8",
    )
    return index_path
