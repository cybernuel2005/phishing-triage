"""Folder-level CLI for phishing-triage."""

import argparse
from pathlib import Path
import sys

from phishing_triage.parser import parse_eml_bytes
from phishing_triage.report import render_evidence_html, write_triage_index
from phishing_triage.verdict import Verdict, evaluate_email

_RANK_ORDER = {"phishing": 0, "cannot tell": 1, "clean": 2}


def triage_folder(
    input_dir: Path,
    output_dir: Path,
    protected_domains: frozenset[str] = frozenset(),
) -> list[tuple[str, str, Verdict]]:
    """Triage all .eml files in input_dir and write HTML evidence pages to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    eml_files = sorted(input_dir.glob("*.eml"))
    results: list[tuple[str, str, Verdict]] = []

    for eml_path in eml_files:
        parsed = parse_eml_bytes(eml_path.read_bytes())
        verdict = evaluate_email(parsed, protected_domains=protected_domains)
        report_name = f"{eml_path.stem}.html"
        (output_dir / report_name).write_text(
            render_evidence_html(eml_path.name, parsed, verdict),
            encoding="utf-8",
        )
        results.append((eml_path.name, report_name, verdict))

    results.sort(key=lambda item: (_RANK_ORDER[item[2].label], item[0]))
    write_triage_index(output_dir, results)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-triage",
        description="Triage a folder of .eml files into a ranked HTML queue.",
    )
    parser.add_argument("input_dir", type=Path, help="Folder containing .eml files")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("triage-output"),
        help="Output folder for HTML evidence pages (default: triage-output)",
    )
    parser.add_argument(
        "--protect",
        action="append",
        default=[],
        help="Protected domain to check for lookalikes (repeatable)",
    )
    args = parser.parse_args(argv)

    if not args.input_dir.is_dir():
        print(f"Error: {args.input_dir} is not a directory", file=sys.stderr)
        return 1

    protected = frozenset(d.strip().lower() for d in args.protect if d.strip())
    results = triage_folder(args.input_dir, args.output_dir, protected_domains=protected)
    for eml_name, _, verdict in results:
        print(f"[{verdict.label.upper()}] {eml_name}: {'; '.join(verdict.reasons)}")
    print(f"Wrote {len(results)} evidence page(s) and index.html to {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
