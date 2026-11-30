"""Command-line interface for SentinelLog."""

from __future__ import annotations

import argparse
from pathlib import Path

from sentinellog.analyzer import analyze_file
from sentinellog.report import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinellog",
        description="Defensively analyze Linux SSH authentication logs.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="analyze an authentication log")
    analyze.add_argument("logfile", type=Path, help="path to auth.log or secure log")
    analyze.add_argument("--threshold", type=int, default=5)
    analyze.add_argument("--json-out", help="write JSON report to this path")
    analyze.add_argument("--html-out", help="write HTML report to this path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.logfile.is_file():
        parser.error(f"log file not found: {args.logfile}")

    report = analyze_file(args.logfile, threshold=args.threshold)
    summary = report["summary"]
    print("SentinelLog analysis complete")
    print(f"Events parsed:       {summary['total_events']}")
    print(f"Failed attempts:     {summary['failed_attempts']}")
    print(f"Successful attempts: {summary['successful_attempts']}")
    print(f"Unique source IPs:   {summary['unique_source_ips']}")
    print(f"Findings:            {summary['findings']}")
    for finding in report["findings"]:
        print(f"[{finding['severity'].upper()}] {finding['source_ip']} - {finding['message']}")

    write_reports(report, args.json_out, args.html_out)
    if args.json_out:
        print(f"JSON report written: {args.json_out}")
    if args.html_out:
        print(f"HTML report written: {args.html_out}")
    return 0
