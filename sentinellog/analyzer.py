"""Defensive parsing and analysis of Linux SSH authentication logs."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


_FAILED_PATTERNS = (
    re.compile(
        r"Failed password for (?:invalid user )?(?P<user>\S+) from "
        r"(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    ),
    re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) "
        r"port (?P<port>\d+)"
    ),
)
_SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: str | None
    outcome: str
    username: str
    source_ip: str
    source_port: int
    line_number: int


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    source_ip: str
    message: str
    evidence_count: int


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _extract_timestamp(line: str) -> str | None:
    match = _TIMESTAMP_PATTERN.search(line)
    if not match:
        return None
    return f"{match.group('month')} {int(match.group('day')):02d} {match.group('clock')}"


def parse_line(line: str, line_number: int) -> AuthEvent | None:
    """Parse one common OpenSSH authentication line; ignore other messages."""
    if "sshd" not in line:
        return None

    for pattern in _FAILED_PATTERNS:
        match = pattern.search(line)
        if match:
            source_ip = _valid_ip(match.group("ip"))
            if source_ip is None:
                return None
            return AuthEvent(
                timestamp=_extract_timestamp(line),
                outcome="failure",
                username=match.group("user"),
                source_ip=source_ip,
                source_port=int(match.group("port")),
                line_number=line_number,
            )

    match = _SUCCESS_PATTERN.search(line)
    if match:
        source_ip = _valid_ip(match.group("ip"))
        if source_ip is None:
            return None
        return AuthEvent(
            timestamp=_extract_timestamp(line),
            outcome="success",
            username=match.group("user"),
            source_ip=source_ip,
            source_port=int(match.group("port")),
            line_number=line_number,
        )

    return None


def parse_lines(lines: Iterable[str]) -> list[AuthEvent]:
    events = []
    for line_number, line in enumerate(lines, start=1):
        event = parse_line(line, line_number)
        if event is not None:
            events.append(event)
    return events


def analyze_events(events: list[AuthEvent], threshold: int = 5) -> dict:
    """Apply explainable heuristics to parsed authentication events."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    failures = Counter(e.source_ip for e in events if e.outcome == "failure")
    seen_failures: Counter[str] = Counter()
    failures_before_success: dict[str, int] = {}
    for event in events:
        if event.outcome == "failure":
            seen_failures[event.source_ip] += 1
        elif event.outcome == "success" and seen_failures[event.source_ip] > 0:
            failures_before_success[event.source_ip] = seen_failures[event.source_ip]

    findings = []
    for source_ip, count in sorted(failures.items()):
        if count >= threshold:
            findings.append(asdict(Finding(
                severity="high" if count >= threshold * 2 else "medium",
                category="repeated_ssh_failures",
                source_ip=source_ip,
                message=f"{count} failed SSH authentication attempts observed (threshold: {threshold}).",
                evidence_count=count,
            )))

    for source_ip, count in sorted(failures_before_success.items()):
        findings.append(asdict(Finding(
            severity="medium",
            category="failure_then_success",
            source_ip=source_ip,
            message=f"A successful SSH authentication followed {count} earlier failed attempt(s) from this address.",
            evidence_count=count,
        )))

    return {
        "summary": {
            "total_events": len(events),
            "failed_attempts": sum(failures.values()),
            "successful_attempts": sum(1 for e in events if e.outcome == "success"),
            "unique_source_ips": len({e.source_ip for e in events}),
            "findings": len(findings),
        },
        "failed_attempts_by_ip": dict(sorted(failures.items())),
        "events": [asdict(e) for e in events],
        "findings": findings,
        "metadata": {
            "tool": "SentinelLog",
            "heuristics": ["repeated_ssh_failures", "failure_then_success"],
            "threshold": threshold,
        },
    }


def analyze_file(path: str | Path, threshold: int = 5) -> dict:
    log_path = Path(path)
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        events = parse_lines(handle)
    result = analyze_events(events, threshold=threshold)
    result["metadata"]["source_file"] = log_path.name
    return result
