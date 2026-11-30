# SentinelLog

A lightweight Python CLI tool for defensive analysis of Linux SSH authentication logs.

SentinelLog parses common OpenSSH authentication events, identifies repeated failed SSH attempts, highlights a successful login that follows earlier failures from the same IP in the supplied log, and exports JSON and standalone HTML reports.

> Defensive scope: reads local log files and creates reports only. It does not scan networks, attempt logins, block addresses, or change system configuration.

## Features
- Parse common OpenSSH "Failed password", "Invalid user", and "Accepted" messages.
- Count failed SSH authentication attempts by source IP.
- Flag successful authentication after earlier failures from the same IP.
- Generate JSON and HTML reports.
- Include synthetic sample data and automated tests.
- Python 3.10+; runtime uses only the standard library.

## Quick start
```bash
git clone https://github.com/Achraf23f/sentinellog.git
cd sentinellog
python -m sentinellog --help
python -m sentinellog analyze sample_logs/auth.log --json-out report.json --html-out report.html
```

Analyze a system log (permissions may be required):
```bash
python -m sentinellog analyze /var/log/auth.log --threshold 5 --json-out report.json --html-out report.html
```
On some Linux distributions the file is `/var/log/secure`.

## Detection logic
1. Repeated failures: flag an IP when its failure count is greater than or equal to the threshold (default 5).
2. Failure followed by success: flag a successful login when an earlier failed attempt from the same source IP appears earlier in the supplied file.

These are heuristic indicators, not proof of compromise. NAT, shared addresses, incomplete logs, log rotation, and clock differences can affect interpretation. Findings require human validation.

## Project structure
```text
sentinellog/
├── sentinellog/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   ├── cli.py
│   └── report.py
├── sample_logs/auth.log
├── tests/test_analyzer.py
├── .github/workflows/tests.yml
├── LICENSE
├── pyproject.toml
└── README.md
```

## Tests
```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

## Limitations
- Supports a useful subset of OpenSSH/PAM messages, not every custom log format.
- Does not correlate multiple hosts or log files.
- Does not perform geolocation, threat-intelligence lookups, or automatic response.
- Uses simple heuristics; validate findings against source logs.

## Roadmap
- [ ] Add systemd journal export support.
- [ ] Add configurable time-window correlation.
- [ ] Add CSV output.
- [ ] Add allowlists for trusted internal addresses.
- [ ] Expand parser fixtures for Debian/Ubuntu and RHEL-family variants.

## License
MIT. See [LICENSE](LICENSE).
