import json
import unittest

from sentinellog.analyzer import analyze_events, parse_line, parse_lines
from sentinellog.report import to_html, to_json


class SentinelLogTests(unittest.TestCase):
    def test_failed_password(self):
        line = "Nov 30 10:00:00 host sshd[123]: Failed password for admin from 203.0.113.10 port 5555 ssh2"
        event = parse_line(line, 1)
        self.assertIsNotNone(event)
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.source_ip, "203.0.113.10")
        self.assertEqual(event.username, "admin")

    def test_successful_ipv6_login(self):
        line = "Nov 30 10:01:00 host sshd[123]: Accepted publickey for alice from 2001:db8::1 port 2222 ssh2"
        event = parse_line(line, 2)
        self.assertIsNotNone(event)
        self.assertEqual(event.outcome, "success")
        self.assertEqual(event.source_ip, "2001:db8::1")

    def test_ignore_unrelated_line(self):
        self.assertIsNone(parse_line("Nov 30 10:00:00 host cron[1]: started", 1))

    def test_repeated_failures_threshold(self):
        lines = [
            f"Nov 30 10:00:0{i} host sshd[123]: Failed password for root from 203.0.113.8 port 4000 ssh2"
            for i in range(5)
        ]
        report = analyze_events(parse_lines(lines), threshold=5)
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["findings"][0]["category"], "repeated_ssh_failures")

    def test_success_after_failure(self):
        lines = [
            "Nov 30 10:00:00 host sshd[123]: Failed password for root from 203.0.113.9 port 4000 ssh2",
            "Nov 30 10:01:00 host sshd[123]: Accepted password for alice from 203.0.113.9 port 4000 ssh2",
        ]
        report = analyze_events(parse_lines(lines), threshold=5)
        self.assertTrue(any(f["category"] == "failure_then_success" for f in report["findings"]))

    def test_threshold_must_be_positive(self):
        with self.assertRaises(ValueError):
            analyze_events([], threshold=0)

    def test_json_and_html_reports(self):
        report = analyze_events([], threshold=5)
        self.assertEqual(json.loads(to_json(report))["summary"]["total_events"], 0)
        self.assertIn("<!doctype html>", to_html(report).lower())

    def test_html_escapes_log_values(self):
        line = "Nov 30 10:00:00 host sshd[123]: Failed password for <script> from 203.0.113.10 port 4000 ssh2"
        report = analyze_events(parse_lines([line]))
        self.assertNotIn("<script>", to_html(report))


if __name__ == "__main__":
    unittest.main()
