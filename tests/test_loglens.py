import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import loglens


class GenericParserTests(unittest.TestCase):
    def test_space_timestamp_and_level(self):
        entry = loglens.parse_line(
            "2026-12-20 10:15:00 ERROR Database connection failed")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.source_format, "generic")
        self.assertEqual(entry.level, "ERROR")
        self.assertEqual(entry.message, "Database connection failed")
        self.assertEqual(entry.timestamp.hour, 10)

    def test_iso_timestamp_bracketed_level(self):
        entry = loglens.parse_line(
            "2026-12-20T10:15:00.123+02:00 [WARN] Disk almost full")
        self.assertEqual(entry.level, "WARN")
        self.assertEqual(entry.message, "Disk almost full")

    def test_level_aliases_normalized(self):
        entry = loglens.parse_line(
            "2026-12-20 10:15:00 WARNING: careful")
        self.assertEqual(entry.level, "WARN")
        entry = loglens.parse_line(
            "2026-12-20 10:15:00 FATAL out of memory")
        self.assertEqual(entry.level, "CRITICAL")


class AccessParserTests(unittest.TestCase):
    LINE = ('192.168.1.10 - frank [20/Dec/2026:10:15:00 +0200] '
            '"GET /index.html HTTP/1.1" 200 1234 '
            '"https://example.com" "Mozilla/5.0"')

    def test_combined_access_line(self):
        entry = loglens.parse_line(self.LINE)
        self.assertEqual(entry.source_format, "access")
        self.assertEqual(entry.ip, "192.168.1.10")
        self.assertEqual(entry.method, "GET")
        self.assertEqual(entry.path, "/index.html")
        self.assertEqual(entry.status, 200)
        self.assertEqual(entry.level, "INFO")

    def test_5xx_maps_to_error(self):
        entry = loglens.parse_line(self.LINE.replace(" 200 ", " 503 "))
        self.assertEqual(entry.status, 503)
        self.assertEqual(entry.level, "ERROR")

    def test_4xx_maps_to_warn(self):
        entry = loglens.parse_line(self.LINE.replace(" 200 ", " 404 "))
        self.assertEqual(entry.level, "WARN")


class SyslogParserTests(unittest.TestCase):
    def test_syslog_line(self):
        entry = loglens.parse_line(
            "Dec 20 10:15:00 webserver sshd[1234]: "
            "Accepted password for razvan")
        self.assertEqual(entry.source_format, "syslog")
        self.assertEqual(entry.service, "sshd")
        self.assertEqual(entry.level, "INFO")
        self.assertIn("Accepted password", entry.message)

    def test_syslog_level_keyword_detected(self):
        entry = loglens.parse_line(
            "Dec 20 10:15:00 webserver kernel: ERROR disk failure on sda")
        self.assertEqual(entry.level, "ERROR")


class UnparsedTests(unittest.TestCase):
    def test_garbage_returns_none(self):
        self.assertIsNone(loglens.parse_line("just some random text"))
        self.assertIsNone(loglens.parse_line(""))
        self.assertIsNone(loglens.parse_line("   "))


class NormalizeMessageTests(unittest.TestCase):
    def test_ips_and_numbers_stripped(self):
        a = loglens.normalize_message(
            "Connection to 10.0.0.5:5432 failed after 3 retries")
        b = loglens.normalize_message(
            "Connection to 192.168.1.99:5432 failed after 7 retries")
        self.assertEqual(a, b)

    def test_uuid_and_hex_stripped(self):
        a = loglens.normalize_message(
            "Request 550e8400-e29b-41d4-a716-446655440000 "
            "failed id=0xDEADBEEF")
        self.assertIn("<uuid>", a)
        self.assertIn("<hex>", a)
        self.assertNotIn("550e8400", a)

    def test_quoted_strings_stripped(self):
        a = loglens.normalize_message("User 'alice' login failed")
        b = loglens.normalize_message("User 'bob' login failed")
        self.assertEqual(a, b)


SAMPLE = [
    "2026-12-20 10:01:00 INFO Service started",
    "2026-12-20 10:05:00 ERROR Connection to 10.0.0.5:5432 failed after 3 retries",
    "2026-12-20 10:06:00 ERROR Connection to 10.0.0.9:5432 failed after 5 retries",
    "2026-12-20 11:10:00 WARN Disk usage at 91 percent",
    "2026-12-20 11:15:00 CRITICAL Database unreachable",
    "this line is not a log line",
    "",
]


class AnalyzeTests(unittest.TestCase):
    def test_counts(self):
        report = loglens.analyze(SAMPLE)
        self.assertEqual(report.total_lines, 6)
        self.assertEqual(report.parsed_lines, 5)
        self.assertEqual(report.unparsed_lines, 1)
        self.assertEqual(report.by_level["ERROR"], 2)
        self.assertEqual(report.by_level["CRITICAL"], 1)
        self.assertEqual(report.by_level["INFO"], 1)

    def test_similar_errors_grouped(self):
        report = loglens.analyze(SAMPLE)
        top = report.top_errors[0]
        self.assertEqual(top["count"], 2)
        self.assertIn("<ip>", top["message"])
        self.assertIn("10.0.0.5", top["example"])

    def test_timeline_per_hour(self):
        report = loglens.analyze(SAMPLE)
        self.assertEqual(report.timeline["2026-12-20 10:00"], 3)
        self.assertEqual(report.timeline["2026-12-20 11:00"], 2)

    def test_level_filter(self):
        report = loglens.analyze(SAMPLE, level="CRITICAL")
        # Counts still cover everything...
        self.assertEqual(report.by_level["ERROR"], 2)
        # ...but breakdowns only include CRITICAL and above.
        self.assertEqual(len(report.top_errors), 1)
        self.assertEqual(report.top_errors[0]["message"],
                         "Database unreachable")

    def test_access_breakdown(self):
        lines = [
            '10.0.0.1 - - [20/Dec/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 100 "-" "ua"',
            '10.0.0.1 - - [20/Dec/2026:10:01:00 +0200] "GET /missing HTTP/1.1" 404 50 "-" "ua"',
            '10.0.0.2 - - [20/Dec/2026:10:02:00 +0200] "POST /login HTTP/1.1" 500 0 "-" "ua"',
            '10.0.0.1 - - [20/Dec/2026:10:03:00 +0200] "GET / HTTP/1.1" 200 100 "-" "ua"',
        ]
        report = loglens.analyze(lines)
        self.assertEqual(report.status_codes[200], 2)
        self.assertEqual(report.server_errors, 1)
        self.assertEqual(report.top_ips[0],
                         {"ip": "10.0.0.1", "count": 3})
        self.assertEqual(report.top_paths[0],
                         {"path": "/", "count": 2})

    def test_top_limit(self):
        lines = [
            f"2026-12-20 10:0{i}:00 ERROR failure kind {chr(97 + i)}"
            for i in range(5)
        ]
        # Letters differ, numbers normalized: 5 distinct groups.
        report = loglens.analyze(lines, top=2)
        self.assertEqual(len(report.top_errors), 2)


class CliTests(unittest.TestCase):
    def write_log(self, lines):
        f = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False)
        f.write("\n".join(lines))
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = loglens.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_text_output(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("By level:", out)
        self.assertIn("ERROR", out)
        self.assertIn("Top errors", out)

    def test_json_output(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli([path, "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["total_lines"], 6)
        self.assertEqual(data["by_level"]["ERROR"], 2)
        self.assertIn("access", data)

    def test_missing_file_nonzero_and_message(self):
        code, _, err = self.run_cli(["/nonexistent/nope.log"])
        self.assertNotEqual(code, 0)
        self.assertIn("cannot read", err)

    def test_multiple_files(self):
        a = self.write_log(SAMPLE[:2])
        b = self.write_log(SAMPLE[2:4])
        code, out, _ = self.run_cli([a, b, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 4)

    def test_stdin_dash(self):
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("\n".join(SAMPLE))
        try:
            code, out, _ = self.run_cli(["-", "--format", "json"])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["parsed_lines"], 5)

    def test_version_is_set(self):
        self.assertRegex(loglens.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
