import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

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
    LINE = ('192.0.2.10 - frank [20/Dec/2026:10:15:00 +0200] '
            '"GET /index.html HTTP/1.1" 200 1234 '
            '"https://example.com" "Mozilla/5.0"')

    def test_combined_access_line(self):
        entry = loglens.parse_line(self.LINE)
        self.assertEqual(entry.source_format, "access")
        self.assertEqual(entry.ip, "192.0.2.10")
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
            "Accepted password for operator")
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
            "Connection to 192.0.2.99:5432 failed after 7 retries")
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


class GrepTests(unittest.TestCase):
    """--grep TEXT: case-insensitive substring filter (0.1.3)."""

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

    def test_filters_before_analysis_case_insensitive(self):
        for needle in ("connection", "CONNECTION", "CoNnEcTiOn"):
            report = loglens.analyze(SAMPLE, grep=needle)
            # Only the two matching lines exist for the report:
            # counts, levels and timeline cover the subset alone.
            self.assertEqual(report.total_lines, 2, needle)
            self.assertEqual(report.parsed_lines, 2, needle)
            self.assertEqual(report.unparsed_lines, 0, needle)
            self.assertEqual(report.by_level["ERROR"], 2, needle)
            self.assertEqual(report.by_level["INFO"], 0, needle)
            self.assertEqual(report.top_errors[0]["count"], 2, needle)
            self.assertEqual(
                report.timeline, {"2026-12-20 10:00": 2}, needle)

    def test_no_match_is_clean_empty_report(self):
        report = loglens.analyze(SAMPLE, grep="no-such-text-xyz")
        self.assertEqual(report.total_lines, 0)
        self.assertEqual(report.parsed_lines, 0)
        self.assertEqual(report.unparsed_lines, 0)
        self.assertEqual(
            [report.by_level[level] for level in loglens.LEVELS],
            [0, 0, 0, 0, 0])
        self.assertEqual(report.top_errors, [])
        self.assertEqual(report.timeline, {})
        self.assertEqual(report.top_ips, [])
        self.assertEqual(report.top_paths, [])
        self.assertEqual(report.server_errors, 0)
        text = loglens.format_text(report)
        self.assertIn("Lines: 0 (parsed 0, unparsed 0)", text)
        self.assertNotIn("Top errors", text)
        data = report.to_dict()
        self.assertEqual(data["total_lines"], 0)
        self.assertEqual(data["access"]["status_codes"], {})

    def test_grep_is_substring_not_regex(self):
        # "." is literal: "connection.to" must not match
        # "Connection to ...", while the literal IP text does.
        self.assertEqual(
            loglens.analyze(SAMPLE, grep="connection.to").total_lines,
            0)
        report = loglens.analyze(SAMPLE, grep="10.0.0.5")
        self.assertEqual(report.total_lines, 1)
        self.assertIn("10.0.0.5", report.top_errors[0]["example"])

    def test_grep_matches_unparsed_lines_too(self):
        # The filter runs before parsing, so an unparsed line that
        # contains the text is counted (as unparsed), not dropped.
        report = loglens.analyze(SAMPLE, grep="not a log")
        self.assertEqual(report.total_lines, 1)
        self.assertEqual(report.parsed_lines, 0)
        self.assertEqual(report.unparsed_lines, 1)

    def test_grep_combines_with_level(self):
        report = loglens.analyze(
            SAMPLE, grep="connection", level="CRITICAL")
        # Grep subset is the whole input for the counts...
        self.assertEqual(report.total_lines, 2)
        self.assertEqual(report.by_level["ERROR"], 2)
        # ...and --level still gates the breakdowns within it.
        self.assertEqual(report.top_errors, [])
        self.assertEqual(report.timeline, {})
        report = loglens.analyze(
            SAMPLE, grep="database", level="ERROR")
        self.assertEqual(report.total_lines, 1)
        self.assertEqual(report.by_level["CRITICAL"], 1)
        self.assertEqual(
            report.top_errors[0]["message"], "Database unreachable")

    def test_grep_on_access_logs(self):
        lines = [
            '192.0.2.1 - - [20/Dec/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 100 "-" "ua"',
            '192.0.2.2 - - [20/Dec/2026:10:02:00 +0200] "POST /login HTTP/1.1" 500 0 "-" "ua"',
        ]
        report = loglens.analyze(lines, grep="/LOGIN")
        self.assertEqual(report.total_lines, 1)
        self.assertEqual(report.status_codes[500], 1)
        self.assertEqual(report.server_errors, 1)
        self.assertEqual(report.top_ips,
                         [{"ip": "192.0.2.2", "count": 1}])
        self.assertEqual(report.top_paths,
                         [{"path": "/login", "count": 1}])

    def test_empty_grep_matches_everything(self):
        # "" is a substring of every line; blank lines stay skipped.
        report = loglens.analyze(SAMPLE, grep="")
        self.assertEqual(report.total_lines, 6)
        self.assertEqual(report.parsed_lines, 5)

    def test_cli_grep_with_json(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli(
            [path, "--grep", "DISK", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["total_lines"], 1)
        self.assertEqual(data["by_level"]["WARN"], 1)
        self.assertEqual(data["by_level"]["ERROR"], 0)

    def test_cli_grep_level_and_json_combined(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli(
            [path, "--grep", "connection", "--level", "error",
             "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["total_lines"], 2)
        self.assertEqual(data["top_errors"][0]["count"], 2)

    def test_cli_grep_no_match_text_and_json_exit_zero(self):
        path = self.write_log(SAMPLE)
        code, out, err = self.run_cli([path, "--grep", "zzz-nothing"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Lines: 0 (parsed 0, unparsed 0)", out)
        self.assertIn("By level:", out)
        self.assertNotIn("Top errors", out)
        code, out, _ = self.run_cli(
            [path, "--grep", "zzz-nothing", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 0)


class GzipInputTests(unittest.TestCase):
    """Direct .gz input, decompressed transparently (0.3.0)."""

    def write_bytes(self, data, suffix):
        f = tempfile.NamedTemporaryFile(
            "wb", suffix=suffix, delete=False)
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = loglens.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_gz_analyzed_identically_to_plain(self):
        text = "\n".join(SAMPLE) + "\n"
        plain = self.write_bytes(text.encode("utf-8"), ".log")
        packed = self.write_bytes(
            gzip.compress(text.encode("utf-8")), ".log.gz")
        code_plain, out_plain, _ = self.run_cli(
            [plain, "--format", "json"])
        code_gz, out_gz, err_gz = self.run_cli(
            [packed, "--format", "json"])
        self.assertEqual(code_plain, 0)
        self.assertEqual(code_gz, 0)
        self.assertEqual(err_gz, "")
        self.assertEqual(json.loads(out_gz), json.loads(out_plain))
        self.assertEqual(json.loads(out_gz)["total_lines"], 6)
        # Text output is identical too, not just the JSON.
        self.assertEqual(self.run_cli([packed])[1],
                         self.run_cli([plain])[1])

    def test_gz_detected_by_magic_and_uppercase_extension(self):
        text = "\n".join(SAMPLE) + "\n"
        blob = gzip.compress(text.encode("utf-8"))
        for suffix in (".log", ".LOG.GZ"):
            path = self.write_bytes(blob, suffix)
            code, out, _ = self.run_cli([path, "--format", "json"])
            self.assertEqual(code, 0, suffix)
            self.assertEqual(json.loads(out)["parsed_lines"], 5,
                             suffix)

    def test_plain_and_gz_files_mix(self):
        text = "\n".join(SAMPLE) + "\n"
        plain = self.write_bytes(text.encode("utf-8"), ".log")
        packed = self.write_bytes(
            gzip.compress(text.encode("utf-8")), ".log.gz")
        code, out, _ = self.run_cli(
            [plain, packed, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 12)

    def test_corrupt_gz_is_clean_error_exit_2(self):
        text = ("\n".join(SAMPLE) + "\n").encode("utf-8")
        blob = gzip.compress(text)
        cases = {
            "truncated": blob[:len(blob) // 2],
            "not gzip at all": text,
            "empty": b"",
            "bad crc": blob[:-8] + b"\x00\x00\x00\x00" + blob[-4:],
        }
        for name, data in cases.items():
            path = self.write_bytes(data, ".log.gz")
            code, out, err = self.run_cli([path, "--format", "json"])
            self.assertEqual(code, 2, name)
            self.assertEqual(out, "", name)
            self.assertIn("cannot read", err, name)
            self.assertIn(path, err, name)
            self.assertIn("invalid or truncated gzip file", err,
                          name)
            self.assertNotIn("Traceback", err, name)
            self.assertNotIn("Errno", err, name)

    def test_valid_gz_of_empty_log_is_empty_report(self):
        path = self.write_bytes(gzip.compress(b""), ".log.gz")
        code, out, _ = self.run_cli([path, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 0)

    def test_plain_input_unchanged(self):
        text = "\n".join(SAMPLE) + "\n"
        plain = self.write_bytes(text.encode("utf-8"), ".log")
        code, out, err = self.run_cli([plain, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["total_lines"], 6)
        self.assertEqual(json.loads(out)["parsed_lines"], 5)

    def test_stdin_is_not_decompressed(self):
        # Stdin stays plain text: gzip bytes piped in are not
        # decompressed, they just do not parse as log lines.
        class FakeStdin:
            buffer = io.BytesIO(gzip.compress(
                ("\n".join(SAMPLE) + "\n").encode("utf-8")))

        old_stdin = sys.stdin
        sys.stdin = FakeStdin()
        try:
            code, out, _ = self.run_cli(["-", "--format", "json"])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["parsed_lines"], 0)


class FakeTty(io.StringIO):
    def isatty(self):
        return True


class BannerTests(unittest.TestCase):
    """Banner/color are interactive-only dressing (0.1.2)."""

    def write_log(self, lines):
        f = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False)
        f.write("\n".join(lines))
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def run_cli_tty(self, argv, env=None):
        out, err = FakeTty(), io.StringIO()
        clean_env = {k: v for k, v in os.environ.items()
                     if k != "NO_COLOR"}
        clean_env.update(env or {})
        with mock.patch.dict(os.environ, clean_env, clear=True), \
                redirect_stdout(out), redirect_stderr(err):
            code = loglens.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_banner_is_ascii_art_4_to_6_lines(self):
        lines = loglens.BANNER.splitlines()
        self.assertTrue(4 <= len(lines) <= 6)
        loglens.BANNER.encode("ascii")  # no emoji / unicode art
        self.assertIn(loglens.__version__, loglens.render_banner())
        self.assertNotIn("\x1b", loglens.render_banner())
        self.assertIn("\x1b", loglens.render_banner(color=True))

    def test_should_show_banner_interactive_only(self):
        tty, pipe = FakeTty(), io.StringIO()
        self.assertTrue(loglens.should_show_banner(tty, environ={}))
        self.assertFalse(loglens.should_show_banner(pipe, environ={}))
        self.assertFalse(loglens.should_show_banner(
            tty, no_banner=True, environ={}))
        self.assertFalse(loglens.should_show_banner(
            tty, quiet=True, environ={}))
        self.assertFalse(loglens.should_show_banner(
            tty, output_format="json", environ={}))
        # NO_COLOR suppresses at any value, including empty.
        for value in ("1", ""):
            self.assertFalse(loglens.should_show_banner(
                tty, environ={"NO_COLOR": value}))

    def test_should_use_color_tty_and_no_color(self):
        tty, pipe = FakeTty(), io.StringIO()
        self.assertTrue(loglens.should_use_color(tty, environ={}))
        self.assertFalse(loglens.should_use_color(pipe, environ={}))
        self.assertFalse(loglens.should_use_color(
            tty, environ={"NO_COLOR": "1"}))
        self.assertFalse(loglens.should_use_color(
            tty, output_format="json", environ={}))

    def test_tty_run_shows_banner_and_color(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli_tty([path])
        self.assertEqual(code, 0)
        self.assertIn(loglens.BANNER.splitlines()[4], out)
        self.assertIn("\x1b[", out)
        self.assertIn("By level", out)

    def test_tty_no_banner_flag_suppresses_banner_only(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli_tty([path, "--no-banner"])
        self.assertEqual(code, 0)
        self.assertNotIn("log file analyzer", out)
        self.assertIn("By level", out)

    def test_tty_no_color_suppresses_banner_and_color(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli_tty(
            [path], env={"NO_COLOR": "1"})
        self.assertEqual(code, 0)
        self.assertNotIn("log file analyzer", out)
        self.assertNotIn("\x1b", out)
        self.assertIn("By level", out)

    def test_tty_json_has_no_banner_or_color(self):
        path = self.write_log(SAMPLE)
        code, out, _ = self.run_cli_tty([path, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 6)
        self.assertNotIn("\x1b", out)

    def test_piped_run_has_no_banner_or_color(self):
        path = self.write_log(SAMPLE)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = loglens.main([path, "--no-banner"])
        self.assertEqual(code, 0)
        self.assertNotIn("log file analyzer", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("By level:", out.getvalue())

    def test_windows_ansi_enable_never_raises(self):
        loglens._enable_windows_ansi()  # no-op off Windows


class PresentationTests(unittest.TestCase):
    def test_plain_format_is_unchanged_shape(self):
        text = loglens.format_text(loglens.analyze(SAMPLE))
        self.assertTrue(text.startswith("Lines: 6 (parsed 5, "
                                        "unparsed 1)"))
        self.assertIn("By level:\n  DEBUG    0", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("─", text)

    def test_fancy_format_sections_symbols_and_color(self):
        report = loglens.analyze(SAMPLE)
        text = loglens.format_text(report, fancy=True)
        self.assertIn("── Summary ", text)
        self.assertIn("── By level ", text)
        self.assertIn("✖ ERROR", text)
        self.assertIn("█", text)
        self.assertNotIn("\x1b", text)
        colored = loglens.format_text(report, fancy=True, color=True)
        self.assertIn("\x1b[", colored)

    def test_fancy_ascii_fallback_is_pure_ascii(self):
        text = loglens.format_text(
            loglens.analyze(SAMPLE), fancy=True, unicode_ok=False)
        text.encode("ascii")
        self.assertIn("-- By level ", text)
        self.assertIn("x ERROR", text)

    def test_fancy_still_strips_control_chars(self):
        report = loglens.analyze(
            ["2026-12-20 10:15:00 ERROR \x1b[31mRED\x1b[0m"])
        text = loglens.format_text(report, fancy=True)
        self.assertNotIn("\x1b", text)
        self.assertIn("RED", text)


class EdgeCaseRegressionTests(unittest.TestCase):
    """Regressions for bugs found by probing edge cases (0.1.1)."""

    def write_bytes(self, data):
        f = tempfile.NamedTemporaryFile(
            "wb", suffix=".log", delete=False)
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = loglens.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_bom_first_line_parsed(self):
        entry = loglens.parse_line(
            "\ufeff2026-12-20 10:15:00 ERROR bom")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.level, "ERROR")
        path = self.write_bytes(
            b"\xef\xbb\xbf2026-12-20 10:15:00 ERROR bom\n")
        code, out, _ = self.run_cli([path, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["parsed_lines"], 1)

    def test_lowercase_z_and_hour_only_offset_have_timestamp(self):
        for line in ("2026-12-20T10:15:00z ERROR x",
                     "2026-12-20T10:15:00+02 ERROR x"):
            entry = loglens.parse_line(line)
            self.assertIsNotNone(entry, line)
            self.assertIsNotNone(entry.timestamp, line)
            self.assertEqual(entry.timestamp.hour, 10)

    def test_level_with_empty_message_parsed(self):
        for line in ("2026-12-20 10:15:00 ERROR",
                     "2026-12-20 10:15:00 [ERROR]",
                     "2026-12-20 10:15:00 ERROR:"):
            entry = loglens.parse_line(line)
            self.assertIsNotNone(entry, line)
            self.assertEqual(entry.message, "")

    def test_contractions_not_mangled_by_normalize(self):
        self.assertEqual(
            loglens.normalize_message(
                "don't retry, can't connect to db"),
            "don't retry, can't connect to db")
        self.assertEqual(
            loglens.normalize_message(
                "User O'Brien failed, retry 'later'"),
            "User O'Brien failed, retry <quoted>")
        # Real quoted strings still group.
        self.assertEqual(
            loglens.normalize_message("User 'alice' login failed"),
            loglens.normalize_message("User 'bob' login failed"))

    def test_syslog_feb29_keeps_timestamp(self):
        entry = loglens.parse_line(
            "Feb 29 10:15:00 host svc: leap day")
        self.assertIsNotNone(entry.timestamp)
        self.assertEqual(
            (entry.timestamp.month, entry.timestamp.day), (2, 29))

    def test_analyze_rejects_bad_top_and_level(self):
        with self.assertRaises(ValueError):
            loglens.analyze(SAMPLE, top=0)
        with self.assertRaises(ValueError):
            loglens.analyze(SAMPLE, top=-3)
        with self.assertRaisesRegex(ValueError, "unknown level"):
            loglens.analyze(SAMPLE, level="BOGUS")
        with self.assertRaisesRegex(ValueError, "unknown level"):
            loglens.normalize_level("nope")

    def test_analyze_level_case_and_alias(self):
        report = loglens.analyze(SAMPLE, level="warning")
        self.assertEqual(
            {e["message"] for e in report.top_errors},
            {"Connection to <ip> failed after <n> retries",
             "Database unreachable"})

    def test_unicode_separators_inside_message_do_not_split(self):
        # \u2028 / \x0b / \x85 inside a message are not newlines;
        # str.splitlines() used to turn this into 6 "lines".
        path = self.write_bytes(
            "2026-12-20 10:15:00 ERROR a\u2028b\x0bc\x85d\n"
            "2026-12-20 10:16:00 INFO ok\n".encode("utf-8"))
        code, out, _ = self.run_cli([path, "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["total_lines"], 2)
        self.assertEqual(data["parsed_lines"], 2)
        self.assertEqual(data["unparsed_lines"], 0)

    def test_binary_stdin_json_has_no_lone_surrogates(self):
        class FakeStdin:
            buffer = io.BytesIO(
                b"2026-12-20 10:15:00 ERROR bad \xff byte\n")

        old_stdin = sys.stdin
        sys.stdin = FakeStdin()
        try:
            code, out, _ = self.run_cli(["-", "--format", "json"])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(code, 0)
        self.assertNotIn("\\udc", out)
        data = json.loads(out)
        self.assertIn("\ufffd", data["top_errors"][0]["message"])

    def test_ansi_escapes_stripped_from_text_output(self):
        path = self.write_bytes(
            b"2026-12-20 10:15:00 ERROR \x1b[31mRED\x1b[0m\n")
        code, out, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        self.assertIn("RED", out)

    def test_cli_level_and_format_case_insensitive(self):
        path = self.write_bytes(
            b"2026-12-20 10:15:00 ERROR boom\n")
        for argv in ([path, "--level", "error"],
                     [path, "--level", "WARNING"],
                     [path, "--format", "JSON"]):
            code, _, _ = self.run_cli(argv)
            self.assertEqual(code, 0, argv)

    def test_cli_top_zero_is_usage_error(self):
        path = self.write_bytes(b"2026-12-20 10:15:00 INFO x\n")
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli([path, "--top", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_empty_file_and_directory_input(self):
        path = self.write_bytes(b"")
        code, out, _ = self.run_cli([path, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 0)
        code, _, err = self.run_cli([tempfile.gettempdir()])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_stdin_plus_file_combo(self):
        path = self.write_bytes(
            b"2026-12-20 10:15:00 ERROR from file\n")
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(
            "2026-12-20 09:00:00 INFO from stdin\n")
        try:
            code, out, _ = self.run_cli(
                ["-", path, "--format", "json"])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_lines"], 2)

    def test_read_inputs_streams_and_raises_on_iteration(self):
        lines = loglens.read_inputs(["/nonexistent/nope.log"])
        self.assertTrue(hasattr(lines, "__next__"))
        with self.assertRaises(OSError):
            list(lines)

    def test_broken_pipe_no_traceback(self):
        path = self.write_bytes(
            b"2026-12-20 10:15:00 ERROR boom\n")
        with mock.patch("builtins.print",
                        side_effect=BrokenPipeError):
            code = loglens.main([path])
        self.assertEqual(code, 1)

    def test_unicode_output_under_c_locale(self):
        path = self.write_bytes(
            "2026-12-20 10:15:00 ERROR eroare șțâî\n"
            .encode("utf-8"))
        script = os.path.join(
            os.path.dirname(__file__), "..", "loglens.py")
        env = dict(os.environ, LC_ALL="C",
                   PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        proc = subprocess.run(
            [sys.executable, script, path],
            capture_output=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 0,
                         proc.stderr.decode("utf-8", "replace"))
        self.assertIn("șțâî", proc.stdout.decode("utf-8"))



class NoColorFlagTests(unittest.TestCase):
    def test_no_color_suppresses_banner_and_color_on_tty(self):
        tty = FakeTty()
        self.assertFalse(loglens.should_show_banner(
            tty, no_color=True, environ={}))
        self.assertFalse(loglens.should_use_color(
            tty, no_color=True, environ={}))
        # Without the flag the same TTY still gets both.
        self.assertTrue(loglens.should_show_banner(tty, environ={}))
        self.assertTrue(loglens.should_use_color(tty, environ={}))

    def test_cli_no_color_on_tty(self):
        f = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False)
        f.write("2026-12-20 10:15:00 ERROR boom\n")
        f.close()
        self.addCleanup(os.unlink, f.name)
        out, err = FakeTty(), io.StringIO()
        clean_env = {k: v for k, v in os.environ.items()
                     if k != "NO_COLOR"}
        with mock.patch.dict(os.environ, clean_env, clear=True), \
                redirect_stdout(out), redirect_stderr(err):
            code = loglens.main([f.name, "--no-color"])
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b[", out.getvalue())
        self.assertNotIn("log file analyzer", out.getvalue())
        self.assertIn("By level", out.getvalue())


class NormalizeCacheTests(unittest.TestCase):
    def test_repeated_message_is_cached(self):
        loglens.normalize_message.cache_clear()
        msg = "Connection to 192.0.2.5:5432 failed after 3 retries"
        first = loglens.normalize_message(msg)
        second = loglens.normalize_message(msg)
        self.assertEqual(first, second)
        self.assertEqual(first,
                         "Connection to <ip> failed after <n> retries")
        info = loglens.normalize_message.cache_info()
        self.assertEqual(info.misses, 1)
        self.assertEqual(info.hits, 1)

    def test_cache_does_not_change_grouping(self):
        lines = [
            "2026-12-20 10:15:00 ERROR Connection to 192.0.2.5 failed",
            "2026-12-20 10:16:00 ERROR Connection to 192.0.2.5 failed",
            "2026-12-20 10:17:00 ERROR Connection to 192.0.2.9 failed",
        ]
        report = loglens.analyze(lines)
        self.assertEqual(report.top_errors[0]["count"], 3)
        self.assertEqual(report.top_errors[0]["message"],
                         "Connection to <ip> failed")


if __name__ == "__main__":
    unittest.main()


class AuditRegressionTests(unittest.TestCase):
    """Regressions from the 2026-12-28 audit."""

    def test_syslog_level_word_inside_message_is_not_a_level(self):
        entry = loglens.parse_line(
            "Dec 20 10:15:00 webserver sshd[1234]: "
            "Accepted password for error-handler")
        self.assertEqual(entry.level, "INFO")

    def test_syslog_level_at_message_start_still_counts(self):
        entry = loglens.parse_line(
            "Dec 20 10:15:00 webserver app[1]: ERROR: disk full")
        self.assertEqual(entry.level, "ERROR")

    def test_impossible_generic_date_is_unparsed(self):
        self.assertIsNone(loglens.parse_line(
            "2026-13-45 10:15:00 ERROR bad date"))

    def test_invalid_http_status_is_unparsed(self):
        self.assertIsNone(loglens.parse_line(
            '192.0.2.10 - - [20/Dec/2026:10:15:00 +0200] '
            '"GET / HTTP/1.1" 999 123'))

    def test_timeline_buckets_aware_timestamps_in_utc(self):
        report = loglens.analyze([
            "2026-12-20T10:15:00+02:00 [ERROR] a",
            "2026-12-20T08:15:00Z [ERROR] b",
        ])
        self.assertEqual(report.timeline, {"2026-12-20 08:00": 2})
