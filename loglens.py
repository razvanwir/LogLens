#!/usr/bin/env python3
"""
LogLens - Log File Analyzer

Reads log files in common formats (timestamped application logs,
Apache/Nginx access logs, syslog), auto-detects the format per line,
and reports the things you actually need during an incident: error
counts, the most repeated failures with volatile parts normalized
away, an hourly timeline, and HTTP status/IP/path breakdowns.

Standard library only. Run `loglens --help` to get started.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime

__version__ = "0.1.1"

LEVELS = ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")

_LEVEL_ALIASES = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
}

# 2026-12-20 10:15:00 ERROR message
# 2026-12-20T10:15:00.123+02:00 [ERROR] message
# [2026-12-20 10:15:00] WARN: message
_GENERIC_RE = re.compile(
    r"^\[?"
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r"(?:Z|[+-]\d{2}(?::?\d{2})?)?)"
    r"\]?\s+"
    r"\[?(?P<level>DEBUG|INFO|INFORMATION|WARN|WARNING|ERROR|ERR|"
    r"CRITICAL|CRIT|FATAL|ALERT|EMERG)\]?"
    r"(?:[:\s-]+(?P<message>.*))?$",
    re.IGNORECASE,
)

# 192.168.1.10 - frank [20/Dec/2026:10:15:00 +0200] "GET /index HTTP/1.1" 200 1234 "ref" "ua"
_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<ts>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "[^"]*" "[^"]*")?\s*$'
)

# Dec 20 10:15:00 hostname sshd[1234]: message
_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) "
    r"(?P<service>[\w./-]+)(?:\[\d+\])?: "
    r"(?P<message>.*)$"
)

# Level keyword anywhere early in a syslog message.
_SYSLOG_LEVEL_RE = re.compile(
    r"\b(DEBUG|INFO|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL)\b",
    re.IGNORECASE,
)

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_HEX_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|[0-9a-fA-F]{16,})\b")
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
# Single-quoted spans only when the quotes are not part of a word, so
# contractions/apostrophes ("don't", "O'Brien") are not mistaken for
# quoted strings and mangled during grouping.
_QUOTED_RE = re.compile(r"(?<![A-Za-z])'[^']*'(?![A-Za-z])|\"[^\"]*\"")
_WHITESPACE_RE = re.compile(r"\s+")
# Control/bidi characters from untrusted log content must not reach
# the terminal raw in text output (ANSI/OSC escape injection).
_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


@dataclass
class Entry:
    """One parsed log line."""

    timestamp: datetime | None
    level: str | None
    message: str
    source_format: str  # generic | access | syslog
    ip: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    service: str | None = None


@dataclass
class Report:
    total_lines: int = 0
    parsed_lines: int = 0
    unparsed_lines: int = 0
    by_level: Counter = field(default_factory=Counter)
    by_format: Counter = field(default_factory=Counter)
    top_errors: list = field(default_factory=list)
    timeline: dict = field(default_factory=dict)
    status_codes: Counter = field(default_factory=Counter)
    top_ips: list = field(default_factory=list)
    top_paths: list = field(default_factory=list)
    server_errors: int = 0  # HTTP 5xx

    def to_dict(self) -> dict:
        return {
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "unparsed_lines": self.unparsed_lines,
            "by_level": {level: self.by_level.get(level, 0)
                         for level in LEVELS},
            "by_format": dict(sorted(self.by_format.items())),
            "top_errors": self.top_errors,
            "timeline": self.timeline,
            "access": {
                "status_codes": {
                    str(code): count
                    for code, count in sorted(self.status_codes.items())
                },
                "server_errors_5xx": self.server_errors,
                "top_ips": self.top_ips,
                "top_paths": self.top_paths,
            },
        }


def normalize_level(raw: str) -> str:
    try:
        return _LEVEL_ALIASES[raw.upper()]
    except KeyError:
        raise ValueError(
            f"unknown level: {raw!r} "
            f"(expected one of {', '.join(LEVELS)} or an alias)"
        ) from None


def normalize_message(message: str) -> str:
    """Strip volatile parts so similar errors group together.

    IPs, UUIDs, hex ids, quoted strings and numbers are replaced with
    placeholders: "Connection to 10.0.0.5:5432 failed after 3 retries"
    and the same line for another host become one group.
    """
    text = _UUID_RE.sub("<uuid>", message)
    text = _IPV4_RE.sub("<ip>", text)
    text = _HEX_RE.sub("<hex>", text)
    text = _QUOTED_RE.sub("<quoted>", text)
    text = _NUMBER_RE.sub("<n>", text)
    return _WHITESPACE_RE.sub(" ", text).strip()


def _parse_generic_timestamp(raw: str) -> datetime | None:
    text = raw.replace(",", ".")
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    # fromisoformat handles "2026-12-20 10:15:00" and offsets in 3.11+.
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def parse_line(line: str) -> Entry | None:
    """Parse one log line, auto-detecting the format.

    Returns None for lines that match no known format; callers count
    those as unparsed instead of crashing.
    """
    # Strip a UTF-8 BOM (common at the start of Windows-written logs)
    # so the first line is not counted as unparsed.
    text = line.lstrip("\ufeff").rstrip("\n").rstrip("\r")
    if not text.strip():
        return None

    match = _ACCESS_RE.match(text)
    if match:
        try:
            ts = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            ts = None
        status = int(match["status"])
        return Entry(
            timestamp=ts,
            level="ERROR" if status >= 500 else
                  "WARN" if status >= 400 else "INFO",
            message=f'{match["method"]} {match["path"]} {status}',
            source_format="access",
            ip=match["ip"],
            method=match["method"],
            path=match["path"],
            status=status,
        )

    match = _GENERIC_RE.match(text)
    if match:
        return Entry(
            timestamp=_parse_generic_timestamp(match["ts"]),
            level=normalize_level(match["level"]),
            message=(match["message"] or "").strip(),
            source_format="generic",
        )

    match = _SYSLOG_RE.match(text)
    if match:
        # Syslog timestamps carry no year; use the current year so the
        # hourly timeline still groups sensibly. Feb 29 in a non-leap
        # current year falls back to the most recent leap year (the
        # log line must have come from one) instead of dropping out
        # of the timeline.
        ts = None
        year = datetime.now().year
        for candidate in range(year, year - 8, -1):
            try:
                ts = datetime.strptime(
                    f"{candidate} {match['ts']}",
                    "%Y %b %d %H:%M:%S",
                )
                break
            except ValueError:
                continue
        level_match = _SYSLOG_LEVEL_RE.search(match["message"])
        return Entry(
            timestamp=ts,
            level=normalize_level(level_match.group(1))
                  if level_match else "INFO",
            message=match["message"].strip(),
            source_format="syslog",
            service=match["service"],
        )

    return None


def analyze(lines, top: int = 10, level: str | None = None) -> Report:
    """Analyze an iterable of log lines into a Report.

    With `level` set, only entries at that level (or above, by
    severity) contribute to the error/timeline/access breakdowns;
    line and level counts always cover the whole input.
    """
    if top < 1:
        raise ValueError("top must be at least 1")
    # Accept case-insensitive levels and aliases (e.g. "warning"),
    # matching the CLI; reject anything else with a clear message
    # instead of a cryptic tuple.index error.
    min_severity = (
        LEVELS.index(normalize_level(level)) if level else 0)

    report = Report()
    error_groups: Counter = Counter()
    error_examples: dict[str, str] = {}
    timeline: Counter = Counter()
    ips: Counter = Counter()
    paths: Counter = Counter()

    for line in lines:
        if not line.strip():
            continue
        report.total_lines += 1
        entry = parse_line(line)
        if entry is None:
            report.unparsed_lines += 1
            continue
        report.parsed_lines += 1
        report.by_format[entry.source_format] += 1
        if entry.level:
            report.by_level[entry.level] += 1

        severity = LEVELS.index(entry.level) if entry.level else 0
        if severity < min_severity:
            continue

        if entry.level in ("ERROR", "CRITICAL"):
            key = normalize_message(entry.message)
            error_groups[key] += 1
            error_examples.setdefault(key, entry.message)

        if entry.timestamp is not None:
            hour = entry.timestamp.strftime("%Y-%m-%d %H:00")
            timeline[hour] += 1

        if entry.source_format == "access":
            report.status_codes[entry.status] += 1
            if entry.status >= 500:
                report.server_errors += 1
            if entry.ip:
                ips[entry.ip] += 1
            if entry.path:
                paths[entry.path] += 1

    report.top_errors = [
        {"count": count, "message": key, "example": error_examples[key]}
        for key, count in error_groups.most_common(top)
    ]
    report.timeline = dict(sorted(timeline.items()))
    report.top_ips = [
        {"ip": ip, "count": count} for ip, count in ips.most_common(top)
    ]
    report.top_paths = [
        {"path": path, "count": count}
        for path, count in paths.most_common(top)
    ]
    return report


def _clean(text: str) -> str:
    """Make untrusted log content safe to print to a terminal."""
    return _CONTROL_RE.sub("\ufffd", text)


def format_text(report: Report) -> str:
    lines = [
        f"Lines: {report.total_lines} "
        f"(parsed {report.parsed_lines}, "
        f"unparsed {report.unparsed_lines})",
    ]
    if report.by_format:
        formats = ", ".join(
            f"{name} {count}"
            for name, count in sorted(report.by_format.items()))
        lines.append(f"Formats: {formats}")
    lines.append("")
    lines.append("By level:")
    for level in LEVELS:
        lines.append(f"  {level:<8} {report.by_level.get(level, 0)}")

    if report.top_errors:
        lines.append("")
        lines.append("Top errors (normalized):")
        for item in report.top_errors:
            lines.append(f"  {item['count']:>5}  {_clean(item['message'])}")

    if report.timeline:
        lines.append("")
        lines.append("Timeline (per hour):")
        peak = max(report.timeline.values())
        for hour, count in report.timeline.items():
            bar = "#" * max(1, round(30 * count / peak))
            lines.append(f"  {hour}  {count:>5}  {bar}")

    if report.status_codes:
        lines.append("")
        lines.append("HTTP status codes:")
        for code, count in sorted(report.status_codes.items()):
            lines.append(f"  {code}  {count}")
        lines.append(f"  5xx total: {report.server_errors}")
    if report.top_ips:
        lines.append("")
        lines.append("Top IPs:")
        for item in report.top_ips:
            lines.append(f"  {item['count']:>5}  {_clean(item['ip'])}")
    if report.top_paths:
        lines.append("")
        lines.append("Top paths:")
        for item in report.top_paths:
            lines.append(f"  {item['count']:>5}  {_clean(item['path'])}")

    return "\n".join(lines)


def read_inputs(paths: list[str]) -> Iterator[str]:
    """Yield input lines one at a time. '-' means stdin.

    Streaming keeps memory flat on multi-GB logs. Files and stdin
    are both decoded as UTF-8 with replacement, so binary garbage
    becomes U+FFFD consistently (stdin's surrogateescape would
    otherwise leak lone surrogates into the JSON output), and only
    real newlines split lines (str.splitlines() would also split
    on \\x0b, \\x85, \\u2028 etc. inside messages).

    Raises OSError for unreadable files, possibly mid-iteration,
    so the CLI can report it.
    """
    for path in paths:
        if path == "-":
            buffer = getattr(sys.stdin, "buffer", None)
            if buffer is not None:
                for raw in buffer:
                    yield raw.decode("utf-8", errors="replace")
            else:  # e.g. StringIO in tests / embedded use
                yield from sys.stdin
        else:
            with open(path, encoding="utf-8",
                      errors="replace") as handle:
                yield from handle


def _level_arg(raw: str) -> str:
    """argparse type for --level: case-insensitive, aliases allowed."""
    return _LEVEL_ALIASES.get(raw.upper(), raw.upper())


def main(argv: list[str] | None = None) -> int:
    # Log content is UTF-8; don't crash printing diacritics/emoji
    # under a C/ASCII locale.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass

    parser = argparse.ArgumentParser(
        prog="loglens",
        description="🔍 Analyze log files: error counts, top repeated "
                    "failures, hourly timeline, HTTP breakdowns. "
                    "Formats are auto-detected per line.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE",
                        help="Log file(s) to analyze; '-' reads stdin")
    parser.add_argument("--top", type=int, default=10,
                        help="How many top errors/IPs/paths to show "
                             "(default 10)")
    parser.add_argument("--level", type=_level_arg, choices=LEVELS,
                        default=None,
                        help="Only count entries at this level or above "
                             "in the breakdowns (case-insensitive)")
    parser.add_argument("--format", type=str.lower,
                        choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--version", action="version",
                        version=f"loglens {__version__}")
    args = parser.parse_args(argv)

    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        # read_inputs streams, so an unreadable file may only fail
        # while analyze() is consuming it; no output is printed
        # before this completes, so failures stay all-or-nothing.
        report = analyze(read_inputs(args.files),
                         top=args.top, level=args.level)
    except OSError as e:
        print(f"loglens: cannot read {e.filename or 'input'}: "
              f"{e.strerror or e}", file=sys.stderr)
        return 2

    try:
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_text(report))
    except BrokenPipeError:
        # e.g. `loglens big.log | head`: exit quietly instead of
        # dumping a traceback (and a second one at shutdown flush).
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 1
    return 0


def run() -> None:
    """Synchronous entry point for the `loglens` console script."""
    sys.exit(main())


if __name__ == "__main__":
    run()
