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
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

__version__ = "0.1.0"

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
    r"(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\]?\s+"
    r"\[?(?P<level>DEBUG|INFO|INFORMATION|WARN|WARNING|ERROR|ERR|"
    r"CRITICAL|CRIT|FATAL|ALERT|EMERG)\]?"
    r"[:\s-]+"
    r"(?P<message>.*)$",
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
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_WHITESPACE_RE = re.compile(r"\s+")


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
    return _LEVEL_ALIASES[raw.upper()]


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
    if text.endswith("Z"):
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
    text = line.rstrip("\n").rstrip("\r")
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
            message=match["message"].strip(),
            source_format="generic",
        )

    match = _SYSLOG_RE.match(text)
    if match:
        # Syslog timestamps carry no year; use the current year so the
        # hourly timeline still groups sensibly.
        try:
            ts = datetime.strptime(
                f"{datetime.now().year} {match['ts']}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            ts = None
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
    report = Report()
    error_groups: Counter = Counter()
    error_examples: dict[str, str] = {}
    timeline: Counter = Counter()
    ips: Counter = Counter()
    paths: Counter = Counter()
    min_severity = LEVELS.index(level) if level else 0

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
            lines.append(f"  {item['count']:>5}  {item['message']}")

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
            lines.append(f"  {item['count']:>5}  {item['ip']}")
    if report.top_paths:
        lines.append("")
        lines.append("Top paths:")
        for item in report.top_paths:
            lines.append(f"  {item['count']:>5}  {item['path']}")

    return "\n".join(lines)


def read_inputs(paths: list[str]) -> list[str]:
    """Read all input lines. '-' means stdin.

    Raises OSError for unreadable files so the CLI can report it.
    """
    lines: list[str] = []
    for path in paths:
        if path == "-":
            lines.extend(sys.stdin.readlines())
        else:
            lines.extend(
                Path(path).read_text(errors="replace").splitlines())
    return lines


def main(argv: list[str] | None = None) -> int:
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
    parser.add_argument("--level", choices=LEVELS, default=None,
                        help="Only count entries at this level or above "
                             "in the breakdowns")
    parser.add_argument("--format", choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--version", action="version",
                        version=f"loglens {__version__}")
    args = parser.parse_args(argv)

    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        lines = read_inputs(args.files)
    except OSError as e:
        print(f"loglens: cannot read {e.filename or 'input'}: "
              f"{e.strerror or e}", file=sys.stderr)
        return 2

    report = analyze(lines, top=args.top, level=args.level)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_text(report))
    return 0


def run() -> None:
    """Synchronous entry point for the `loglens` console script."""
    sys.exit(main())


if __name__ == "__main__":
    run()
