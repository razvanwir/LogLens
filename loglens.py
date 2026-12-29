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
import functools
import gzip
import io
import json
import os
import re
import shutil
import sys
import zlib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

__version__ = "0.3.0"

# Hand-drawn slant lettering. Pure ASCII on purpose: it renders the
# same in every terminal/font, no emoji, no color needed to read it.
BANNER = r"""    __                 __
   / /   ____  ____ _/ /   ___  ____  _____
  / /   / __ \/ __ `/ /   / _ \/ __ \/ ___/
 / /___/ /_/ / /_/ / /___/  __/ / / (__  )
/_____/\____/\__, /_____/\___/_/ /_/____/
            /____/"""

LEVELS = ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")
_SEVERITY = {level: i for i, level in enumerate(LEVELS)}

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

# 192.0.2.10 - frank [20/Dec/2026:10:15:00 +0200] "GET /index HTTP/1.1" 200 1234 "ref" "ua"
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

# Level keyword at the start of a syslog message only. Searching the
# whole message flagged "Accepted password for error-handler" as an
# ERROR, which inflates exactly the counts this tool exists for.
_SYSLOG_LEVEL_RE = re.compile(
    r"^\[?(DEBUG|INFO|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL)"
    r"\]?(?:[:\s-]|$)",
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


@functools.lru_cache(maxsize=8192)
def normalize_message(message: str) -> str:
    """Strip volatile parts so similar errors group together.

    IPs, UUIDs, hex ids, quoted strings and numbers are replaced with
    placeholders: "Connection to 192.0.2.5:5432 failed after 3 retries"
    and the same line for another host become one group.

    Cached (bounded): during an incident the same failure repeats
    thousands of times, and each uncached call runs six regex
    substitutions. Identical messages skip straight to the result.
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
            return None  # impossible date: not a real access line
        status = int(match["status"])
        if not 100 <= status <= 599:
            return None  # e.g. 999 is not an HTTP status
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
        timestamp = _parse_generic_timestamp(match["ts"])
        if timestamp is None:
            return None  # e.g. 2026-13-45: shaped like a log line, is not
        return Entry(
            timestamp=timestamp,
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


def analyze(lines, top: int = 10, level: str | None = None,
            grep: str | None = None) -> Report:
    """Analyze an iterable of log lines into a Report.

    With `grep` set, only lines containing that text (a plain
    substring match, case-insensitive -- not a regex) are analyzed
    at all: the filter runs before parsing, so every count in the
    report covers just the matching lines, and a filter that
    matches nothing yields a clean empty report.

    With `level` set, only entries at that level (or above, by
    severity) contribute to the error/timeline/access breakdowns;
    line and level counts always cover the whole (grep-filtered)
    input.
    """
    if top < 1:
        raise ValueError("top must be at least 1")
    # Accept case-insensitive levels and aliases (e.g. "warning"),
    # matching the CLI; reject anything else with a clear message
    # instead of a cryptic tuple.index error.
    min_severity = (
        _SEVERITY[normalize_level(level)] if level else 0)
    # casefold (not lower) so non-ASCII text matches the way a
    # reader would expect, e.g. "STRASSE" vs "straße".
    needle = grep.casefold() if grep is not None else None

    report = Report()
    error_groups: Counter = Counter()
    error_examples: dict[str, str] = {}
    timeline: Counter = Counter()
    ips: Counter = Counter()
    paths: Counter = Counter()

    for line in lines:
        if needle is not None and needle not in line.casefold():
            continue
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

        severity = _SEVERITY.get(entry.level, 0) if entry.level else 0
        if severity < min_severity:
            continue

        if entry.level in ("ERROR", "CRITICAL"):
            key = normalize_message(entry.message)
            error_groups[key] += 1
            error_examples.setdefault(key, entry.message)

        if entry.timestamp is not None:
            # Aware timestamps bucket in UTC, so the same instant
            # written with two offsets lands in one hour. Naive
            # timestamps bucket as written (no zone to convert from).
            stamp = entry.timestamp
            if stamp.tzinfo is not None:
                stamp = stamp.astimezone(timezone.utc)
            hour = stamp.strftime("%Y-%m-%d %H:00")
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


# --- terminal presentation -------------------------------------------
# The banner, color and box-drawing are interactive-only dressing.
# Piped or redirected output stays plain and byte-stable for scripts,
# and NO_COLOR (https://no-color.org) turns color -- and the banner --
# off even on a terminal.

# level -> (unicode symbol, ASCII fallback, ANSI color)
_LEVEL_STYLE = {
    "DEBUG": ("·", ".", "2"),        # dim
    "INFO": ("●", "i", "36"),        # cyan
    "WARN": ("▲", "!", "33"),        # yellow
    "ERROR": ("✖", "x", "31"),       # red
    "CRITICAL": ("◆", "X", "1;31"),  # bold red
}


def _is_tty(stream) -> bool:
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (ValueError, OSError):
        return False


def should_show_banner(stream=None, *, no_banner: bool = False,
                       quiet: bool = False, no_color: bool = False,
                       output_format: str = "text",
                       environ=None) -> bool:
    """Banner only for interactive text runs.

    Suppressed when stdout is piped/redirected, with --no-banner,
    --no-color (or a hypothetical --quiet), for --format json, and
    whenever NO_COLOR is set (to any value, including empty).
    """
    if no_banner or quiet or no_color or output_format != "text":
        return False
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env:
        return False
    return _is_tty(sys.stdout if stream is None else stream)


def should_use_color(stream=None, *, output_format: str = "text",
                     environ=None, no_color: bool = False) -> bool:
    """Color only on a TTY, for text output, NO_COLOR/--no-color off."""
    if no_color or output_format != "text":
        return False
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env:
        return False
    return _is_tty(sys.stdout if stream is None else stream)


def _supports_unicode(stream) -> bool:
    encoding = getattr(stream, "encoding", None)
    if not encoding:
        return True
    return "utf" in encoding.lower().replace("_", "-")


def _enable_windows_ansi() -> None:
    """Turn on VT escape processing on legacy Windows consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass  # color is cosmetic; never fail the run over it


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if enabled else text


def render_banner(color: bool = False) -> str:
    tagline = f"  log file analyzer  |  v{__version__}"
    return (f"{_paint(BANNER, '1;36', color)}\n"
            f"{_paint(tagline, '2', color)}")


def _section(title: str, width: int, unicode_ok: bool,
             color: bool) -> str:
    rule = "─" if unicode_ok else "-"
    head = f"{rule * 2} {title} "
    line = head + rule * max(2, width - len(head))
    return _paint(line, "1", color)


def _bar(count: int, peak: int, width: int, unicode_ok: bool,
         track: bool = False) -> str:
    filled = round(width * count / peak) if peak else 0
    if count and not filled:
        filled = 1
    fill, empty = ("█", "░") if unicode_ok else ("#", "-")
    bar = fill * filled
    return bar + empty * (width - filled) if track else bar


def _status_style(code: int) -> tuple[str, str, str]:
    """(unicode symbol, ASCII fallback, ANSI color) for an HTTP code."""
    if 200 <= code < 300:
        return "✓", "+", "32"
    if 300 <= code < 400:
        return "→", ">", "36"
    if 400 <= code < 500:
        return "▲", "!", "33"
    if code >= 500:
        return "✖", "x", "31"
    return "●", ".", "2"


def _format_text_plain(report: Report) -> str:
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


def _format_text_fancy(report: Report, *, color: bool = False,
                       unicode_ok: bool = True,
                       width: int = 64) -> str:
    """Interactive presentation: section rules, aligned tables,
    status symbols (ASCII fallback when unicode_ok is False)."""
    width = max(40, width)

    def section(title: str) -> str:
        return _section(title, width, unicode_ok, color)

    lines = [section("Summary"),
             f"  {'lines':<8} {report.total_lines}"
             f"   parsed {report.parsed_lines}"
             f"   unparsed {report.unparsed_lines}"]
    if report.by_format:
        formats = ", ".join(
            f"{name} {count}"
            for name, count in sorted(report.by_format.items()))
        lines.append(f"  {'formats':<8} {formats}")

    lines += ["", section("By level")]
    counts = [report.by_level.get(level, 0) for level in LEVELS]
    count_w = max(len(str(c)) for c in counts)
    peak = max(counts, default=0)
    for level, count in zip(LEVELS, counts):
        symbol, fallback, code = _LEVEL_STYLE[level]
        mark = symbol if unicode_ok else fallback
        label = _paint(f"{mark} {level:<8}", code, color)
        bar = _paint(_bar(count, peak, 20, unicode_ok, track=True),
                     code, color)
        share = (round(100 * count / report.parsed_lines)
                 if report.parsed_lines else 0)
        lines.append(f"  {label} {count:>{count_w}}  {bar}  {share:>3}%")

    if report.top_errors:
        lines += ["", section("Top errors (normalized)")]
        count_w = max(len(str(i["count"])) for i in report.top_errors)
        for item in report.top_errors:
            lines.append(f"  {item['count']:>{count_w}}  "
                         f"{_clean(item['message'])}")

    if report.timeline:
        lines += ["", section("Timeline (per hour)")]
        peak = max(report.timeline.values())
        count_w = max(len(str(c)) for c in report.timeline.values())
        for hour, count in report.timeline.items():
            bar = _paint(_bar(count, peak, 30, unicode_ok),
                         "36", color)
            lines.append(f"  {hour}  {count:>{count_w}}  {bar}")

    if report.status_codes:
        lines += ["", section("HTTP status codes")]
        count_w = max(len(str(c)) for c in report.status_codes.values())
        for code, count in sorted(report.status_codes.items()):
            symbol, fallback, ansi = _status_style(code)
            mark = symbol if unicode_ok else fallback
            label = _paint(f"{mark} {code}", ansi, color)
            lines.append(f"  {label}  {count:>{count_w}}")
        lines.append(f"    5xx total: {report.server_errors}")
    if report.top_ips:
        lines += ["", section("Top IPs")]
        count_w = max(len(str(i["count"])) for i in report.top_ips)
        for item in report.top_ips:
            lines.append(f"  {item['count']:>{count_w}}  "
                         f"{_clean(item['ip'])}")
    if report.top_paths:
        lines += ["", section("Top paths")]
        count_w = max(len(str(i["count"])) for i in report.top_paths)
        for item in report.top_paths:
            lines.append(f"  {item['count']:>{count_w}}  "
                         f"{_clean(item['path'])}")

    return "\n".join(lines)


def format_text(report: Report, *, color: bool = False,
                fancy: bool = False, unicode_ok: bool = True,
                width: int = 64) -> str:
    """Render a report. Defaults are the plain, script-stable form;
    `fancy` (interactive terminals) adds section rules, aligned
    tables and status symbols, with color only if asked for."""
    if not fancy:
        return _format_text_plain(report)
    return _format_text_fancy(report, color=color,
                              unicode_ok=unicode_ok, width=width)


def _gzip_error(path: str, detail: str) -> OSError:
    """Unreadable-input error for a bad gzip file.

    filename/strerror are both set so the CLI prints the same
    "cannot read <path>: <reason>" shape as for a missing file
    (with only filename set, str(OSError) degrades to
    "[Errno None] None: '<path>'").
    """
    message = f"invalid or truncated gzip file: {detail}"
    error = OSError(message)
    error.filename = path
    error.strerror = message
    return error


def read_inputs(paths: list[str]) -> Iterator[str]:
    """Yield input lines one at a time. '-' means stdin.

    Streaming keeps memory flat on multi-GB logs. Files and stdin
    are both decoded as UTF-8 with replacement, so binary garbage
    becomes U+FFFD consistently (stdin's surrogateescape would
    otherwise leak lone surrogates into the JSON output), and only
    real newlines split lines (str.splitlines() would also split
    on \\x0b, \\x85, \\u2028 etc. inside messages).

    Gzip files are decompressed transparently, still streaming.
    Detection is by ".gz" extension (case-insensitive) or by the
    gzip magic bytes, so a renamed rotated log still works, while
    a ".gz" file that is not valid gzip is an error rather than
    being parsed as text. Stdin is always read as plain text.

    Raises OSError for unreadable files (including corrupt or
    truncated gzip input), possibly mid-iteration, so the CLI
    can report it.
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
            with open(path, "rb") as raw:
                # peek() does not advance the position, so the
                # plain path below reads the file exactly as
                # before; it may return fewer than 2 bytes only
                # at end of file (or on a slow pipe, where the
                # extension check still covers named .gz files).
                head = raw.peek(2)[:2]
                is_gzip = (path.lower().endswith(".gz")
                           or head == b"\x1f\x8b")
                if is_gzip and not head:
                    # A zero-byte .gz has no gzip stream at all
                    # (a valid gzip of an empty log is ~20 bytes
                    # and reads as an empty report, as it should).
                    raise _gzip_error(path, "file is empty")
                source = (gzip.GzipFile(fileobj=raw)
                          if is_gzip else raw)
                with io.TextIOWrapper(
                        source, encoding="utf-8",
                        errors="replace") as handle:
                    if not is_gzip:
                        yield from handle
                    else:
                        try:
                            yield from handle
                        except (EOFError, zlib.error,
                                gzip.BadGzipFile) as e:
                            # Truncated/corrupt gzip: report it
                            # like any other unreadable input
                            # (clean message, exit 2), never as
                            # a traceback.
                            raise _gzip_error(
                                path, str(e)) from None


def _level_arg(raw: str) -> str:
    """argparse type for --level: case-insensitive, aliases allowed."""
    return _LEVEL_ALIASES.get(raw.upper(), raw.upper())


def main(argv: list[str] | None = None) -> int:
    # Remember the terminal's native encoding before reconfiguring:
    # a non-UTF-8 console gets ASCII symbols/separators instead of
    # box-drawing characters it may not have glyphs for.
    unicode_ok = _supports_unicode(sys.stdout)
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
        description="Analyze log files: error counts, top repeated "
                    "failures, hourly timeline, HTTP breakdowns. "
                    "Formats are auto-detected per line.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE",
                        help="Log file(s) to analyze ('.gz' files "
                             "are decompressed); '-' reads stdin")
    parser.add_argument("--top", type=int, default=10,
                        help="How many top errors/IPs/paths to show "
                             "(default 10)")
    parser.add_argument("--level", type=_level_arg, choices=LEVELS,
                        default=None,
                        help="Only count entries at this level or above "
                             "in the breakdowns (case-insensitive)")
    parser.add_argument("--grep", metavar="TEXT", default=None,
                        help="Only analyze lines containing TEXT "
                             "(case-insensitive substring, applied "
                             "before parsing; combines with --level "
                             "and --format)")
    parser.add_argument("--format", type=str.lower,
                        choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--no-color", action="store_true",
                        help="Never colorize output or show the banner, "
                             "even on a terminal (same effect as "
                             "setting NO_COLOR, without the env var)")
    parser.add_argument("--no-banner", action="store_true",
                        help="Don't show the ASCII banner on "
                             "interactive runs (it is already "
                             "suppressed when piped, with "
                             "--format json, or when NO_COLOR is set)")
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
                         top=args.top, level=args.level,
                         grep=args.grep)
    except OSError as e:
        print(f"loglens: cannot read {e.filename or 'input'}: "
              f"{e.strerror or e}", file=sys.stderr)
        return 2

    use_color = should_use_color(output_format=args.format,
                                 no_color=args.no_color)
    if use_color:
        _enable_windows_ansi()
    try:
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            if should_show_banner(no_banner=args.no_banner,
                                  no_color=args.no_color,
                                  output_format=args.format):
                print(render_banner(color=use_color))
                print()
            columns = shutil.get_terminal_size((72, 20)).columns
            print(format_text(
                report, color=use_color,
                fancy=_is_tty(sys.stdout), unicode_ok=unicode_ok,
                width=min(72, max(40, columns - 1))))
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
