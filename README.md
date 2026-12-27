<p align="center"><img src="docs/banner.svg" alt="LogLens" width="100%"></p>

# LogLens

> Analyze log files from the terminal: what failed, how often, and when.

![stack](https://img.shields.io/badge/python-3.12%2B-0a0f0d?style=flat-square&logo=python&logoColor=ffb000) ![license](https://img.shields.io/badge/license-MIT-0a0f0d?style=flat-square) ![tests](https://github.com/razvanwir/LogLens/actions/workflows/tests.yml/badge.svg?style=flat-square)

LogLens reads log files in common formats, auto-detects the format
per line, and reports the things you need during an incident: counts
by severity, the most repeated errors with volatile parts (IPs,
UUIDs, numbers) normalized away so similar failures group together,
an hourly timeline, and HTTP status/IP/path breakdowns for access
logs. Standard library only, no dependencies.


## Install

```bash
pipx install git+https://github.com/razvanwir/LogLens.git
loglens /var/log/app.log
```

Or from a clone:

```bash
git clone https://github.com/razvanwir/LogLens.git
cd LogLens
python loglens.py /var/log/app.log
```

## Supported formats

Format is detected per line, so mixed files work. Lines that match
nothing are counted as unparsed, never crashed on.

| Format | Example |
|--------|---------|
| Generic timestamp + level | `2026-12-20 10:15:00 ERROR Database connection failed` |
| ISO 8601, bracketed level | `2026-12-20T10:15:00.123+02:00 [WARN] Disk almost full` |
| Apache/Nginx access (combined) | `192.0.2.10 - frank [20/Dec/2026:10:15:00 +0200] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0"` |
| Syslog | `Dec 20 10:15:00 webserver sshd[1234]: Accepted password for razvan` |

Level aliases are normalized: `WARNING` → `WARN`, `FATAL`/`CRIT` →
`CRITICAL`, and so on. For access logs, 5xx counts as `ERROR` and
4xx as `WARN`. Syslog lines without a level keyword count as `INFO`;
syslog timestamps have no year, so the current year is assumed for
the timeline.

## Usage

```bash
loglens app.log                  # full report
loglens app.log access.log       # several files at once
cat app.log | loglens -          # read stdin
loglens app.log --top 5          # top 5 errors/IPs/paths
loglens app.log --level ERROR    # breakdowns for ERROR and above
loglens app.log --grep timeout   # only lines containing "timeout"
loglens app.log --grep db --level ERROR --format json  # filters combine
loglens app.log --format json    # machine-readable output
loglens app.log --no-banner      # hide the interactive banner
loglens app.log --no-color       # no colour/banner, even on a terminal
```

### Example output

```
$ loglens sample.log
    __                 __
   / /   ____  ____ _/ /   ___  ____  _____
  / /   / __ \/ __ `/ /   / _ \/ __ \/ ___/
 / /___/ /_/ / /_/ / /___/  __/ / / (__  )
/_____/\____/\__, /_____/\___/_/ /_/____/
            /____/
  log file analyzer  |  v0.2.0

── Summary ─────────────────────────────────────────────────────
  lines    11   parsed 10   unparsed 1
  formats  access 3, generic 5, syslog 2

── By level ────────────────────────────────────────────────────
  · DEBUG    0  ░░░░░░░░░░░░░░░░░░░░    0%
  ● INFO     3  ████████████░░░░░░░░   30%
  ▲ WARN     2  ████████░░░░░░░░░░░░   20%
  ✖ ERROR    5  ████████████████████   50%
  ◆ CRITICAL 0  ░░░░░░░░░░░░░░░░░░░░    0%

── Top errors (normalized) ─────────────────────────────────────
  2  Connection to <ip> failed after <n> retries
  1  Request <uuid> timed out
  1  ERROR disk failure on sda
  1  POST /login <n>

── Timeline (per hour) ─────────────────────────────────────────
  2026-12-20 09:00  4  ████████████████████
  2026-12-20 10:00  6  ██████████████████████████████

── HTTP status codes ───────────────────────────────────────────
  ✓ 200  1
  ▲ 404  1
  ✖ 500  1
    5xx total: 1

── Top IPs ─────────────────────────────────────────────────────
  2  192.0.2.10
  1  192.0.2.11

── Top paths ───────────────────────────────────────────────────
  1  /index.html
  1  /missing
  1  /login
```

On an interactive terminal the report is colorized (levels and HTTP
statuses) under the ASCII banner above. Piped or redirected output,
`--format json`, and runs with `NO_COLOR` set stay plain — no banner,
no color — so scripts see stable text; `--no-banner` hides just the
banner interactively, and `--no-color` is the per-run equivalent of
`NO_COLOR` (no colour, no banner) for terminals or log captures where
setting an environment variable is awkward. The aligned report itself
stays readable either way.

Note how the two database connection failures, to different hosts
with different retry counts, group into one line. That normalization
(IPs, UUIDs, hex ids, quoted strings, numbers) is the point: during
an incident you want "this failure happened 2,000 times", not 2,000
nearly identical lines.

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `FILE...` | Log file(s) to analyze; `-` reads stdin | (required) |
| `--top N` | Top errors/IPs/paths to show | `10` |
| `--level LEVEL` | Breakdowns only for this level and above (`DEBUG`…`CRITICAL`, case-insensitive, aliases like `WARNING` ok) | all |
| `--grep TEXT` | Analyze only lines containing `TEXT` (case-insensitive substring, not a regex; applied before parsing, so all counts cover just the matching lines; no match = clean empty report) | off |
| `--format` | `text` or `json` | `text` |
| `--no-banner` | Hide the ASCII banner on interactive runs (already suppressed when piped, with `--format json`, or when `NO_COLOR` is set) | off |
| `--no-color` | Never colorize output or show the banner, even on a terminal (per-run equivalent of `NO_COLOR`) | off |
| `--version` | Print version and exit | — |

Exit code is `2` with a clear message if a file cannot be read.

## Development

Run the test suite (standard library `unittest`, no network needed):

```bash
python -m unittest discover -s tests -v
```

Tests cover the three parsers, message normalization/grouping,
statistics, the level and `--grep` filters, and the CLI (text/JSON
output, stdin, multiple files, missing file). CI runs them on
Python 3.12 and 3.13.

## License

MIT — see [LICENSE](LICENSE)
