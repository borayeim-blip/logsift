# LogSift

**Find errors and narrow down local log activity without printing sensitive log messages.**

LogSift is an offline, dependency-free Python CLI that streams bounded UTF-8 text logs or JSON Lines. It filters recognized severity and ISO timestamps, but reports metadata only: line numbers, recognized severity, whether a timestamp could be interpreted, parser type, and aggregate counts. It does not make HTTP requests, transmit logs, or print raw log messages, fields, dates, paths or arbitrary values.

## Install

Python 3.10+ and Git are required for repository installation.

```sh
python -m pip install git+https://github.com/borayeim-blip/logsift.git
logsift --version
```

From a local checkout: `python -m pip install .`.

## Quick start

```sh
logsift examples/sample.log
logsift examples/sample.log --min-severity WARN
logsift examples/sample.log --severity ERROR --severity FATAL --format json -o report.json
logsift examples/sample.log --from 2027-01-01T09:00:00Z --until 2027-01-01T10:00:00Z --limit 0
```

`-` reads stdin; useful for a local pipeline. Use `--limit 0` for summary only. `--max-lines` bounds the physical lines scanned (default 100,000; range 1–200,000), and `--limit` bounds matching rows shown (default 100; range 0–10,000). Counts cover all matching scanned lines even when rows are truncated. The report marks both scan and row truncation. Text is default; `--format json` uses the `logsift/v1` schema. `-o FILE` creates a new local report without overwriting anything. No raw or redacted export is offered because arbitrary log lines cannot be reliably sanitized by generic patterns.

### Supported formats

| Input | Example |
| --- | --- |
| Text, severity prefix | `[WARN] synthetic message` or `ERROR: synthetic message` |
| Text, timestamp and then severity | `2027-01-01T09:00:00Z INFO synthetic message` |
| JSON Lines object | `{"timestamp":"2027-01-01T09:00:00Z","level":"error","message":"synthetic"}` |

Text severity must be at the start (or directly after a timestamp), not a word somewhere in the message. JSON objects use `severity` before `level`, and `timestamp` before `time`. Duplicate-key, non-finite or malformed JSON-object lines are counted as `invalid_json` and `UNKNOWN`; unsupported formats count as `UNKNOWN`. Logs are handled one physical line at a time; multiline stack traces are not grouped. Numeric levels and epoch timestamps are not interpreted.

Severity order: `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL`. Aliases: `NOTICE` → `INFO`, `WARNING` → `WARN`, `ERR` → `ERROR`, `CRIT`/`CRITICAL` → `FATAL`. Names are case-insensitive. Use repeated `--severity` for exact membership (including `UNKNOWN`) or `--min-severity` for an ordered threshold (unknown excluded), never both.

Time filters use a strict ISO timestamp `YYYY-MM-DDTHH:MM:SS[.fraction]Z` or `±HH:MM` offset (optional 1–6 fractional digits, zero-padded for consistent Python 3.10+ parsing); a space may replace `T` if quoted. `--from` inclusive, `--until` exclusive. Offsets are normalized to UTC. Without `--assume-utc`, timezone-less or unparseable timestamps do not match a time-filtered search; with it timezone-less times are interpreted as UTC. Counts explicitly report unavailable timestamps. Without time filters, lines without timestamps may still match severity. Filter values and log timestamps are never echoed in reports.

Exit codes:

- `0`: filtering completed successfully (including no matches or explicitly marked line/row truncation).
- `2`: invalid arguments/time bounds, unsafe or unreadable input, invalid UTF-8, size limit exceeded, or output creation error. No partial report is written on input errors.

## Privacy and safety

LogSift is metadata-only, not a complete log parser, redaction tool, or threat detector. Even counts and line positions can reveal operational information; inspect reports before sharing. It reads only the selected regular local file (final symlinks/reparse points and special devices rejected), or explicitly requested stdin. POSIX no-follow open protects the final file from link substitution; other platforms perform metadata checks and cannot guarantee safety against concurrent hostile file changes. Avoid network-mounted filesystems and untrusted changing inputs; network-style UNC paths are rejected. A user-provided stdin pipeline may wait for input from that producer.

Resource limits: 64 KiB per physical line (including newline), 64 MiB total scanned bytes, 200,000 scanned lines, and 10,000 stored metadata rows. Invalid encoding or byte limits return a generic error rather than emitting raw values. When `--max-lines` is reached, a one-byte probe determines whether additional input exists; scan counts cover only the prefix.

## Development

```sh
python -m venv .venv
# Activate the environment for your OS, then:
python -m pip install .
python -m unittest discover -s tests -v
```

CI tests installed CLI on Linux, macOS and Windows, Python 3.10/3.12. MIT, YEIM BORA.
