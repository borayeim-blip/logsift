"""Bounded, metadata-only local log aggregation."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import BinaryIO, Iterator

from . import __version__

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "UNKNOWN")
ALIASES = {"TRACE":"TRACE", "DEBUG":"DEBUG", "INFO":"INFO", "NOTICE":"INFO", "WARN":"WARN", "WARNING":"WARN", "ERROR":"ERROR", "ERR":"ERROR", "FATAL":"FATAL", "CRITICAL":"FATAL", "CRIT":"FATAL", "UNKNOWN":"UNKNOWN"}
TIME_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?"
TIME_FULL = re.compile(TIME_PATTERN + r"\Z")
TIME_PREFIX = re.compile(r"^(" + TIME_PATTERN + r")(?=[ \t]|$)")
LEVEL_PATTERN = "|".join(sorted(ALIASES, key=len, reverse=True))
LEVEL_PREFIX = re.compile(r"^(?:\[(" + LEVEL_PATTERN + r")\]|(" + LEVEL_PATTERN + r")(?=[ \t:]|$))(?=[ \t:]|$)", re.IGNORECASE | re.ASCII)
MAX_LINE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_LINES = 200_000
MAX_ROWS = 10_000


class LogError(Exception):
    """Safe operational error; never include raw log content."""


def normalize_severity(value: object) -> str:
    return ALIASES.get(value.upper(), "UNKNOWN") if isinstance(value, str) else "UNKNOWN"


def timestamp(value: object, assume_utc: bool = False) -> datetime | None:
    if not isinstance(value, str) or not TIME_FULL.fullmatch(value):
        return None
    try:
        # Python 3.10 accepts only 3 or 6 fractional digits; normalize
        # the validated 1–6 digit fraction before parsing on every version.
        normalized = re.sub(r"\.([0-9]{1,6})(?=Z|[+-]|$)", lambda match: "." + match[1].ljust(6, "0"), value)
        parsed = datetime.fromisoformat(normalized[:-1] + "+00:00" if normalized.endswith("Z") else normalized)
        if parsed.tzinfo is None:
            if not assume_utc:
                return None
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def distinct_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def reject_constant(_: str):
    raise ValueError("nonstandard number")


def finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("nonfinite number")
    return value


def parse_line(raw: str, assume_utc: bool = False) -> tuple[str, datetime | None, str]:
    text = raw.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text, object_pairs_hook=distinct_keys, parse_constant=reject_constant, parse_float=finite_float)
            if not isinstance(obj, dict):
                raise ValueError("not object")
        except (ValueError, RecursionError):
            return "UNKNOWN", None, "invalid_json"
        level = obj.get("severity", obj.get("level"))
        time = obj.get("timestamp", obj.get("time"))
        return normalize_severity(level), timestamp(time, assume_utc), "json"
    prefix = TIME_PREFIX.match(text)
    time = None
    if prefix:
        time = timestamp(prefix[1], assume_utc)
        text = text[prefix.end():].lstrip()
    level = LEVEL_PREFIX.match(text)
    return normalize_severity(level[1] or level[2]) if level else "UNKNOWN", time, "text"


def link_metadata(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


@contextmanager
def source(path: str) -> Iterator[BinaryIO]:
    if path == "-":
        yield sys.stdin.buffer
        return
    if path.startswith(("//", "\\\\")):
        raise LogError("Network-style input paths are not supported")
    try:
        file = Path(path)
        info = file.lstat()
        if link_metadata(info) or not stat.S_ISREG(info.st_mode):
            raise LogError("Input must be a regular file, not a link or special device")
        if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
            fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise LogError("Input changed during opening")
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    yield stream
            finally:
                os.close(fd)
        else:
            with open(file, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise LogError("Input changed during opening")
                yield stream
    except OSError:
        raise LogError("Could not read local input") from None


def sift(stream: BinaryIO, *, severity: set[str] | None = None, minimum: str | None = None, since: datetime | None = None, until: datetime | None = None, assume_utc: bool = False, max_lines: int = 100_000, limit: int = 100) -> dict:
    scanned = matched = unknown_time = no_time_filtered = 0
    total_bytes = 0
    invalid_json = 0
    scanned_counts = Counter({item: 0 for item in LEVELS})
    matched_counts = Counter({item: 0 for item in LEVELS})
    rows = []
    scan_truncated = False
    # Stream bounded physical lines; never retain message bodies.
    while scanned < max_lines:
        data = stream.readline(MAX_LINE_BYTES + 1)
        if not data:
            break
        total_bytes += len(data)
        if len(data) > MAX_LINE_BYTES:
            raise LogError("Physical line exceeds 64 KiB limit")
        if total_bytes > MAX_TOTAL_BYTES:
            raise LogError("Input exceeds 64 MiB scan limit")
        try:
            line = data.decode("utf-8-sig" if scanned == 0 else "utf-8")
        except UnicodeError:
            raise LogError("Log input is not UTF-8") from None
        scanned += 1
        level, instant, kind = parse_line(line, assume_utc)
        scanned_counts[level] += 1
        invalid_json += kind == "invalid_json"
        unknown_time += instant is None
        if severity is not None and level not in severity:
            continue
        if minimum is not None and (level == "UNKNOWN" or LEVELS.index(level) < LEVELS.index(minimum)):
            continue
        if since is not None or until is not None:
            if instant is None:
                no_time_filtered += 1
                continue
            if since is not None and instant < since or until is not None and instant >= until:
                continue
        matched += 1
        matched_counts[level] += 1
        if len(rows) < limit:
            rows.append({"line": scanned, "severity": level, "timestamp_present": instant is not None, "format": kind})
    if scanned == max_lines:
        scan_truncated = bool(stream.read(1))
    return {"format": "logsift/v1", "scanned": scanned, "matched": matched, "row_limit": limit, "line_limit": max_lines, "scan_truncated": scan_truncated, "rows_truncated": matched > len(rows), "invalid_json_lines": invalid_json, "unknown_timestamp_lines": unknown_time, "time_filter_missing": no_time_filtered, "scanned_severities": dict(scanned_counts), "matched_severities": dict(matched_counts), "matches": rows}


def render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    result = [f"Scanned: {report['scanned']} | Matched: {report['matched']} | Rows shown: {len(report['matches'])}"]
    if report["scan_truncated"]:
        result.append("Scan truncated by line limit; counts cover the scanned prefix only.")
    if report["rows_truncated"]:
        result.append("Metadata rows truncated by output limit; counts include all matching scanned lines.")
    result.append("Severities: " + ", ".join(f"{name}={count}" for name, count in report["matched_severities"].items()))
    result.append(f"Invalid JSON lines: {report['invalid_json_lines']} | Unavailable timestamps: {report['unknown_timestamp_lines']} | Excluded by missing timestamp: {report['time_filter_missing']}")
    if report["matches"]:
        result.append("Line | Severity | Timestamp parsed | Format")
        for item in report["matches"]:
            result.append(f"{item['line']} | {item['severity']} | {'yes' if item['timestamp_present'] else 'no'} | {item['format']}")
    return "\n".join(result) + "\n"


def bounded(low: int, high: int):
    def convert(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError:
            raise argparse.ArgumentTypeError("expected an integer") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return convert


def level_arg(raw: str) -> str:
    if raw.upper() not in ALIASES:
        raise argparse.ArgumentTypeError("unknown severity name")
    return ALIASES[raw.upper()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Filter local log metadata without printing messages or timestamps.")
    parser.add_argument("input", help="UTF-8 local log file, or - for stdin")
    parser.add_argument("--version", action="version", version=__version__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--severity", type=level_arg, action="append", metavar="LEVEL", help="Match exact severity; repeatable")
    group.add_argument("--min-severity", type=level_arg, metavar="LEVEL", help="Match severity or higher (UNKNOWN excluded)")
    parser.add_argument("--from", dest="since", metavar="TIMESTAMP", help="Inclusive ISO timestamp with offset")
    parser.add_argument("--until", metavar="TIMESTAMP", help="Exclusive ISO timestamp with offset")
    parser.add_argument("--assume-utc", action="store_true", help="Interpret timezone-less input and filter times as UTC")
    parser.add_argument("--max-lines", type=bounded(1, MAX_LINES), default=100_000, help="Maximum physical lines scanned (default 100000)")
    parser.add_argument("--limit", type=bounded(0, MAX_ROWS), default=100, help="Maximum output metadata rows (default 100; 0 summary only)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("-o", "--output", default="-", help="Create a new report file without overwriting (default stdout)")
    args = parser.parse_args(argv)
    try:
        if args.min_severity == "UNKNOWN":
            raise LogError("UNKNOWN is not an ordered minimum severity")
        since = timestamp(args.since, args.assume_utc)
        until = timestamp(args.until, args.assume_utc)
        if args.since is not None and since is None or args.until is not None and until is None:
            raise LogError("Invalid filter timestamp; use ISO time with an explicit offset or --assume-utc")
        if since is not None and until is not None and since >= until:
            raise LogError("--from must be earlier than --until")
        with source(args.input) as stream:
            report = sift(stream, severity=set(args.severity) if args.severity else None, minimum=args.min_severity, since=since, until=until, assume_utc=args.assume_utc, max_lines=args.max_lines, limit=args.limit)
        content = render(report, args.format)
        if args.output == "-":
            sys.stdout.write(content)
        else:
            with open(args.output, "x", encoding="utf-8", newline="\n") as output:
                output.write(content)
        return 0
    except LogError as exc:
        print(f"logsift: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("logsift: local input or output error (existing outputs are not overwritten)", file=sys.stderr)
        return 2
