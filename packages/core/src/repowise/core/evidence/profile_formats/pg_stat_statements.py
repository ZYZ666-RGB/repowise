"""A ``pg_stat_statements`` export as ``psql --csv`` writes it: production statement statistics.

One SELECT, run against the production database by whoever may read it, gives
a file ``repowise evidence add`` reads with no connector::

    psql "$DATABASE_URL" --csv -c "select now() as captured_at, queryid, query,
      calls, total_exec_time, mean_exec_time, rows, stats_since
      from pg_stat_statements" > statements.csv

The first line is the header ``psql --csv`` writes (column names); every
other line is one statement. Read by name, so any column order and any
extra column works: ``calls`` and ``total_exec_time`` (``total_time``
before PostgreSQL 13) are required, plus ``queryid`` or ``query``.
``mean_exec_time`` (``mean_time``), ``rows``, ``stats_since`` (PostgreSQL
17) and ``captured_at`` (``now()`` in the same SELECT) are read when present.

Each row becomes a ``statement_stats`` entry. The statement's id is
``queryid`` as 16 hex digits, or a digest of the text when the export left
``queryid`` out. Rows of one statement for several users or databases add up
to one entry (their mean is the summed time over the summed calls). The
text goes through the v1 reader, which keeps it short and masks every value
(``format_v1.statement_text``); ``pg_stat_statements`` has already replaced
constants with ``$n``. Planning time is not read: the totals are execution
time. The window starts at the earliest ``stats_since`` and ends at
``captured_at``; either is unknown when the export left it out, since the
counters are cumulative since the last reset.
"""

from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime
from typing import Any

from ..format_v1 import EVIDENCE_FORMAT, EvidenceFormatError, statement_text

_TOTAL = ("total_exec_time", "total_time")
_MEAN = ("mean_exec_time", "mean_time")
_HINT = (
    'export it with psql --csv -c "select queryid, query, calls, total_exec_time, '
    'mean_exec_time, rows from pg_stat_statements"'
)


def _header(head: bytes) -> list[str] | None:
    line = head.lstrip(b"\xef\xbb\xbf").split(b"\n", 1)[0].rstrip(b"\r")
    try:
        text = line.decode("ascii")
    except UnicodeDecodeError:
        return None
    return [name.strip().strip('"').lower() for name in text.split(",")]


def _claims(columns: list[str]) -> bool:
    names = set(columns)
    return (
        "calls" in names
        and any(name in names for name in _TOTAL)
        and ("queryid" in names or "query" in names)
    )


def sniff(head: bytes) -> bool:
    columns = _header(head)
    return columns is not None and _claims(columns)


def _number(value: str | None) -> float | None:
    if value is None or not value.strip():
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _first(row: dict[str, str], names: tuple[str, ...]) -> str | None:
    return next((row[name] for name in names if row.get(name) not in (None, "")), None)


def _fingerprint(row: dict[str, str]) -> str | None:
    """``queryid`` as 16 hex digits (two's complement), else a digest of the text."""
    raw = (row.get("queryid") or "").strip()
    if raw:
        try:
            return f"{int(raw) & 0xFFFFFFFFFFFFFFFF:016x}"
        except ValueError:
            return None
    text = statement_text(row.get("query"))
    if text is None:
        return None
    return hashlib.blake2b(text.encode("utf-8"), digest_size=8).hexdigest()


def _instant(value: str | None) -> str | None:
    """A ``timestamptz`` as psql prints it (``2026-11-26 09:00:00.12+00``) in ISO 8601."""
    if value is None or not value.strip():
        return None
    text = value.strip().replace(" ", "T", 1)
    # psql prints a whole-hour offset as ``+00``; ISO 8601 wants ``+00:00``.
    if len(text) > 3 and text[-3] in "+-" and text[-2:].isdigit():
        text += ":00"
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        return None
    return at.isoformat() if at.tzinfo is not None else None


def to_v1(data: bytes) -> dict[str, Any]:
    """The whole export as a v1 ``statement_stats`` document; entries are checked by the v1 parser."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = None
    reader = csv.DictReader(io.StringIO(text)) if text is not None else None
    columns = [name.strip().lower() for name in (reader.fieldnames or [])] if reader else []
    if reader is None or not _claims(columns):
        raise EvidenceFormatError(
            "the file is not a pg_stat_statements CSV: its header needs calls, "
            "total_exec_time and queryid or query",
            _HINT,
        )
    reader.fieldnames = columns
    totals: dict[str, dict[str, Any]] = {}
    skipped = 0
    starts: list[str] = []
    ends: list[str] = []
    for row in reader:
        fp = _fingerprint(row)
        calls = _number(row.get("calls"))
        if fp is None or calls is None or calls != int(calls) or calls < 0:
            skipped += 1
            continue
        total = _number(_first(row, _TOTAL))
        rows = _number(row.get("rows"))
        entry = totals.setdefault(
            fp,
            {
                "statement_fp": fp,
                "query": row.get("query"),
                "calls": 0,
                "total_ms": None,
                "rows": None,
                "_mean": _number(_first(row, _MEAN)),
                "_parts": 0,
            },
        )
        entry["calls"] += int(calls)
        if total is not None:
            entry["total_ms"] = (entry["total_ms"] or 0.0) + total
        if rows is not None and rows == int(rows):
            entry["rows"] = (entry["rows"] or 0) + int(rows)
        entry["_parts"] += 1
        if since := _instant(row.get("stats_since")):
            starts.append(since)
        if captured := _instant(row.get("captured_at")):
            ends.append(captured)
    statements = []
    for entry in totals.values():
        parts, mean = entry.pop("_parts"), entry.pop("_mean")
        if parts > 1 or mean is None:
            # Summed over users and databases: the mean of the sum.
            total, calls = entry["total_ms"], entry["calls"]
            mean = total / calls if total is not None and calls else None
        entry["mean_ms"] = mean
        statements.append(entry)
    document: dict[str, Any] = {
        "format": EVIDENCE_FORMAT,
        "kind": "statement_stats",
        "tool": {"name": "pg_stat_statements"},
        "statements": statements,
    }
    if skipped:
        document["skipped"] = {"unreadable_row": skipped}
    if starts or ends:
        # Text times compare in order only with one offset; sort parsed ones.
        document["window"] = {
            "start": min(starts, key=datetime.fromisoformat) if starts else None,
            "end": max(ends, key=datetime.fromisoformat) if ends else None,
        }
    return document


__all__ = ["sniff", "to_v1"]
