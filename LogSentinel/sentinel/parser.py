"""Parse Apache / Nginx "combined" access-log lines into LogEntry objects.

Example line:
203.0.113.7 - - [26/Nov/2026:18:49:01 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"

Only the standard library is used, so there is nothing to install.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Tuple

# The request path is matched loosely (.*?) because attackers often send
# requests containing spaces or quotes, and the server logs them as-is.
LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<path>.*?)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# 26/Nov/2026:18:49:01 +0530
_TIME_PATTERN = re.compile(
    r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$"
)


@dataclass
class LogEntry:
    line_no: int
    raw: str
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int
    referer: str
    agent: str


def _parse_time(text: str) -> Optional[datetime]:
    """Parse an Apache timestamp without depending on the computer's locale."""
    m = _TIME_PATTERN.match(text.strip())
    if not m:
        return None
    day, mon, year, hh, mm, ss, sign, tzh, tzm = m.groups()
    month = _MONTHS.get(mon.capitalize())
    if not month:
        return None
    offset = timedelta(hours=int(tzh), minutes=int(tzm))
    if sign == "-":
        offset = -offset
    try:
        return datetime(
            int(year), month, int(day), int(hh), int(mm), int(ss),
            tzinfo=timezone(offset),
        )
    except ValueError:
        return None


def parse_line(line: str, line_no: int = 0) -> Optional[LogEntry]:
    """Turn one log line into a LogEntry, or None if the line is not valid."""
    line = line.rstrip("\r\n")
    m = LOG_PATTERN.match(line)
    if not m:
        return None
    when = _parse_time(m.group("time"))
    if when is None:
        return None
    size_text = m.group("size")
    return LogEntry(
        line_no=line_no,
        raw=line,
        ip=m.group("ip"),
        time=when,
        method=m.group("method").upper(),
        path=m.group("path"),
        status=int(m.group("status")),
        size=int(size_text) if size_text.isdigit() else 0,
        referer=m.group("referer") or "-",
        agent=m.group("agent") or "-",
    )


def parse_lines(lines: Iterable[str]) -> Tuple[List[LogEntry], int]:
    """Parse many lines. Returns (entries, number_of_lines_skipped)."""
    entries: List[LogEntry] = []
    skipped = 0
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        entry = parse_line(line, number)
        if entry is None:
            skipped += 1
        else:
            entries.append(entry)
    return entries, skipped


def parse_file(path: str) -> Tuple[List[LogEntry], int]:
    """Read a log file from disk and parse it."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle)
