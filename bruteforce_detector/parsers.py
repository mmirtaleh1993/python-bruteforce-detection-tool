from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Optional

from dateutil import parser as dtparser

LogType = Literal["ssh", "apache"]

# HTTP status codes that mean "authentication failed" in an Apache access log.
APACHE_FAILED_AUTH_STATUSES = {401, 403}


@dataclass(frozen=True)
class Event:
    ts: datetime
    ip: str
    username: Optional[str]
    source: LogType
    raw: str


_SSH_RE = re.compile(
    r"""^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*?
    Failed\spassword\sfor\s(?:invalid\suser\s)?(?P<user>[\w\-.]+)\s
    from\s(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)

# Common / combined log format:
# 1.2.3.4 - alice [19/Feb/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 512
_APACHE_RE = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)

_APACHE_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_ssh_line(line: str, year: int, tz: timezone) -> Optional[Event]:
    m = _SSH_RE.search(line)
    if not m:
        return None
    ts_str = f"{m.group('mon')} {m.group('day')} {year} {m.group('time')}"
    ts = dtparser.parse(ts_str).replace(tzinfo=tz)
    return Event(ts=ts, ip=m.group("ip"), username=m.group("user"), source="ssh", raw=line)


def parse_apache_line(line: str) -> Optional[Event]:
    """Return an Event only for failed-authentication requests (HTTP 401/403)."""
    m = _APACHE_RE.search(line)
    if not m:
        return None
    if int(m.group("status")) not in APACHE_FAILED_AUTH_STATUSES:
        return None
    try:
        ts = datetime.strptime(m.group("ts"), _APACHE_TS_FORMAT)
    except ValueError:
        return None
    user = m.group("user")
    return Event(
        ts=ts,
        ip=m.group("ip"),
        username=None if user == "-" else user,
        source="apache",
        raw=line,
    )


def parse_line(line: str, log_type: LogType, year: int, tz: timezone) -> Optional[Event]:
    if log_type == "ssh":
        return parse_ssh_line(line, year=year, tz=tz)
    if log_type == "apache":
        return parse_apache_line(line)
    return None
