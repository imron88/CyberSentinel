"""
Parse raw auth.log and nginx access.log lines into structured LogEvent objects.
"""
import re
from datetime import datetime, timezone
from typing import List, Optional
from models import LogEvent

# ── SSH / auth.log patterns ───────────────────────────────────────────────────
_AUTH_ACCEPT = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+) .+ sshd\[(\d+)\]: "
    r"Accepted \S+ for (\S+) from ([\d.a-fA-F:]+) port (\d+)"
)
_AUTH_FAIL = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+) .+ sshd\[(\d+)\]: "
    r"Failed \S+ for (?:invalid user )?(\S+) from ([\d.a-fA-F:]+) port (\d+)"
)
_AUTH_CONN_CLOSE = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+) .+ sshd\[(\d+)\]: "
    r"Connection closed by ([\d.a-fA-F:]+) port (\d+)"
)
_AUTH_INVALID = re.compile(
    r"(\w+ \d+ \d+:\d+:\d+) .+ sshd\[(\d+)\]: "
    r"Invalid user (\S+) from ([\d.a-fA-F:]+)"
)

# ── nginx access.log combined pattern ─────────────────────────────────────────
_NGINX = re.compile(
    r'([\d.a-fA-F:]+) - - \[(.+?)\] '
    r'"(\S+) (\S+) \S+" (\d{3}) (\d+)'
)

_CURRENT_YEAR = datetime.now().year


def _parse_auth_ts(raw: str) -> datetime:
    """Parse 'Jun 03 14:22:01' style timestamps."""
    try:
        dt = datetime.strptime(f"{raw} {_CURRENT_YEAR}", "%b %d %H:%M:%S %Y")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _parse_nginx_ts(raw: str) -> datetime:
    """Parse '03/Jun/2024:14:22:01 +0000' style timestamps."""
    try:
        dt = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def parse_auth_line(line: str) -> Optional[LogEvent]:
    line = line.strip()
    if not line:
        return None

    m = _AUTH_ACCEPT.search(line)
    if m:
        return LogEvent(
            timestamp=_parse_auth_ts(m.group(1)),
            source_ip=m.group(4),
            username=m.group(3),
            event_type="ssh_login",
            status="success",
            port=int(m.group(5)),
            raw_line=line,
        )

    m = _AUTH_FAIL.search(line)
    if m:
        return LogEvent(
            timestamp=_parse_auth_ts(m.group(1)),
            source_ip=m.group(4),
            username=m.group(3),
            event_type="ssh_fail",
            status="failed",
            port=int(m.group(5)),
            raw_line=line,
        )

    m = _AUTH_CONN_CLOSE.search(line)
    if m:
        return LogEvent(
            timestamp=_parse_auth_ts(m.group(1)),
            source_ip=m.group(3),
            event_type="port_probe",
            status="closed",
            port=int(m.group(4)),
            raw_line=line,
        )

    m = _AUTH_INVALID.search(line)
    if m:
        return LogEvent(
            timestamp=_parse_auth_ts(m.group(1)),
            source_ip=m.group(4),
            username=m.group(3),
            event_type="invalid_user",
            status="failed",
            raw_line=line,
        )

    return None


def parse_access_line(line: str) -> Optional[LogEvent]:
    line = line.strip()
    if not line:
        return None
    m = _NGINX.match(line)
    if not m:
        return None
    ip, ts_raw, method, url, code_str, size_str = m.groups()
    code = int(code_str)
    event_type = "nginx_access"
    if code >= 400:
        event_type = "nginx_error"
    return LogEvent(
        timestamp=_parse_nginx_ts(ts_raw),
        source_ip=ip,
        event_type=event_type,
        method=method,
        url=url,
        response_code=code,
        bytes_sent=int(size_str),
        status="ok" if code < 400 else "error",
        raw_line=line,
    )


def parse_file(path: str, log_type: str = "auth") -> List[LogEvent]:
    """Parse an entire log file and return a list of LogEvent objects."""
    events: List[LogEvent] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if log_type == "auth":
                    ev = parse_auth_line(line)
                else:
                    ev = parse_access_line(line)
                if ev is not None:
                    events.append(ev)
    except FileNotFoundError:
        print(f"[log_parser] File not found: {path}")
    return events


def parse_lines(lines: List[str], log_type: str = "auth") -> List[LogEvent]:
    events: List[LogEvent] = []
    for line in lines:
        if log_type == "auth":
            ev = parse_auth_line(line)
        else:
            ev = parse_access_line(line)
        if ev is not None:
            events.append(ev)
    return events
