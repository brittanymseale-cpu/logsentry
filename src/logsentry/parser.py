import re
from dataclasses import dataclass
from datetime import datetime


@dataclass
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    path: str
    status: int
    size: int


# Common Log Format: IP - - [timestamp] "METHOD path HTTP/version" status size
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" '
    r'(?P<status>\d+) (?P<size>\d+)'
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str) -> LogEntry | None:
    """Parse a single Common Log Format line. Returns None if it doesn't match."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    try:
        timestamp = datetime.strptime(match.group("timestamp"), TIMESTAMP_FORMAT)
    except ValueError:
        return None

    return LogEntry(
        ip=match.group("ip"),
        timestamp=timestamp,
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        size=int(match.group("size")),
    )


def parse_file(path: str) -> list[LogEntry]:
    """Parse an entire log file, skipping any lines that don't match the format."""
    entries = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            entry = parse_line(line)
            if entry is not None:
                entries.append(entry)
    return entries

