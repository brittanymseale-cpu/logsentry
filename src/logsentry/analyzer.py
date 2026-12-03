from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .parser import LogEntry


@dataclass
class AnalysisResult:
    total_requests: int
    top_ips: list[tuple[str, int]]
    status_counts: dict[int, int]
    top_paths: list[tuple[str, int]]
    error_rate_by_ip: dict[str, float]
    traffic_spikes: list[dict] = field(default_factory=list)


def analyze(entries: list[LogEntry], spike_threshold: int = 5, spike_window_seconds: int = 10) -> AnalysisResult:
    """Run full analysis over a list of parsed log entries."""
    if not entries:
        return AnalysisResult(
            total_requests=0,
            top_ips=[],
            status_counts={},
            top_paths=[],
            error_rate_by_ip={},
            traffic_spikes=[],
        )

    ip_counter = Counter(e.ip for e in entries)
    path_counter = Counter(e.path for e in entries)
    status_counter = Counter(e.status for e in entries)

    # Error rate per IP: what % of each IP's requests were 4xx/5xx
    requests_by_ip = defaultdict(list)
    for e in entries:
        requests_by_ip[e.ip].append(e)

    error_rate_by_ip = {}
    for ip, ip_entries in requests_by_ip.items():
        errors = sum(1 for e in ip_entries if e.status >= 400)
        error_rate_by_ip[ip] = round(errors / len(ip_entries) * 100, 1)

    traffic_spikes = detect_spikes(entries, spike_threshold, spike_window_seconds)

    return AnalysisResult(
        total_requests=len(entries),
        top_ips=ip_counter.most_common(10),
        status_counts=dict(status_counter),
        top_paths=path_counter.most_common(10),
        error_rate_by_ip=error_rate_by_ip,
        traffic_spikes=traffic_spikes,
    )


def detect_spikes(entries: list[LogEntry], threshold: int, window_seconds: int) -> list[dict]:
    """Detect bursts: N+ requests from the same IP within a short time window."""
    sorted_entries = sorted(entries, key=lambda e: e.timestamp)
    spikes = []

    by_ip = defaultdict(list)
    for e in sorted_entries:
        by_ip[e.ip].append(e)

    for ip, ip_entries in by_ip.items():
        window_start = 0
        for i in range(len(ip_entries)):
            while (ip_entries[i].timestamp - ip_entries[window_start].timestamp) > timedelta(seconds=window_seconds):
                window_start += 1
            count_in_window = i - window_start + 1
            if count_in_window >= threshold:
                spikes.append({
                    "ip": ip,
                    "count": count_in_window,
                    "window_seconds": window_seconds,
                    "start_time": ip_entries[window_start].timestamp.isoformat(),
                    "end_time": ip_entries[i].timestamp.isoformat(),
                })
                break  # one report per IP is enough

    return spikes
