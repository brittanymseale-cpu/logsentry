from datetime import datetime, timedelta, timezone

from logsentry.parser import LogEntry
from logsentry.analyzer import analyze, detect_spikes


def make_entry(ip, status, timestamp, path="/index.html"):
    return LogEntry(
        ip=ip,
        timestamp=timestamp,
        method="GET",
        path=path,
        status=status,
        size=100,
    )


def test_analyze_empty_list_returns_zeroed_result():
    result = analyze([])
    assert result.total_requests == 0
    assert result.top_ips == []
    assert result.traffic_spikes == []


def test_analyze_counts_total_requests():
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = [make_entry("1.1.1.1", 200, base_time) for _ in range(3)]

    result = analyze(entries)

    assert result.total_requests == 3


def test_analyze_error_rate_calculation():
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = [
        make_entry("1.1.1.1", 200, base_time),
        make_entry("1.1.1.1", 500, base_time),
        make_entry("1.1.1.1", 500, base_time),
    ]

    result = analyze(entries)

    assert result.error_rate_by_ip["1.1.1.1"] == 66.7


def test_analyze_top_ips_ranking():
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = (
        [make_entry("1.1.1.1", 200, base_time) for _ in range(5)] +
        [make_entry("2.2.2.2", 200, base_time) for _ in range(2)]
    )

    result = analyze(entries)

    assert result.top_ips[0] == ("1.1.1.1", 5)
    assert result.top_ips[1] == ("2.2.2.2", 2)


def test_detect_spikes_finds_burst():
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = [
        make_entry("1.1.1.1", 200, base_time + timedelta(seconds=i))
        for i in range(6)
    ]

    spikes = detect_spikes(entries, threshold=5, window_seconds=10)

    assert len(spikes) == 1
    assert spikes[0]["ip"] == "1.1.1.1"


def test_detect_spikes_no_burst_returns_empty():
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = [
        make_entry("1.1.1.1", 200, base_time + timedelta(seconds=i * 20))
        for i in range(3)
    ]

    spikes = detect_spikes(entries, threshold=5, window_seconds=10)

    assert spikes == []
