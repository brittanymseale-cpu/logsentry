from logsentry.parser import parse_line, parse_file


SAMPLE_LINE = '192.168.1.10 - - [01/Dec/2026:09:00:01 +0000] "GET /index.html HTTP/1.1" 200 2326'


def test_parse_line_valid_entry():
    entry = parse_line(SAMPLE_LINE)

    assert entry is not None
    assert entry.ip == "192.168.1.10"
    assert entry.method == "GET"
    assert entry.path == "/index.html"
    assert entry.status == 200
    assert entry.size == 2326


def test_parse_line_invalid_returns_none():
    entry = parse_line("this is not a valid log line")
    assert entry is None


def test_parse_line_empty_string_returns_none():
    entry = parse_line("")
    assert entry is None


def test_parse_file_skips_bad_lines(tmp_path):
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        SAMPLE_LINE + "\n" +
        "garbage line, not a log entry\n" +
        SAMPLE_LINE + "\n"
    )

    entries = parse_file(str(log_file))

    assert len(entries) == 2


def test_parse_file_empty_file_returns_empty_list(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("")

    entries = parse_file(str(log_file))

    assert entries == []
