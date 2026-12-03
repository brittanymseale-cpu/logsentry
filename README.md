# logsentry

This is a command line tool that  analyzes web server access logs, it parses raw log lines into a more structured information, errors and anomalies, it then gives you both terminal summary and a visual HTML report. It is to answer the simple question of “ What’s actually happing in this log, and should I panic?”

## Demo

$ logsentry analyze-log sample_access.log
Analyzed: sample_access.log
Total requests: 30
Status codes: {200: 21, 404: 3, 403: 3, 500: 3}

Top IPs:
  203.0.113.50: 8 requests (0.0% errors)
  192.168.1.10: 5 requests (20.0% errors)
  10.0.0.5: 5 requests (60.0% errors)
  203.0.113.9: 5 requests (100.0% errors)
  192.168.1.15: 4 requests (0.0% errors)

WARNING - Traffic spikes detected:
  203.0.113.50: 5+ requests in 10s

That 100% error rate on `203.0.113.9` isn't a fluke — it's a simulated attacker probing `/admin`, `/wp-login.php`, and `/phpmyadmin`, caught automatically without being told what to look for. Same with
 (1/3)
`10.0.0.5` at 60% — a broken API endpoint, flagged just from the data.

## Features

- **Log parsing** — regex-based parser for the Common Log Format (Apache/Nginx-style access logs), with named capture groups for readability
- **Statistics** — total requests, status code breakdown, top IPs, top requested paths
- **Error-rate detection** — automatically ranks IPs by what percentage of their requests failed (4xx/5xx), surfacing broken endpoints and suspicious scanners without manual filtering
- **Traffic spike detection** — a sliding-window algorithm flags bursts of N+ requests from one IP within a short time window
- **Three output modes** — human-readable terminal summary, machine-readable JSON, or a generated HTML report with color-coded tables and highlighted anomalies
- **Live watch mode** — `logsentry watch` tails a growing log file in real time, re-analyzing and refreshing the display every few seconds, like a lightweight monitoring dashboard

## Tech Stack

- **Python 3** — core language
- **Click** — CLI framework (subcommands, flags, help text)
- **Jinja2** — HTML report templating
- **re / datetime** — log parsing and time-window spike detection
- **pytest** — automated test suite (11 tests covering parsing edge cases and analysis logic)
- **Hatchling** — build backend for packaging

## How to Run

bash
Clone
git clone https://github.com/brittanymseale-cpu/logsentry.git
cd logsentry

Set up a virtual environment
python -m venv venv
venv\Scripts\activate      # Windows
source venv/bin/activate  # Mac/Linux
Install
pip install -e .

Analyze a log file
logsentry analyze-log <path-to-log>
logsentry analyze-log <path-to-log> --json
logsentry analyze-log <path-to-log> --html report.html
logsentry analyze-log <path-to-log> --alert-threshold 5 --alert-window 10

Watch a log file live
logsentry watch <path-to-log> --interval 3

## Running Tests

bash
pytest -v
`
` (2/3)
11 tests covering log line parsing (valid entries, malformed lines, empty files) and analysis logic (request counting, error-rate calculation, top-IP ranking, spike detection with and without bursts).


## Possible Improvements

- Support additional log formats (Nginx's combined format, JSON-structured logs)
- Add an `--exclude-ip` option to filter out known-good traffic (health checks, internal monitoring) from analysis
- Persist watch-mode history to a file so trends can be reviewed after the fact, not just live
- Publish to PyPI for one-command installation

## License

MIT — see [LICENSE](LICENSE)
