import json

import click

from .analyzer import analyze
from .parser import parse_file, parse_line
from .reporter import generate_html_report


@click.group()
def cli():
    """logsentry - analyze web server logs for stats, errors, and anomalies."""
    pass


@cli.command()
@click.argument("log_file")
@click.option("--html", "html_output", default=None, help="Write an HTML report to this path.")
@click.option("--json", "as_json", is_flag=True, help="Output results as JSON.")
@click.option("--alert-threshold", default=5, help="Requests from one IP within the window to flag as a spike.")
@click.option("--alert-window", default=10, help="Time window in seconds for spike detection.")
def analyze_log(log_file, html_output, as_json, alert_threshold, alert_window):
    """Analyze LOG_FILE and report statistics, errors, and anomalies."""
    entries = parse_file(log_file)

    if not entries:
        click.echo(f"No valid log entries found in {log_file}")
        return

    result = analyze(entries, spike_threshold=alert_threshold, spike_window_seconds=alert_window)

    if html_output:
        generate_html_report(result, log_file, html_output)
        click.echo(f"HTML report written to {html_output}")

    if as_json:
        output = {
            "total_requests": result.total_requests,
            "top_ips": result.top_ips,
            "status_counts": result.status_counts,
            "top_paths": result.top_paths,
            "error_rate_by_ip": result.error_rate_by_ip,
            "traffic_spikes": result.traffic_spikes,
        }
        click.echo(json.dumps(output, indent=2))
    elif not html_output:
        click.echo(f"Analyzed: {log_file}")
        click.echo(f"Total requests: {result.total_requests}")
        click.echo(f"Status codes: {result.status_counts}")
        click.echo()
        click.echo("Top IPs:")
        for ip, count in result.top_ips[:5]:
            error_rate = result.error_rate_by_ip.get(ip, 0)
            click.echo(f"  {ip}: {count} requests ({error_rate}% errors)")

        if result.traffic_spikes:
            click.echo()
            click.echo("WARNING - Traffic spikes detected:")
            for spike in result.traffic_spikes:
                click.echo(f"  {spike['ip']}: {spike['count']}+ requests in {spike['window_seconds']}s")


import time


@cli.command()
@click.argument("log_file")
@click.option("--interval", default=3, help="Seconds between refreshes.")
@click.option("--alert-threshold", default=5, help="Requests from one IP within the window to flag as a spike.")
@click.option("--alert-window", default=10, help="Time window in seconds for spike detection.")
def watch(log_file, interval, alert_threshold, alert_window):
    """Watch LOG_FILE for new lines and show live stats."""
    click.echo(f"Watching {log_file} (refreshing every {interval}s, Ctrl+C to stop)...")
    click.echo()

    seen_lines = 0
    all_entries = []

    try:
        while True:
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            new_lines = lines[seen_lines:]
            if new_lines:
                new_entries = [parse_line(line) for line in new_lines]
                new_entries = [e for e in new_entries if e is not None]
                all_entries.extend(new_entries)
                seen_lines = len(lines)

                result = analyze(all_entries, spike_threshold=alert_threshold, spike_window_seconds=alert_window)

                click.clear()
                click.echo(f"Watching {log_file} | {len(new_lines)} new line(s) | {result.total_requests} total requests")
                click.echo(f"Status codes: {result.status_counts}")
                click.echo()
                click.echo("Top IPs:")
                for ip, count in result.top_ips[:5]:
                    error_rate = result.error_rate_by_ip.get(ip, 0)
                    click.echo(f"  {ip}: {count} requests ({error_rate}% errors)")

                if result.traffic_spikes:
                    click.echo()
                    click.echo("WARNING - Traffic spikes detected:")
                    for spike in result.traffic_spikes:
                        click.echo(f"  {spike['ip']}: {spike['count']}+ requests in {spike['window_seconds']}s")

            time.sleep(interval)
    except KeyboardInterrupt:
        click.echo()
        click.echo("Stopped watching.")
if __name__ == "__main__":
    cli()
