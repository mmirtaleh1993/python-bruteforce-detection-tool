# Python Brute-Force Detection Tool

![CI](https://github.com/mmirtaleh1993/python-bruteforce-detection-tool/actions/workflows/ci.yml/badge.svg)

A small command-line tool that reads **SSH** (`auth.log` / `secure`) and **Apache access** logs and flags IP addresses that show brute-force behaviour, using a **sliding time window** per source IP.

It works the same way a basic SIEM correlation rule does: *"N failed logins from the same IP within M minutes"*, and writes the results to JSON and CSV so they can be reviewed or imported elsewhere.

## Features

- Parses failed SSH logins (`Failed password for [invalid user] <user> from <ip>`)
- Parses Apache access logs and counts only failed authentication responses (**HTTP 401 / 403**), so normal page views are not treated as attacks
- Sliding-window detection per IP with configurable threshold and window size
- Risk rating: **Medium** at the threshold, **High** at twice the threshold
- Lists the usernames that were tried inside the window
- **Batch mode**: analyse a whole log file and export `report.json` and `report.csv`
- **Realtime mode**: follow a growing log file (`tail -f` style) and alert once per burst
- Unit tests (pytest) and linting (ruff) run automatically on every push with GitHub Actions

## Installation

Requires Python 3.11 or newer.

```bash
git clone https://github.com/mmirtaleh1993/python-bruteforce-detection-tool.git
cd python-bruteforce-detection-tool
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Analyse the included sample SSH log:

```bash
python detector.py --log sample_logs/ssh.log --type ssh --year 2026
```

Example output:

```text
✅ Completed. Findings: 1
🧾 JSON: output/report.json
📊 CSV : output/report.csv

⚠ 192.168.1.10 | attempts=6 in 5m | risk=Medium | users=admin,root,test
```

Analyse the included sample Apache log:

```bash
python detector.py --log sample_logs/apache_access.log --type apache
```

Watch a live log file and print alerts as they happen:

```bash
sudo python detector.py --log /var/log/auth.log --type ssh --realtime
```

### Options

| Option | Default | Description |
|---|---|---|
| `--log` | required | Path to the log file |
| `--type` | required | `ssh` or `apache` |
| `--threshold` | `5` | Failed attempts within the window that trigger a finding |
| `--window` | `5` | Window size in minutes |
| `--out` | `output` | Folder for `report.json` and `report.csv` (batch mode) |
| `--year` | current year | Year to use for SSH timestamps (syslog lines have no year) |
| `--realtime` | off | Follow the file and alert in real time |

## How it works

1. Each log line is parsed into an event (time, source IP, username). Lines that are not failed logins are ignored.
2. Events are kept in a queue per IP. Events older than the window are dropped from the front of the queue.
3. When the queue for an IP reaches the threshold, a finding is created with the attempt count, first/last seen time, risk level and usernames.
4. In batch mode the strongest finding per IP is exported. In realtime mode an alert is printed once per burst.

## Project structure

```text
detector.py                  # command-line entry point
bruteforce_detector/
    parsers.py               # SSH and Apache log parsing
    detector.py              # sliding-window detection logic
    reporting.py             # JSON / CSV export
    utils.py                 # tail -f helper for realtime mode
sample_logs/                 # example logs for testing
tests/                       # pytest unit tests
.github/workflows/ci.yml     # GitHub Actions: lint + tests
```

## Running the tests

```bash
pip install -r requirements-dev.txt
ruff check .
pytest
```

## Limitations and next steps

- SSH logs in the newer `journalctl` / ISO-timestamp format are not parsed yet
- No allow-list for trusted IPs
- Possible additions: GeoIP lookup for source IPs, export to a SIEM (e.g. Splunk HEC), detection of password spraying (one IP, many usernames)

## Disclaimer

Built for learning and defensive security purposes. The sample logs contain only documentation / private IP addresses.
