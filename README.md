# Network Change Detector

A Python and Nmap tool that scans approved targets, compares the result with a saved baseline, and reports only what changed.

Built for the CYB 333 Security Automation course project at National University.

## What it does

Checking a network manually requires running a port scan, reviewing a long list of results, and comparing them with earlier results. This tool performs that comparison automatically. It finds new hosts, missing hosts, newly opened ports, closed ports and changed services, and it marks risky ports (FTP, Telnet, SMB, RDP and VNC) as HIGH so that they receive attention first.

Each run produces:

- a timestamped JSON copy of the scan in `results/`
- a CSV report and an HTML report in `reports/`
- new lines in a running history log, `history/change_log.csv`

## Demo

A Telnet port (23) was opened deliberately, and the tool flagged it:

![Console output showing a new open Telnet port flagged as high risk](docs/screenshots/run_high_risk.png)

The matching HTML report shows the high risk row in red:

![HTML report with the high risk row highlighted](docs/screenshots/html_report.png)

Further screenshots (unit tests, the first run, a run with no changes, a closed port, and the CSV report) are in [docs/screenshots](docs/screenshots).

## How it works

```mermaid
flowchart LR
    A[config.json] --> B[scanner.py runs Nmap]
    B --> C[results folder: JSON scan]
    B --> D{Baseline saved?}
    D -- No --> E[Save scan as baseline]
    D -- Yes --> F[compare.py finds changes]
    F --> G[report.py writes CSV, HTML and history log]
```

The first run only creates the baseline. Every later run is compared against it.

## Getting started

You need Python 3.8 or later and Nmap. On Windows, install Nmap from https://nmap.org/download.html and select the option that adds it to the PATH. On Debian or Ubuntu use `sudo apt-get install nmap`, and on macOS use `brew install nmap`.

```
git clone https://github.com/tantran59223-cmd/CYB333.git
cd CYB333
pip install -r requirements.txt
python main.py
```

The first run saves a baseline. A second run compares the new scan with that baseline. When nothing has changed, the output is:

```
No changes detected since the baseline.
```

Scan only systems that you own or have written permission to scan. The default target in `config.json` is the local computer (`127.0.0.1`).

## Testing change detection

A computer that is not in use rarely changes between scans, so `demo_open_port.py` opens a port deliberately to create a change.

1. Run `python main.py` once to create the baseline.
2. In a second terminal, run `python demo_open_port.py` (it opens port 23 and keeps it open).
3. In the first terminal, run `python main.py` again. The new port is reported as a HIGH risk finding.
4. Press Ctrl+C in the second terminal to close the port. To see a closed port reported, run `python main.py --update-baseline` while the port is still open, then close it and scan again.

If port 23 cannot be opened on Windows, run the terminal as Administrator or choose another port, for example `python demo_open_port.py 21`.

## Configuration

Settings live in `config.json`:

| Setting | What it does |
|---|---|
| `authorized` | Must be `true` or the tool refuses to run. Set it only after confirming you have permission. |
| `targets` | List of IP addresses or hostnames to scan. |
| `ports` | Port range such as `"1-1024"` or a list such as `"22,80,443"`. |
| `service_detection` | `true` adds Nmap version detection. This is slower but catches version changes. |
| `high_risk_ports` | Port number and label for each port that should be flagged HIGH. |

Command line options:

| Option | What it does |
|---|---|
| `--config FILE` | Use a different config file. |
| `--update-baseline` | Save the current scan as the new baseline after reporting. |

The baseline is never replaced automatically, so a change cannot be overlooked.

## Reading the reports

The CSV and HTML reports have the same columns:

| Column | Meaning |
|---|---|
| `detected` | Time of the scan that found the change |
| `type` | new host, missing host, new port, closed port or changed service |
| `host` and `port` | Where the change happened |
| `detail` | The service name, or the old and new service for a change |
| `risk` | `HIGH` for a new or changed service on a port in `high_risk_ports` |

## Testing

```
python -m unittest discover -v
```

The 15 unit tests cover the comparison logic (new ports, closed ports, changed services and versions, new and missing hosts, empty scans, older baseline files), the high risk flagging, and the CSV, HTML and history log output. They do not need Nmap.

## Project structure

```
config.json          Targets, port range and high risk port labels
main.py              Command line entry point
scanner.py           Runs the Nmap scan and saves timestamped results
compare.py           Compares a scan with the baseline and flags risks
report.py            Writes the CSV and HTML reports and the history log
demo_open_port.py    Opens a port deliberately for testing
tests/               Unit tests for compare.py and report.py
docs/screenshots/    Screenshots used in this README
results/             Saved scans (created on first run)
baseline/            The saved baseline (created on first run)
reports/             CSV and HTML reports (created when a baseline exists)
history/             Running log of every change found
```

## Scheduling

The tool does not schedule itself. Use Task Scheduler on Windows or cron on Linux and macOS. Example cron entry that runs every day at 2 AM:

```
0 2 * * * cd /path/to/CYB333 && python3 main.py
```

## Limitations

- Only TCP ports are scanned, using a normal connect scan (`-sT`), so no administrator rights are needed.
- Targets are scanned one at a time.
- A host that blocks Nmap probes may appear as a missing host.
- There are no email or chat alerts yet. Reports are written to files only.

## Responsible use

Scanning systems without permission may be illegal. The `authorized` setting is a safeguard and a reminder, not a replacement for real permission. No API keys or passwords are used in this project.

## About this project

Author: Tan Tran, CYB 333 Security Automation, National University, December 2026.
AI tools (ChatGPT and Claude) were used for planning, code review and test ideas, and every suggestion was tested before it was accepted. This is a course project and is not intended for production use.
