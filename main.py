import argparse
import json
import os
import re
import sys
from datetime import datetime

from scanner import run_scan, save_scan
from compare import compare_scans, has_changes, flag_high_risk
from report import write_csv_report, write_html_report, append_history

BASELINE_PATH = os.path.join("baseline", "baseline.json")


def load_config(path):
    # catch a missing or broken config file so the user gets a plain
    # message instead of a long Python error
    try:
        with open(path) as f:
            config = json.load(f)
    except FileNotFoundError:
        print(f"Error: config file '{path}' was not found.")
        sys.exit(1)
    except json.JSONDecodeError as error:
        print(f"Error: '{path}' is not valid JSON ({error}).")
        sys.exit(1)

    # the tool will not run unless the config says the targets are approved
    if not config.get("authorized", False):
        print("Error: config.json does not have \"authorized\": true. "
              "Set it only after confirming you own or have written "
              "permission to scan every target listed.")
        sys.exit(1)

    # make sure the settings we need are really there
    if not config.get("targets") or not isinstance(config["targets"], list):
        print("Error: config.json needs a non-empty \"targets\" list.")
        sys.exit(1)

    # ports must look like "22", "1-1024" or "22,80,443"; anything else
    # (like letters) used to give an empty scan that looked like a
    # missing host, so I check it here first
    ports = str(config.get("ports", ""))
    if not re.fullmatch(r"\d+(-\d+)?(,\d+(-\d+)?)*", ports):
        print("Error: config.json needs a \"ports\" value like "
              "\"1-1024\" or \"22,80,443\".")
        sys.exit(1)

    return config


def load_baseline():
    if not os.path.exists(BASELINE_PATH):
        return None
    try:
        with open(BASELINE_PATH) as f:
            return json.load(f)
    except json.JSONDecodeError:
        # a damaged baseline is treated like no baseline at all
        print("Warning: the baseline file is damaged, so a new one "
              "will be created.")
        return None


def save_baseline(scan_result):
    os.makedirs("baseline", exist_ok=True)
    with open(BASELINE_PATH, "w") as f:
        json.dump(scan_result, f, indent=2)


def main():
    parser = argparse.ArgumentParser(
        description="Scan authorized targets and report changes "
                    "against a saved baseline."
    )
    parser.add_argument("--config", default="config.json",
                        help="Path to the config file "
                             "(default: config.json)")
    parser.add_argument("--update-baseline", action="store_true",
                        help="Save this scan as the new baseline "
                             "after reporting")
    args = parser.parse_args()

    config = load_config(args.config)
    targets = config["targets"]
    ports = config["ports"]
    high_risk_ports = config.get("high_risk_ports", {})
    service_detection = config.get("service_detection", True)

    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
          f"Scanning {len(targets)} authorized target(s) on ports {ports}...")

    # run the scan, and stop with a clear message if nmap fails
    try:
        current_scan = run_scan(targets, ports, service_detection)
    except RuntimeError as error:
        print(f"Error: {error}")
        sys.exit(1)

    scan_path = save_scan(current_scan)
    print(f"Scan saved to {scan_path}")

    baseline = load_baseline()

    # first run: nothing to compare with, so this scan becomes the baseline
    if baseline is None:
        print("No baseline found. Saving this scan as the initial baseline.")
        save_baseline(current_scan)
        print("Baseline created. Run this script again after the network "
              "changes to see a comparison.")
        return

    diff = compare_scans(baseline, current_scan)
    flagged = flag_high_risk(diff, high_risk_ports)

    detected = current_scan["scan_time"]
    csv_path = write_csv_report(diff, flagged, detected=detected)
    html_path = write_html_report(diff, flagged, detected=detected)
    print(f"Reports written to {csv_path} and {html_path}")

    if has_changes(diff):
        history_path = append_history(diff, flagged, detected)
        print(f"Changes added to the history log at {history_path}")

        print("\nChanges detected since the baseline:")
        print(f"  New hosts: {len(diff['new_hosts'])}")
        print(f"  Missing hosts: {len(diff['missing_hosts'])}")
        print(f"  New open ports: {len(diff['new_ports'])}")
        print(f"  Closed ports: {len(diff['closed_ports'])}")
        print(f"  Changed services: {len(diff['changed_services'])}")

        if flagged:
            print("\n*** HIGH RISK FINDINGS ***")
            for item in flagged:
                print(f"  {item['host']}:{item['port']} ({item['label']}) "
                      f"- {item['reason']}")
    else:
        print("\nNo changes detected since the baseline.")

    # only replace the baseline when asked, so a change is never hidden
    if args.update_baseline:
        save_baseline(current_scan)
        print("\nBaseline updated to reflect this scan.")


if __name__ == "__main__":
    main()
