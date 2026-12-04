import json
import os
from datetime import datetime

import nmap


def run_scan(targets, ports, service_detection=True):
    """Run an Nmap scan against the given targets and ports.

    Returns a plain dictionary structured as:
    {
        "scan_time": "2026-12-06T10:00:00",
        "hosts": {
            "<ip>": {
                "state": "up",
                "ports": {
                    "<port>": {"state": "open", "service": "ssh",
                               "version": "OpenSSH 8.9"}
                }
            }
        }
    }
    """
    # -sT is a normal TCP connect scan so it works without admin rights.
    # I first tried adding --open here, but then nmap leaves out any host
    # that has zero open ports, and the tool thought the host had
    # disappeared. So the open port filter is done in the loop below.
    arguments = "-sT"

    # -sV asks nmap to guess the service version on every open port. I
    # turned it on so the "changed service" check can catch a version
    # change and not just a different service name.
    if service_detection:
        arguments += " -sV"

    try:
        scanner = nmap.PortScanner()
    except nmap.PortScannerError:
        # this happens when nmap is not installed or not in the PATH
        raise RuntimeError("Nmap was not found. Install it from "
                           "https://nmap.org/download.html and make sure "
                           "it is in your PATH.")

    result = {
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "hosts": {},
    }

    for target in targets:
        try:
            scanner.scan(hosts=target, ports=ports, arguments=arguments)
        except nmap.PortScannerError as error:
            # a bad target or port range ends up here
            raise RuntimeError(f"Nmap could not scan {target}: {error}")

        for host in scanner.all_hosts():
            host_info = scanner[host]
            port_data = {}

            if "tcp" in host_info:
                for port, info in host_info["tcp"].items():
                    # nmap can also list closed or filtered ports, and
                    # those would show up as fake changes, so skip them
                    if info.get("state") != "open":
                        continue

                    # product and version are empty strings if nmap
                    # could not work them out
                    version = f"{info.get('product', '')} " \
                              f"{info.get('version', '')}".strip()
                    port_data[str(port)] = {
                        "state": info.get("state", "unknown"),
                        "service": info.get("name", "unknown"),
                        "version": version,
                    }

            result["hosts"][host] = {
                "state": host_info.state(),
                "ports": port_data,
            }

    return result


def save_scan(result, results_dir="results"):
    """Save a scan result as a timestamped JSON file and return its path."""
    os.makedirs(results_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(results_dir, f"scan_{timestamp}.json")

    with open(path, "w") as f:
        json.dump(result, f, indent=2)

    return path
