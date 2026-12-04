def _label(info):
    """Put the service name and version into one short string so it is
    easy to print and to compare.
    """
    return f"{info['service']} {info.get('version', '')}".strip()


def compare_scans(baseline, current):
    """Compare a baseline scan against a current scan and return the
    differences: new hosts, hosts that went down, new open ports,
    ports that closed, and services that changed on a shared port.
    """
    diff = {
        "new_hosts": [],
        "missing_hosts": [],
        "new_ports": [],
        "closed_ports": [],
        "changed_services": [],
    }

    baseline_hosts = baseline.get("hosts", {})
    current_hosts = current.get("hosts", {})

    # hosts that are in the new scan but were not in the baseline
    for host in current_hosts:
        if host not in baseline_hosts:
            diff["new_hosts"].append(host)

    # hosts that were in the baseline but did not answer this time
    for host in baseline_hosts:
        if host not in current_hosts:
            diff["missing_hosts"].append(host)

    # now compare the ports, but only for hosts that are in both scans
    for host in current_hosts:
        if host not in baseline_hosts:
            continue

        baseline_ports = baseline_hosts[host].get("ports", {})
        current_ports = current_hosts[host].get("ports", {})

        for port, info in current_ports.items():
            if port not in baseline_ports:
                diff["new_ports"].append(
                    {"host": host, "port": port, "service": _label(info)}
                )
            elif _label(info) != _label(baseline_ports[port]):
                diff["changed_services"].append(
                    {
                        "host": host,
                        "port": port,
                        "old_service": _label(baseline_ports[port]),
                        "new_service": _label(info),
                    }
                )

        for port in baseline_ports:
            if port not in current_ports:
                diff["closed_ports"].append({"host": host, "port": port})

    return diff


def has_changes(diff):
    """Return True if the diff contains any difference at all."""
    return any(diff[key] for key in diff)


def flag_high_risk(diff, high_risk_ports):
    """Return the entries from new_ports and changed_services whose port
    number appears in the high_risk_ports mapping from config.json.
    """
    flagged = []

    # a brand new open port is the most important thing to catch
    for entry in diff["new_ports"]:
        if entry["port"] in high_risk_ports:
            flagged.append(
                {
                    "host": entry["host"],
                    "port": entry["port"],
                    "label": high_risk_ports[entry["port"]],
                    "reason": "newly open high risk port",
                }
            )

    # a service that changed on a risky port is also worth a look
    for entry in diff["changed_services"]:
        if entry["port"] in high_risk_ports:
            flagged.append(
                {
                    "host": entry["host"],
                    "port": entry["port"],
                    "label": high_risk_ports[entry["port"]],
                    "reason": "service changed on a high risk port",
                }
            )

    return flagged
