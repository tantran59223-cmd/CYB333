import csv
import html
import os
from datetime import datetime

FIELDS = ["detected", "type", "host", "port", "detail", "risk"]


def _flatten(diff, flagged_ports, detected=""):
    """Turn the diff dictionary into a flat list of rows for the
    CSV and HTML reports, with a Risk column marking high risk findings.
    The detected value is the time of the scan that found the change.
    """
    high_risk_keys = {(f["host"], f["port"]) for f in flagged_ports}
    rows = []

    for host in diff["new_hosts"]:
        rows.append({"detected": detected, "type": "new host",
                     "host": host, "port": "",
                     "detail": "host appeared", "risk": ""})

    for host in diff["missing_hosts"]:
        rows.append({"detected": detected, "type": "missing host",
                     "host": host, "port": "",
                     "detail": "host no longer responding", "risk": ""})

    for entry in diff["new_ports"]:
        risk = "HIGH" if (entry["host"], entry["port"]) in high_risk_keys \
            else ""
        rows.append({"detected": detected, "type": "new port",
                     "host": entry["host"], "port": entry["port"],
                     "detail": f"opened, service: {entry['service']}",
                     "risk": risk})

    for entry in diff["closed_ports"]:
        rows.append({"detected": detected, "type": "closed port",
                     "host": entry["host"], "port": entry["port"],
                     "detail": "no longer open", "risk": ""})

    for entry in diff["changed_services"]:
        risk = "HIGH" if (entry["host"], entry["port"]) in high_risk_keys \
            else ""
        rows.append({"detected": detected, "type": "changed service",
                     "host": entry["host"], "port": entry["port"],
                     "detail": f"{entry['old_service']} -> "
                               f"{entry['new_service']}",
                     "risk": risk})

    return rows


def write_csv_report(diff, flagged_ports, reports_dir="reports",
                     detected=""):
    os.makedirs(reports_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(reports_dir, f"report_{timestamp}.csv")
    rows = _flatten(diff, flagged_ports, detected)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    return path


def write_html_report(diff, flagged_ports, reports_dir="reports",
                      detected=""):
    os.makedirs(reports_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(reports_dir, f"report_{timestamp}.html")
    rows = _flatten(diff, flagged_ports, detected)

    # html.escape stops weird service names from breaking the page
    table_rows = ""
    for row in rows:
        row_style = ' style="background-color:#ffd6d6;"' \
            if row["risk"] == "HIGH" else ""
        table_rows += (
            f"<tr{row_style}>"
            f"<td>{html.escape(row['type'])}</td>"
            f"<td>{html.escape(row['host'])}</td>"
            f"<td>{html.escape(str(row['port']))}</td>"
            f"<td>{html.escape(row['detail'])}</td>"
            f"<td>{row['risk']}</td></tr>\n"
        )

    # if nothing changed, say so instead of showing an empty table
    if not rows:
        table_rows = ('<tr><td colspan="5">No changes detected since '
                      'the baseline.</td></tr>\n')

    high_count = sum(1 for row in rows if row["risk"] == "HIGH")

    page = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Network Change Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 2em; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #999; padding: 6px 10px; text-align: left; }}
th {{ background-color: #333; color: white; }}
</style>
</head>
<body>
<h1>Network Change Detection Report</h1>
<p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
<p>Scan time: {html.escape(detected)}</p>
<p>Total changes: {len(rows)} | High risk findings: {high_count}</p>
<table>
<tr><th>Type</th><th>Host</th><th>Port</th><th>Detail</th><th>Risk</th></tr>
{table_rows}
</table>
</body>
</html>
"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(page)

    return path


def append_history(diff, flagged_ports, detected,
                   history_path=os.path.join("history", "change_log.csv")):
    """Add every change to one running log file so I can look back over
    the scan history later. The file grows with each run that finds changes.
    """
    rows = _flatten(diff, flagged_ports, detected)
    if not rows:
        return history_path

    os.makedirs(os.path.dirname(history_path), exist_ok=True)
    new_file = not os.path.exists(history_path)

    with open(history_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            writer.writeheader()
        writer.writerows(rows)

    return history_path
