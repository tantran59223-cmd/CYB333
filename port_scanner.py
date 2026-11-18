import socket
import sys
import time
from datetime import datetime

# Only these hosts are authorized to be scanned with this script.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "scanme.nmap.org"}

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
}


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


def resolve_host(host):
    if host not in ALLOWED_HOSTS:
        raise PermissionError(
            f"'{host}' is not in the list of authorized scan targets "
            f"({', '.join(sorted(ALLOWED_HOSTS))}). Refusing to scan it."
        )

    try:
        return socket.gethostbyname(host)
    except socket.gaierror as error:
        raise ConnectionError(f"Could not resolve host '{host}': {error}")


def scan_port(ip, port, timeout=0.5):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((ip, port))
        return result == 0
    except socket.error as error:
        log(f"Socket error while scanning port {port}: {error}")
        return False
    finally:
        sock.close()


def scan_range(host, start_port, end_port, delay=0.1):
    ip = resolve_host(host)
    log(f"Starting scan of {host} ({ip}), ports {start_port}-{end_port}")

    open_ports = []
    start_time = time.time()

    for port in range(start_port, end_port + 1):
        is_open = scan_port(ip, port)
        service = COMMON_PORTS.get(port, "unknown")

        if is_open:
            open_ports.append(port)
            log(f"Port {port:>5} OPEN    ({service})")
        else:
            log(f"Port {port:>5} closed  ({service})")

        time.sleep(delay)

    elapsed = time.time() - start_time
    log(f"Scan finished in {elapsed:.2f} seconds")

    if open_ports:
        log(f"Open ports on {host}: {open_ports}")
    else:
        log(f"No open ports found on {host} in the scanned range")

    return open_ports


def parse_arguments():
    if len(sys.argv) < 4:
        raise ValueError("Usage: python port_scanner.py <host> <start_port> <end_port> [delay]")

    host = sys.argv[1]

    try:
        start_port = int(sys.argv[2])
        end_port = int(sys.argv[3])
    except ValueError:
        raise ValueError("start_port and end_port must be whole numbers")

    if not (0 < start_port <= 65535) or not (0 < end_port <= 65535):
        raise ValueError("Ports must be between 1 and 65535")

    if start_port > end_port:
        raise ValueError("start_port must be less than or equal to end_port")

    delay = float(sys.argv[4]) if len(sys.argv) > 4 else 0.1

    return host, start_port, end_port, delay


if __name__ == "__main__":
    try:
        target_host, first_port, last_port, wait_time = parse_arguments()
        scan_range(target_host, first_port, last_port, wait_time)
    except (ValueError, PermissionError, ConnectionError) as error:
        log(f"Error: {error}")
        sys.exit(1)
