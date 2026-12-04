"""Test helper for the change detector.

It opens one TCP port on this computer so the next scan has a real
change to find. Leave it running, scan again in another window, then
press Ctrl+C here to close the port and scan once more.

Usage:  python demo_open_port.py        (opens port 23, Telnet)
        python demo_open_port.py 21     (opens port 21, FTP)
"""
import socket
import sys

# port 23 is on the high risk list in config.json, so it shows the flag
port = int(sys.argv[1]) if len(sys.argv) > 1 else 23

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

try:
    # 127.0.0.1 keeps the port on this computer only
    server.bind(("127.0.0.1", port))
except OSError as error:
    print(f"Could not open port {port}: {error}")
    print("Try running as Administrator or pick another port.")
    sys.exit(1)

server.listen(5)
# a timeout lets Ctrl+C work on Windows, accept() would block forever
server.settimeout(1)
print(f"Port {port} is now open on 127.0.0.1. Press Ctrl+C to close it.")

try:
    while True:
        try:
            connection, address = server.accept()
        except socket.timeout:
            continue
        # send a short banner so nmap has something to read, then hang up
        # (nmap sometimes resets the connection, so ignore that error)
        try:
            connection.sendall(b"Demo service for CYB333 testing\r\n")
        except OSError:
            pass
        finally:
            connection.close()
except KeyboardInterrupt:
    print(f"\nPort {port} closed.")
finally:
    server.close()
