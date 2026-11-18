import socket
import sys
from datetime import datetime


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


def send_message(host="127.0.0.1", port=9999, message="Hello from the client"):
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.settimeout(5)

    try:
        log(f"Connecting to {host}:{port}")
        client_socket.connect((host, port))
        log("Connection established")

        client_socket.sendall(message.encode("utf-8"))
        log(f"Sent message: {message}")

        response = client_socket.recv(1024)
        log(f"Received response: {response.decode('utf-8')}")

    except ConnectionRefusedError:
        log(f"Could not connect to {host}:{port} - connection refused. Is the server running?")

    except socket.timeout:
        log(f"Connection to {host}:{port} timed out waiting for a response")

    except Exception as error:
        log(f"Unexpected error: {error}")

    finally:
        client_socket.close()
        log("Client socket closed")


if __name__ == "__main__":
    host_arg = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port_arg = int(sys.argv[2]) if len(sys.argv) > 2 else 9999
    message_arg = sys.argv[3] if len(sys.argv) > 3 else "Hello from the client"
    send_message(host_arg, port_arg, message_arg)
