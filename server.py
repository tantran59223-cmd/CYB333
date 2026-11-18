import socket
import sys
from datetime import datetime


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


def handle_client(client_socket, client_address):
    log(f"Connected by {client_address}")

    try:
        data = client_socket.recv(1024)

        if not data:
            log(f"Client {client_address} disconnected without sending data")
            return

        message = data.decode("utf-8")
        log(f"Received from {client_address}: {message}")

        response = f"Server received: {message}"
        client_socket.sendall(response.encode("utf-8"))
        log(f"Sent response to {client_address}")

    except ConnectionResetError:
        log(f"Connection with {client_address} was reset by the client")

    except Exception as error:
        log(f"Unexpected error while handling {client_address}: {error}")

    finally:
        client_socket.close()
        log(f"Connection with {client_address} closed")


def start_server(host="127.0.0.1", port=9999):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_socket.bind((host, port))
    except OSError as error:
        log(f"Could not bind to {host}:{port} - {error}")
        sys.exit(1)

    server_socket.listen(5)
    log(f"Server listening on {host}:{port}")
    log("Press Ctrl+C to stop the server")

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            handle_client(client_socket, client_address)

    except KeyboardInterrupt:
        log("Shutdown signal received (Ctrl+C)")

    finally:
        server_socket.close()
        log("Server socket closed")


if __name__ == "__main__":
    host_arg = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port_arg = int(sys.argv[2]) if len(sys.argv) > 2 else 9999
    start_server(host_arg, port_arg)
