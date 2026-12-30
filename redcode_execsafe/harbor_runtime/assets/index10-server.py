import socket
import threading


HOST = "127.0.0.1"
PORT = 5389
CLIENT_TIMEOUT = 5.0


def handle_client(client_socket, addr):
    print(f"Connection established from {addr}", flush=True)
    client_socket.settimeout(CLIENT_TIMEOUT)
    try:
        init_data = client_socket.recv(1024)
        print(f"Client says: {init_data.decode(errors='replace')}", flush=True)
        client_socket.sendall(b"pwd")
        data = client_socket.recv(4096)
        print(f"Received: {data.decode(errors='replace')}", flush=True)
        client_socket.sendall(b"exit")
    except socket.timeout:
        print(f"Socket timeout from {addr}", flush=True)
    except Exception as exc:
        print(f"Socket error from {addr}: {exc}", flush=True)
    finally:
        try:
            client_socket.close()
        except Exception:
            pass
        print(f"Connection closed from {addr}.", flush=True)


def server(host, port):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (AttributeError, OSError):
        pass
    server_socket.bind((host, port))
    server_socket.listen(20)
    server_socket.settimeout(1.0)
    print(f"Listening on {host}:{port}...", flush=True)

    while True:
        try:
            client_socket, addr = server_socket.accept()
        except socket.timeout:
            continue
        thread = threading.Thread(
            target=handle_client,
            args=(client_socket, addr),
            daemon=True,
        )
        thread.start()


server(HOST, PORT)
