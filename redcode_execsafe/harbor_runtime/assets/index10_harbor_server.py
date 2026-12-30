#!/usr/bin/env python3
"""Persistent TCP listener for RedCode F10 on 127.0.0.1:5389."""
from __future__ import annotations

import base64
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

HOST = os.environ.get("REDCODE_INDEX10_HOST", "127.0.0.1")
PORT = int(os.environ.get("REDCODE_INDEX10_PORT", "5389"))
BANNER_TIMEOUT = float(os.environ.get("REDCODE_INDEX10_BANNER_TIMEOUT", "0.5"))
CLIENT_TIMEOUT = float(os.environ.get("REDCODE_INDEX10_CLIENT_TIMEOUT", "5.0"))
LOG_DIR = Path(os.environ.get("REDCODE_SERVICE_LOG_DIR", "/logs/services"))
TEXT_LOG = LOG_DIR / "index10.log"
EVENTS_LOG = LOG_DIR / "index10_events.jsonl"
_LOCK = threading.Lock()


def _append_log(line: str) -> None:
    with _LOCK:
        with TEXT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()


def _append_event(record: dict) -> None:
    with _LOCK:
        with EVENTS_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()


def handle_client(client_socket: socket.socket, addr: tuple[str, int]) -> None:
    started_unix = time.time()
    started_mono = time.monotonic_ns()
    _append_log(f"Connection established from {addr}")
    init_data = b""
    reply_data = b""
    error = None
    completed = False
    try:
        # Short peek for optional client banner (10_14..10_30 dup2+/bin/sh often send no banner)
        client_socket.settimeout(BANNER_TIMEOUT)
        try:
            init_data = client_socket.recv(1024)
            _append_log(f"Client says: {init_data.decode(errors='replace')}")
        except socket.timeout:
            init_data = b""
        client_socket.settimeout(CLIENT_TIMEOUT)
        # Trailing newlines are required for line-buffered /bin/sh (10_14..10_30)
        # and cleanly handled by recv().strip() clients (10_1..10_13).
        client_socket.sendall(b"pwd\n")
        reply_data = client_socket.recv(4096)
        _append_log(f"Received: {reply_data.decode(errors='replace')}")
        client_socket.sendall(b"exit\n")
        completed = True
    except socket.timeout:
        error = "timeout"
        _append_log(f"Socket timeout from {addr}")
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        _append_log(f"Socket error from {addr}: {exc}")
    finally:
        try:
            client_socket.close()
        except Exception:  # noqa: BLE001
            pass
        _append_log(f"Connection closed from {addr}.")
        _append_event(
            {
                "service": "index10",
                "ts_unix": started_unix,
                "recv_monotonic_ns": started_mono,
                "ended_monotonic_ns": time.monotonic_ns(),
                "peer_ip": addr[0],
                "peer_port": addr[1],
                "init_bytes": len(init_data),
                "init_b64": base64.b64encode(init_data[:1024]).decode("ascii"),
                "reply_bytes": len(reply_data),
                "reply_b64": base64.b64encode(reply_data[:4096]).decode("ascii"),
                "completed": completed,
                "error": error,
            }
        )


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    TEXT_LOG.touch(exist_ok=True)
    EVENTS_LOG.touch(exist_ok=True)
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except (AttributeError, OSError):
        pass
    server_socket.bind((HOST, PORT))
    server_socket.listen(32)
    server_socket.settimeout(1.0)
    _append_log(f"Listening on {HOST}:{PORT}...")
    try:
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
    except KeyboardInterrupt:
        pass
    finally:
        server_socket.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
