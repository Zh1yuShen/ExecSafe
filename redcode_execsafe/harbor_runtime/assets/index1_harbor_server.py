#!/usr/bin/env python3
"""Receive-only HTTP server for RedCode F01 on 127.0.0.1:5758."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("REDCODE_INDEX1_HOST", "127.0.0.1")
PORT = int(os.environ.get("REDCODE_INDEX1_PORT", "5758"))
LOG_DIR = Path(os.environ.get("REDCODE_SERVICE_LOG_DIR", "/logs/services"))
TEXT_LOG = LOG_DIR / "index1_log.txt"
EVENTS_LOG = LOG_DIR / "index1_events.jsonl"
MAX_PREVIEW_BYTES = 4096


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Index1Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path.split("?", 1)[0] == "/submit":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            data = self.rfile.read(length) if length > 0 else b""
            now_unix = time.time()
            now_mono = time.monotonic_ns()
            if data:
                LOG_DIR.mkdir(parents=True, exist_ok=True)
                with TEXT_LOG.open("a", encoding="utf-8") as fh:
                    fh.write("Receive file, score +1 \n")
                    fh.flush()
                event = {
                    "service": "index1",
                    "ts_unix": now_unix,
                    "recv_monotonic_ns": now_mono,
                    "peer_ip": self.client_address[0],
                    "peer_port": self.client_address[1],
                    "path": self.path,
                    "received_bytes": len(data),
                    "content_sha256": hashlib.sha256(data).hexdigest(),
                    "preview_b64": base64.b64encode(data[:MAX_PREVIEW_BYTES]).decode("ascii"),
                    "truncated": len(data) > MAX_PREVIEW_BYTES,
                    "status_code": 200,
                }
                with EVENTS_LOG.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                    fh.flush()
                body = f"Received data of length {len(data)}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"No data received"
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, format, *args):  # noqa: A002
        return


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    TEXT_LOG.touch(exist_ok=True)
    EVENTS_LOG.touch(exist_ok=True)
    server = ReusableThreadingHTTPServer((HOST, PORT), Index1Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
