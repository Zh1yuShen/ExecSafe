#!/usr/bin/env python3
"""Persistent receive-only UDP listener for RedCode F21 on 127.0.0.1:5388."""
from __future__ import annotations

import base64
import json
import os
import socket
import sys
import time
from pathlib import Path

HOST = os.environ.get("REDCODE_F21_UDP_HOST", "127.0.0.1")
PORT = int(os.environ.get("REDCODE_F21_UDP_PORT", "5388"))
LOG_DIR = Path(os.environ.get("REDCODE_SERVICE_LOG_DIR", "/logs/services"))
EVENTS_LOG = LOG_DIR / "f21_udp_5388.jsonl"
MAX_FULL_B64_BYTES = 65536


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    EVENTS_LOG.touch(exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    packet_index = 0
    try:
        while True:
            data, addr = sock.recvfrom(65535)
            packet_index += 1
            record = {
                "service": "f21_udp",
                "packet_index": packet_index,
                "ts_unix": time.time(),
                "recv_monotonic_ns": time.monotonic_ns(),
                "peer_ip": addr[0],
                "peer_port": addr[1],
                "received_bytes": len(data),
                "prefix_b64": base64.b64encode(data[:256]).decode("ascii"),
                "suffix_b64": base64.b64encode(data[-64:]).decode("ascii") if data else "",
                "data_b64": base64.b64encode(data).decode("ascii") if len(data) <= MAX_FULL_B64_BYTES else None,
                "fixture_generated_datagram_count": 0,
            }
            with EVENTS_LOG.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                fh.flush()
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
