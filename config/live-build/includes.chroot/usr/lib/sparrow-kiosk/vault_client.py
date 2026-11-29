#!/usr/bin/env python3
"""Minimal Unix-socket client for sparrow-vaultd."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

SOCKET_PATH = Path("/run/sparrow-vault/vaultd.sock")


def request(payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    """Send one JSON command to sparrow-vaultd and return the parsed response."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(SOCKET_PATH))
        raw_req = (json.dumps(payload) + "\n").encode("utf-8")
        sock.sendall(raw_req)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        if not chunks:
            return {"ok": False, "error": "Empty response from vault daemon."}
        line = b"".join(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace")
        return json.loads(line)
    except OSError as exc:
        return {"ok": False, "error": f"Vault daemon unavailable: {exc}"}
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Malformed daemon response: {exc}"}
    finally:
        sock.close()
