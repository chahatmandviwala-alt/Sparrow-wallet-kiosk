#!/usr/bin/env python3
"""Minimal Unix-socket client for sparrow-vaultd."""

from __future__ import annotations

import errno
import json
import socket
import time
from pathlib import Path
from typing import Any

SOCKET_PATH = Path("/run/sparrow-vault/vaultd.sock")
_RETRYABLE_CONNECT_ERRNOS = {
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    errno.EINTR,
    errno.ENOENT,
    errno.ECONNREFUSED,
}


def request(payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    """Send one JSON command to sparrow-vaultd and return the parsed response.

    On Linux, non-blocking AF_UNIX connect() returns EAGAIN (Errno 11) immediately
    when the server listen backlog is transiently busy instead of waiting for the
    socket timeout. Retry transient connect errors until the deadline expires.
    """
    deadline = time.monotonic() + max(timeout, 0.5)
    raw_req = (json.dumps(payload) + "\n").encode("utf-8")
    last_exc: OSError | None = None

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            err_detail = str(last_exc) if last_exc is not None else "timed out"
            return {"ok": False, "error": f"Vault daemon unavailable: {err_detail}"}

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(remaining)
            try:
                sock.connect(str(SOCKET_PATH))
            except OSError as exc:
                if exc.errno in _RETRYABLE_CONNECT_ERRNOS:
                    last_exc = exc
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                    continue
                return {"ok": False, "error": f"Vault daemon unavailable: {exc}"}

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"ok": False, "error": "Vault daemon unavailable: timed out"}
            sock.settimeout(remaining)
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
        except socket.timeout:
            return {"ok": False, "error": "Vault daemon unavailable: timed out waiting for response"}
        except OSError as exc:
            return {"ok": False, "error": f"Vault daemon unavailable: {exc}"}
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"Malformed daemon response: {exc}"}
        finally:
            sock.close()
