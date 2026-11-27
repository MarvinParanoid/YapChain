# SPDX-License-Identifier: Apache-2.0
"""Raw access to the CometBFT RPC for malformed-input tests (M2.8.1a, audit finding H1).

Three transports, standard library only:
- uri(rpc, "abci_query?path=0x2fff")  — the GET/URI form; `0x…` arguments are hex-decoded by CometBFT into a
  Go string with arbitrary bytes (the original H1 vector);
- post(rpc, body_bytes)               — JSON-RPC over HTTP POST with an arbitrary (possibly non-UTF-8) body;
- websocket(rpc, body_bytes)          — the same JSON-RPC body as one WebSocket text frame on /websocket.

Each returns (parsed JSON or None, raw text or a transport error description). Nothing here retries.
"""
import base64
import http.client
import json
import os
import socket
import struct
import urllib.parse

ABUSIVE_HEX_PATHS = {
    # name: hex of the path bytes (all invalid UTF-8 except where stated)
    "lone 0xff": "2fff",
    "after a valid path": "2f636861696eff",
    "overlong NUL (C0 80)": "2fc080",
    "UTF-16 surrogate (ED A0 80)": "2feda080",
    "above U+10FFFF (F4 90 80 80)": "2ff4908080",
    "truncated sequence (E2 82)": "2fe282",
    "embedded NUL (valid UTF-8)": "2f636861696e00",
    "64 KiB of 0xfe": "2f" + "fe" * 65536,
}


def _hostport(rpc):
    u = urllib.parse.urlparse(rpc)
    return u.hostname, u.port


def _parse(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return None


def uri(rpc, path_and_query, timeout=10):
    host, port = _hostport(rpc)
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("GET", "/" + path_and_query)
        raw = c.getresponse().read().decode("utf-8", "replace")
        return _parse(raw), raw
    except OSError as e:
        return None, f"transport error: {e!r}"
    finally:
        c.close()


def post(rpc, body, timeout=10):
    host, port = _hostport(rpc)
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request("POST", "/", body=body, headers={"Content-Type": "application/json"})
        raw = c.getresponse().read().decode("utf-8", "replace")
        return _parse(raw), raw
    except OSError as e:
        return None, f"transport error: {e!r}"
    finally:
        c.close()


def _recv_exact(s, n):
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise ConnectionError("WebSocket closed")
        out += chunk
    return out


def websocket(rpc, body, timeout=10):
    """One request/response on a fresh WebSocket connection (RFC 6455, client frames masked)."""
    host, port = _hostport(rpc)
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        return None, f"transport error: {e!r}"
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall((f"GET /websocket HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += _recv_exact(s, 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            return None, f"no WebSocket upgrade: {head[:200]!r}"
        mask = os.urandom(4)
        n = len(body)
        hdr = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else
                               bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else
                               bytes([0x80 | 127]) + struct.pack(">Q", n))
        s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(body)))
        payload = b""
        while True:
            b0, b1 = _recv_exact(s, 2)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", _recv_exact(s, 2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", _recv_exact(s, 8))[0]
            data = _recv_exact(s, ln)
            op = b0 & 0x0F
            if op == 0x8:
                return None, f"WebSocket closed by the server: {data!r}"
            if op in (0x9, 0xA):  # ping/pong: ignore
                continue
            payload += data
            if b0 & 0x80:
                raw = payload.decode("utf-8", "replace")
                return _parse(raw), raw
    except (OSError, ConnectionError) as e:
        return None, f"transport error: {e!r}"
    finally:
        s.close()


def abci_query_body(path_bytes, rid=1):
    """A JSON-RPC abci_query body whose `path` string carries `path_bytes` verbatim (not valid JSON text
    when the bytes are not UTF-8 — that is the point)."""
    esc = b"".join(bytes([c]) if 0x20 <= c < 0x7F and c not in (0x22, 0x5C) else
                   (f"\\u{c:04x}".encode() if c < 0x80 else bytes([c])) for c in path_bytes)
    return (b'{"jsonrpc":"2.0","id":' + str(rid).encode() + b',"method":"abci_query","params":{"path":"' + esc +
            b'","data":"","height":"0","prove":false}}')


def query_verdict(parsed, raw):
    """'answered:<code>' for an abci_query result with a code, 'rpc-error:<message>' for a JSON-RPC error,
    otherwise 'no-answer:<details>'."""
    if isinstance(parsed, dict) and "result" in parsed:
        r = parsed["result"].get("response", {})
        return f"answered:{int(r.get('code', 0))}:{r.get('codespace', '')}"
    if isinstance(parsed, dict) and "error" in parsed:
        e = parsed["error"]
        return f"rpc-error:{e.get('message', '')} {e.get('data', '')}".strip()
    return f"no-answer:{raw[:200]}"
