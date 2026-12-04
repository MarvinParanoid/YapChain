#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A stub CometBFT RPC with controllable faults, for the public-gateway tests (standard library only).

Raw sockets, so it can fail the way a real node/network fails. The fault is chosen by the FIRST BYTE of the
transaction in a broadcast_tx_sync request (so one stub serves legitimate and faulty traffic at the same time):
  0x00 ok               tx enters the "mempool", answer {"code": 0}
  0x01 drop_after_full  whole request read, connection closed, no answer; tx NOT accepted
  0x02 accept_then_slow tx accepted into the mempool, the answer comes after `slow_s` (longer than the gateway's timeout)
  0x03 truncate         tx accepted, headers announce 200 bytes, 10 are sent, connection closed
  0x04 reset_unread     TCP reset right after accept, request never read
  0x05 partial_read     only 20 bytes of the request read, then connection closed
  0x06 accept_then_close tx accepted, connection closed without an answer
  0x07 deep_nesting     tx accepted, a valid-looking 200 whose JSON nests 100000 levels (a hostile reply: json raises RecursionError)
Other methods answer normally. GET /__stats returns {"connections", "requests", "broadcasts", "mempool"} (a "mempool"
entry is the hex of an accepted tx; the count of identical entries shows duplicate submissions).
Standalone: rpc_fault_stub.py PORT [slow_s]   (listens on 0.0.0.0, for the Compose test).
"""
import base64
import json
import socket
import socketserver
import struct
import sys
import threading
import time


class Stub(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr=("127.0.0.1", 0), slow_s=3.0):
        super().__init__(addr, _Handler)
        self.slow_s, self.lock = slow_s, threading.Lock()
        self.connections = self.requests = self.broadcasts = 0
        self.mempool = []
        self.methods = {}
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def stats(self):
        with self.lock:
            return {"connections": self.connections, "requests": self.requests, "broadcasts": self.broadcasts,
                    "mempool": list(self.mempool), "methods": dict(self.methods)}

    def close(self):
        self.shutdown()
        self.server_close()


def _reply(sock, obj, status=200):
    data = json.dumps(obj).encode()
    sock.sendall(b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                 % (status, len(data)) + data)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s, srv = self.request, self.server
        with srv.lock:
            srv.connections += 1
        s.settimeout(10)
        try:
            self._serve(s, srv)
        except OSError:
            pass
        finally:
            s.close()

    def _serve(self, s, srv):
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = s.recv(4096)
            if not d:
                return
            buf += d
        head, _, body = buf.partition(b"\r\n\r\n")
        if head.startswith(b"GET /__stats"):
            return _reply(s, srv.stats())
        n = int([x for x in head.split(b"\r\n") if x.lower().startswith(b"content-length:")][0].split(b":")[1])
        while len(body) < n:
            d = s.recv(4096)
            if not d:
                return
            body += d
        with srv.lock:
            srv.requests += 1
        req = json.loads(body)
        rid, method, params = req["id"], req["method"], req.get("params", {})
        with srv.lock:
            srv.methods[method] = srv.methods.get(method, 0) + 1
        if method != "broadcast_tx_sync":
            result = {"node_info": {"network": "yapchain-localnet-1"}} if method == "status" else {"response": {"code": 0}}
            return _reply(s, {"jsonrpc": "2.0", "id": rid, "result": result})
        tx = base64.b64decode(params["tx"])
        mode = tx[0] if tx else 0
        with srv.lock:
            srv.broadcasts += 1
            if mode in (0, 2, 3, 6, 7):
                srv.mempool.append(tx.hex())
        ok = {"jsonrpc": "2.0", "id": rid, "result": {"code": 0, "hash": "AB" * 32}}
        if mode == 0:
            return _reply(s, ok)
        if mode == 2:
            time.sleep(srv.slow_s)
            return _reply(s, ok)
        if mode == 7:
            deep = b'{"jsonrpc":"2.0","id":%s,"result":' % json.dumps(rid).encode() + b"[" * 100000 + b"]" * 100000 + b"}"
            return s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                             % len(deep) + deep)
        if mode == 3:
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nContent-Type: application/json\r\n\r\n" + b'{"jsonrpc":"2')
            return
        return  # 1 and 6: close without an answer


# modes 0x04 and 0x05 act on the connection before/while reading: wrapped here
_orig_serve = _Handler._serve


def _serve_with_early_faults(self, s, srv):
    s.settimeout(10)
    peek = s.recv(1, socket.MSG_PEEK)  # wait for the first byte of the request
    if not peek:
        return
    # the tx is inside the body; to choose the fault early, read a bit (everything fits one segment in practice)
    data = s.recv(65536, socket.MSG_PEEK)
    marker = _early_mode(data)
    if marker == 4:
        with srv.lock:
            srv.broadcasts += 1
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        return  # close() with linger 0 sends RST
    if marker == 5:
        s.recv(20)
        with srv.lock:
            srv.broadcasts += 1
        return
    return _orig_serve(self, s, srv)


def _early_mode(data):
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep or b"broadcast_tx_sync" not in body:
        return None
    try:
        tx = base64.b64decode(json.loads(body)["params"]["tx"])
    except (ValueError, KeyError):
        return None
    return tx[0] if tx and tx[0] in (4, 5) else None


_Handler._serve = _serve_with_early_faults

if __name__ == "__main__":
    st = Stub(("0.0.0.0", int(sys.argv[1])), float(sys.argv[2]) if len(sys.argv) > 2 else 3.0)
    print("stub listening", flush=True)
    threading.Event().wait()
