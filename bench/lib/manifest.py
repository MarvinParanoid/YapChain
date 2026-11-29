# SPDX-License-Identifier: Apache-2.0
"""Persistent progress manifest: a session that dies does not repeat completed measurements.

manifest.json: {"runs": {run_id: {"status": pending|running|done|failed, "attempts": n, ...}}}
A run found in state "running" at start-up was interrupted: its processes are stopped, its directory is kept
(renamed to <run>.interrupted-<n>, never deleted) and the run starts again from scratch.
"""
import json
import os
import threading
import time

from benchnet import write_json_atomic


class Manifest:
    def __init__(self, base, run_ids):
        self.base = base
        os.makedirs(base, exist_ok=True)
        self.path = os.path.join(base, "manifest.json")
        self.lock = threading.Lock()
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.data = json.load(f)
        else:
            self.data = {"created": time.time(), "runs": {}}
        for r in run_ids:
            self.data["runs"].setdefault(r, {"status": "pending", "attempts": 0})
        self.save()

    def save(self):
        with self.lock:
            write_json_atomic(self.path, self.data)

    def status(self, r):
        return self.data["runs"][r]["status"]

    def interrupted(self):
        return [r for r, v in self.data["runs"].items() if v["status"] == "running"]

    def set(self, r, status, **kw):
        v = self.data["runs"][r]
        v["status"] = status
        v[f"{status}_at"] = time.time()
        if status == "running":
            v["attempts"] = v.get("attempts", 0) + 1
        v.update(kw)
        self.save()

    def keep_aside(self, r):
        """Rename an interrupted run's directory (evidence is kept, never deleted)."""
        d = os.path.join(self.base, r)
        if os.path.exists(d):
            n = 1
            while os.path.exists(f"{d}.interrupted-{n}"):
                n += 1
            os.rename(d, f"{d}.interrupted-{n}")
            return f"{d}.interrupted-{n}"
        return None
