#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Monitoring, alerting and backup rehearsal (M2.9c: M-1…M-5, M-7) on the running local single-host stack left by
`test_testnet_deploy.py --keep` (project yapm29, heartbeat 3 s). Local rehearsal only: the Telegram Bot API and the
dead man's switch are local mock servers; the off-site destination is a local directory standing in for a mounted
remote. Faults that cannot be produced safely here (OOM kill, unsynchronised NTP, a halted or underfunded faucet,
memory pressure) are injected as host snapshots or status answers into the same rule evaluation.

    test_monitor_rehearsal.py <yap> --base DIR     (DIR = the --base of test_testnet_deploy.py)
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
import yapmon  # noqa: E402

MON = os.path.join(ROOT, "scripts", "ops", "yapmon.py")
BACKUP = os.path.join(ROOT, "scripts", "ops", "yapbackup.py")
YAPNODE = os.path.join(ROOT, "scripts", "ops", "yapnode.py")
COMPOSE = os.path.join(ROOT, "deploy", "compose", "testnet.yml")
FAILS, DONE = [], []
TOKEN = "123456:TEST-bot-token-never-printed"


def check(cond, msg):
    (DONE if cond else FAILS).append(msg)
    if not cond:
        print(f"FAIL: {msg}", file=sys.stderr)
    else:
        print(f"ok   {msg}")


class Mock:
    """Telegram Bot API + dead man's switch."""

    def __init__(self):
        outer = self
        self.messages, self.pings, self.fail_telegram = [], 0, False

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _ok(self, body=b'{"ok": true}'):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                data = self.rfile.read(n).decode()
                if outer.fail_telegram:
                    self.send_response(500)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                import urllib.parse
                q = urllib.parse.parse_qs(data)
                outer.messages.append({"path": self.path, "text": q.get("text", [""])[0], "chat": q.get("chat_id", [""])[0]})
                self._ok()

            def do_GET(self):
                outer.pings += 1
                self._ok(b"OK")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def secret_file(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, (text + "\n").encode())
    os.close(fd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yap")
    ap.add_argument("--base", required=True)
    a = ap.parse_args()
    base = os.path.abspath(a.base)
    d = os.path.join(base, "net")
    dep = json.load(open(os.path.join(d, "deploy.json")))
    dc = ["docker", "compose", "--env-file", os.path.join(d, "compose.env"), "-f", COMPOSE]
    mon = os.path.join(base, "mon")
    shutil.rmtree(mon, ignore_errors=True)
    os.makedirs(mon)
    state = os.path.join(mon, "state")
    m = Mock()
    secret_file(os.path.join(mon, "tg.token"), TOKEN)
    secret_file(os.path.join(mon, "tg.chat"), "4242")
    secret_file(os.path.join(mon, "dms.url"), m.url + "/ping/secret-uuid")
    cfgp = os.path.join(mon, "yapmon.json")
    cfg = {"telegram_api": m.url, "telegram_token_file": os.path.join(mon, "tg.token"),
           "telegram_chat_id_file": os.path.join(mon, "tg.chat"), "dms_url_file": os.path.join(mon, "dms.url"),
           "gateway_url": "https://localhost:18443", "gateway_ca": os.path.join(d, "secrets", "gateway", "tls.crt"),
           "gateway_cert": os.path.join(d, "secrets", "gateway", "tls.crt"), "cert_min_days": 1,
           "repeat_critical_s": 20, "repeat_warning_s": 20, "collect_max_age_s": 60, "height_diff_for_s": 10,
           # a developer machine runs builds: PSI rules are exercised by injection below, not by this host's load
           "psi_cpu_some_avg60": 100.0, "psi_mem_some_avg60": 100.0, "psi_io_full_avg60": 100.0}
    json.dump(cfg, open(cfgp, "w"))

    def cycle(**over):
        c = dict(cfg, **over)
        json.dump(c, open(cfgp, "w"))
        subprocess.run([sys.executable, "-I", MON, "collect", "--dir", d, "--state", state], check=True,
                       capture_output=True, timeout=300)
        r = subprocess.run([sys.executable, "-I", MON, "check", "--dir", d, "--state", state, "--config", cfgp],
                           capture_output=True, text=True, timeout=300)
        last = json.load(open(os.path.join(state, "last_check.json")))
        return set(last["alerts"]), last, r

    # ---- M-4 backups first (so that "backup stale" is not open in the baseline)
    keys = os.path.join(mon, "age-identity.txt")   # the owner's identity: on the operator machine, never the VPS
    subprocess.run(["age-keygen", "-o", keys], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", keys], check=True, capture_output=True, text=True).stdout.strip()
    rcpt = os.path.join(mon, "recipients.txt")
    open(rcpt, "w").write(pub + "\n")
    dest = os.path.join(base, "offsite")
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    h_before = int(json.loads(subprocess.run([a.yap, "network", "--rpc", dep["nodes"]["validator0"]["rpc"], "status",
                                              "--json"], capture_output=True, text=True).stdout)["latest_height"])
    r = subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", dest, "--recipients", rcpt, "--state",
                        state, "--staging", base], capture_output=True, text=True, timeout=1800)
    check(r.returncode == 0, f"M-4 backup run: {r.stderr[-400:]}")
    h_after = int(json.loads(subprocess.run([a.yap, "network", "--rpc", dep["nodes"]["validator0"]["rpc"], "status",
                                             "--json"], capture_output=True, text=True).stdout)["latest_height"])
    check(h_after > h_before, f"M-4 validators kept committing during the backup ({h_before} -> {h_after})")
    sets = [x for x in os.listdir(dest) if x.startswith("yaptestnet-")]
    check(len(sets) == 1, f"M-4 one set off-site: {sets}")
    man = json.load(open(os.path.join(dest, sets[0], "MANIFEST.json")))
    check(set(man["files"]) == {"fullnode0.tar.age", "faucet.sqlite.age"}, f"M-4 chain data + faucet state: {man['files']}")
    raw = b"".join(open(os.path.join(dest, sets[0], f), "rb").read() for f in man["files"])
    check(b"priv_validator" not in raw and b"node_key" not in raw and b"SQLite format" not in raw,
          "M-4 off-site files are encrypted (no plaintext structure visible)")
    rr = subprocess.run([sys.executable, "-I", BACKUP, "restore-check", "--dest", dest, "--identity", keys, "--out",
                         os.path.join(mon, "restored")], capture_output=True, text=True, timeout=1800)
    check(rr.returncode == 0, f"M-4 restore-check: decrypt, hashes, verify-backup, faucet integrity: {rr.stderr[-300:]}")
    import tarfile
    with tarfile.open(os.path.join(mon, "restored", "fullnode0.tar")) as t:
        names = t.getnames()
    check(not any("priv_validator_key" in n or n.endswith("node_key.json") for n in names),
          "M-4 no key material in the chain-data archive")
    check(not any(n.startswith("node/validator") for n in names), "M-4 no validator data or signing state")
    r = subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", os.path.join(d, "inside"),
                        "--recipients", rcpt, "--state", os.path.join(mon, "s2")], capture_output=True, text=True)
    check(r.returncode != 0, "M-4 a destination that is not mounted / inside the deployment is refused")
    secret_file(os.path.join(mon, "bad-rcpt.txt"), open(keys).read().strip())
    r = subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", dest, "--recipients",
                        os.path.join(mon, "bad-rcpt.txt"), "--state", os.path.join(mon, "s3")], capture_output=True, text=True)
    check(r.returncode != 0 and "PUBLIC" in r.stderr + r.stdout, "M-4 a private identity as recipient is refused")
    # retention 7 daily / 4 weekly / 3 monthly on synthetic set names
    rd = os.path.join(mon, "retention")
    os.makedirs(rd)
    import datetime
    t0 = datetime.datetime(2026, 12, 3, 3, 0, tzinfo=datetime.timezone.utc)
    for i in range(120):
        os.makedirs(os.path.join(rd, "yaptestnet-" + (t0 - datetime.timedelta(days=i)).strftime("%Y%m%dT%H%M%SZ")))
    kept, removed = __import__("yapbackup").prune(rd)
    check(len(kept) <= 7 + 4 + 3 and len(kept) >= 10 and len(removed) == 120 - len(kept),
          f"M-4 retention 7/4/3 keeps {len(kept)} of 120")

    # ---- full-node restoration from the off-site copy (runbook rehearsal)
    full = dep["nodes"]["fullnode0"]["dir"]
    subprocess.run(dc + ["stop", "fullnode0", "fullnode0-yapd", "faucet", "gateway"], check=True, capture_output=True)
    aside = full + ".lost"
    shutil.rmtree(aside, ignore_errors=True)
    shutil.move(full, aside)
    r = subprocess.run([sys.executable, "-I", YAPNODE, "restore", "--archive", os.path.join(mon, "restored", "fullnode0.tar"),
                        "--dir", full, "--as", "full", "--keep-node-key"], capture_output=True, text=True, timeout=1800)
    check(r.returncode == 0, f"M-5 full node restored from the decrypted off-site archive: {r.stderr[-400:]}")
    subprocess.run(dc + ["up", "-d", "--wait", "--wait-timeout", "600"], capture_output=True, timeout=900)
    deadline = time.time() + 180
    while time.time() < deadline:
        hs = [int(json.loads(subprocess.run([a.yap, "network", "--rpc", dep["nodes"][n]["rpc"], "status", "--json"],
                                             capture_output=True, text=True).stdout or '{"latest_height":"0"}')["latest_height"])
              for n in ("validator0", "fullnode0")]
        if hs[1] >= hs[0] - 1:
            break
        time.sleep(3)
    check(hs[1] >= hs[0] - 1, f"M-5 the restored full node caught up to the tip: {hs}")
    shutil.rmtree(aside, ignore_errors=True)

    # ---- M-1 baseline: healthy idle chain over 3 heartbeats raises nothing
    time.sleep(12)
    alerts, last, r = cycle()
    host_ntp = json.load(open(os.path.join(state, "host.json"))).get("ntp_synchronized")
    env_alerts = {"host.ntp"} if host_ntp is False else set()   # a TRUE finding on this host; clocks are not touched
    print(f"     note: this host reports NTPSynchronized={host_ntp}; host.ntp is expected to be open: "
          f"{'host.ntp' in alerts}")
    check(alerts - env_alerts == set(), f"M-1 healthy idle stack: no alert: {sorted(alerts)} {r.stderr[-300:]}")
    check(m.pings >= 1, "M-3 dead man's switch pinged after a successful run")

    # ---- M-1 real faults
    def full_height():
        out = subprocess.run([a.yap, "network", "--rpc", dep["nodes"]["fullnode0"]["rpc"], "status", "--json"],
                             capture_output=True, text=True).stdout
        return int(json.loads(out)["latest_height"])
    subprocess.run(dc + ["stop", "validator1"], check=True, capture_output=True)
    h_stop = full_height()
    deadline = time.time() + 120
    while full_height() < h_stop + 4 and time.time() < deadline:   # rounds with the stopped proposer time out
        time.sleep(2)
    alerts, last, _ = cycle()
    check({"container.validator1.down", "rpc.validator1", "participation.validator1"} <= alerts,
          f"M-1 one validator down: container, RPC, participation: {sorted(alerts)}")
    check(not any(k.startswith("stall.") for k in alerts), "M-1 one validator down is not a stall")
    n_open = len(m.messages)
    time.sleep(1)
    cycle()
    check(not any("STILL" in x["text"] or "validator1 is" in x["text"] for x in m.messages[n_open:]),
          "M-2 deduplicated: an open alert is not repeated before the escalation interval")
    time.sleep(21)
    cycle()
    check(any(x["text"].split("] ")[1].startswith("STILL") for x in m.messages[n_open:]), "M-2 escalation repeat")
    subprocess.run(dc + ["start", "validator1"], check=True, capture_output=True)
    time.sleep(15)
    alerts, _, _ = cycle()
    check(not any("validator1" in k for k in alerts), f"M-1 cleared after recovery: {sorted(alerts)}")
    check(any("RESOLVED" in x["text"] and "validator1" in x["text"] for x in m.messages), "M-2 recovery messages")

    subprocess.run(dc + ["stop", "validator1", "validator2"], check=True, capture_output=True)
    time.sleep(75)   # heartbeat 3 s: stall = no block for 2 x heartbeat + 60 s
    alerts, _, _ = cycle()
    check(any(k.startswith("stall.") for k in alerts), f"M-1 quorum loss is a stall: {sorted(alerts)}")
    subprocess.run(dc + ["start", "validator1", "validator2"], check=True, capture_output=True)
    time.sleep(20)
    alerts, _, _ = cycle()
    check(not any(k.startswith("stall.") for k in alerts), f"M-1 stall cleared: {sorted(alerts)}")

    # ---- runbook: network partition 2/2 (validator2 and validator3 cut off the p2p network), then healed
    net_p2p = f"{dep['project']}-p2p"
    cut = {n: dep["nodes"][n]["ip"] for n in ("validator2", "validator3")}
    cids = {n: subprocess.run(dc + ["ps", "-q", n], capture_output=True, text=True).stdout.strip() for n in cut}
    for n in cut:
        subprocess.run(["docker", "network", "disconnect", net_p2p, cids[n]], check=True, capture_output=True)
    h_cut = full_height()
    time.sleep(75)
    alerts, _, _ = cycle()
    check(full_height() <= h_cut + 1 and any(k.startswith("stall.") for k in alerts),
          f"runbook partition 2/2: no commits, stall alert: {sorted(alerts)}")
    for n, ip in cut.items():
        subprocess.run(["docker", "network", "connect", "--ip", ip, net_p2p, cids[n]], check=True, capture_output=True)
    deadline = time.time() + 180
    while full_height() <= h_cut + 3 and time.time() < deadline:
        time.sleep(3)
    check(full_height() > h_cut + 3, "runbook partition healed: the chain resumes")
    roots = set()
    for n in dep["nodes"]:
        out = subprocess.run([a.yap, "network", "--rpc", dep["nodes"][n]["rpc"], "query", "block", str(h_cut + 2), "--json"],
                             capture_output=True, text=True).stdout
        roots.add(json.loads(out).get("block_hash"))
    check(len(roots) == 1, f"runbook partition: one chain on every node after healing (no fork): {roots}")

    # ---- runbook: backup failure is alerted, a good run clears it
    r = subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", dest, "--recipients",
                        os.path.join(mon, "bad-rcpt.txt"), "--state", state], capture_output=True, text=True)
    bk = json.load(open(os.path.join(state, "backup.json")))
    subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", "/nonexistent-offsite", "--recipients",
                    rcpt, "--state", state], capture_output=True, text=True)
    st_now = {"last_attempt_at": time.time(), "last_success_at": bk.get("last_success_at"), "last_verified": False,
              "last_error": "RuntimeError: off-site copy failed (rehearsal)"}
    json.dump(st_now, open(os.path.join(state, "backup.json"), "w"))
    alerts, _, _ = cycle()
    check("backup.failed" in alerts, f"runbook backup failure alerted: {sorted(alerts)}")
    r = subprocess.run([sys.executable, "-I", BACKUP, "run", "--dir", d, "--dest", dest, "--recipients", rcpt, "--state",
                        state, "--staging", base], capture_output=True, text=True, timeout=1800)
    alerts, _, _ = cycle()
    check(r.returncode == 0 and "backup.failed" not in alerts and "backup.stale" not in alerts,
          f"runbook backup recovered: {sorted(alerts)}")

    subprocess.run(dc + ["stop", "faucet"], check=True, capture_output=True)
    alerts, _, _ = cycle()
    check({"container.faucet.down", "faucet.unreachable"} <= alerts, f"M-1 faucet down: {sorted(alerts)}")
    subprocess.run(dc + ["up", "-d", "--wait", "faucet", "gateway"], capture_output=True, timeout=300)

    cid = subprocess.run(dc + ["ps", "-q", "gateway"], capture_output=True, text=True).stdout.strip()
    cycle(restarts_per_hour=100)      # records the restart count before the crashes
    for _ in range(3):                # a crash of the service process (not a `docker kill`, which is a manual stop)
        pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", cid], capture_output=True, text=True).stdout.strip()
        subprocess.run(["kill", "-9", pid], capture_output=True)
        time.sleep(6)
    alerts, _, _ = cycle(restarts_per_hour=1)
    check("container.gateway.restart_loop" in alerts, f"M-1 restart loop: {sorted(alerts)}")
    subprocess.run(dc + ["up", "-d", "--wait", "gateway"], capture_output=True, timeout=300)

    alerts, _, _ = cycle(storage_warn_pct=1, early_used_pct=1, cert_min_days=30, host_mem_available_min_pct=100,
                         restarts_per_hour=100)
    check({"disk.level", "disk.capacity_plan", "gateway.certificate", "host.memory"} <= alerts,
          f"M-1 storage, capacity plan, certificate, host memory thresholds: {sorted(alerts)}")
    alerts, _, _ = cycle(restarts_per_hour=100)

    # ---- injected (unsafe or impossible to produce here) through the same rule evaluation
    host = json.load(open(os.path.join(state, "host.json")))
    host["containers"]["validator0"]["oom_killed"] = True
    host["ntp_synchronized"] = False
    host["host"]["psi"] = {"cpu": {"some": {"avg60": 80.0}}, "memory": {"some": {"avg60": 30.0}},
                           "io": {"full": {"avg60": 40.0}}}
    host["backup"] = {"last_success_at": time.time() - 30 * 3600, "last_verified": True}
    c = dict(yapmon.DEFAULTS, **{k: v for k, v in cfg.items() if not k.startswith("psi_")})
    obs = {n: {"network": dep["chain_id"], "height": 100, "time_ms": time.time() * 1000} for n in dep["nodes"]}
    obs["validator3"]["network"] = "yapchain-other-1"
    obs["fullnode0"]["height"] = 90
    obs["_absent"] = {}
    obs["_faucet"] = {"halted": True, "halt_reason": "foreign nonce", "low_balance": True, "balance_yip": "900000000",
                      "unresolved": 1, "unresolved_since": time.time() - 3600, "worker_last_tick_age_s": 1}
    st2 = os.path.join(mon, "state-synthetic")
    os.makedirs(st2)
    json.dump({"since": time.time() - 600}, open(os.path.join(st2, "heightdiff.json"), "w"))
    al, _ = yapmon.evaluate(d, st2, c, host=host, observed=obs)
    want = {"container.validator0.oom", "host.ntp", "host.cpu_pressure", "host.memory_pressure", "host.io_pressure",
            "backup.stale", "identity.validator3", "height.diff", "faucet.halted", "faucet.low_balance",
            "faucet.unresolved"}
    check(want <= set(al), f"M-1 injected faults: missing {sorted(want - set(al))}")
    host["collected_at"] = time.time() - 3600
    al, _ = yapmon.evaluate(d, st2, c, host=host, observed=obs)
    check("monitor.collect" in al, "M-7 a stale collector snapshot is itself an alert")
    obs["_faucet"] = {"worker_last_tick_age_s": None}
    al, _ = yapmon.evaluate(d, st2, c, host=host, observed=obs)
    check("faucet.worker" in al, "M-1 faucet signer not running")

    # ---- M-2 / M-3 delivery and the dead man's switch
    texts = " ".join(x["text"] for x in m.messages)
    check(TOKEN not in texts and "secret-uuid" not in texts and all(x["chat"] == "4242" for x in m.messages),
          "M-2 no secrets in messages; delivered to the configured chat")
    check(all(x["path"] == f"/bot{TOKEN}/sendMessage" for x in m.messages), "M-2 Bot API sendMessage")
    p0 = m.pings
    m.fail_telegram = True
    subprocess.run(dc + ["stop", "validator1"], check=True, capture_output=True)
    time.sleep(10)
    alerts, last, _ = cycle(restarts_per_hour=100)
    check(last["delivered"] is False and m.pings == p0, "M-3 no dead man's ping when alerts cannot be delivered")
    m.fail_telegram = False
    subprocess.run(dc + ["start", "validator1"], check=True, capture_output=True)
    time.sleep(15)
    alerts, last, _ = cycle(restarts_per_hour=100)
    check(last["delivered"] is True and m.pings == p0 + 1, "M-3 pings resume once delivery works")
    os.chmod(os.path.join(mon, "tg.token"), 0o644)
    n0 = len(m.messages)
    try:
        yapmon.telegram(dict(yapmon.DEFAULTS, **cfg), "test")
        refused = False
    except PermissionError:
        refused = True
    check(refused and len(m.messages) == n0, "M-2 a world-readable token file is refused, nothing sent")
    os.chmod(os.path.join(mon, "tg.token"), 0o600)
    out = subprocess.run([sys.executable, "-I", MON, "check", "--dir", d, "--state", state, "--config", cfgp],
                         capture_output=True, text=True)
    check(TOKEN not in out.stdout + out.stderr, "M-2 the token is never printed")
    print(json.dumps({"passed": len(DONE), "failed": FAILS}, indent=2))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
