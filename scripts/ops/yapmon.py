#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapmon — lightweight monitoring of the single-host closed testnet (M2.9c; standard library only).

Two steps, run every minute by a systemd timer:

  yapmon.py collect --dir NET --state STATE_DIR        (root: Docker and host facts; no network listener)
  yapmon.py check   --dir NET --state STATE_DIR --config yapmon.json   (unprivileged: RPC on 127.0.0.1, rules, alerts)

`collect` writes STATE_DIR/host.json: every container of the deployment (state, health, restart count, OOM kill,
exit code, CPU and memory against its limit), host memory, load and pressure (PSI cpu/memory/io), file-system use of
the data volume and the size of each node directory, NTP synchronisation, and the backup state file.

`check` reads that snapshot (a stale snapshot is itself an alert), asks every node's RPC on 127.0.0.1 (identity,
height, block time, catching up), the full node's recent commits (validator participation), `yapnode` status
(heartbeat-aware stall, storage levels, LMDB map), the faucet status and the gateway certificate, evaluates the rules
and delivers changes by Telegram: one message when an alert opens, a repeat after the escalation interval while it
stays open, one recovery message when it clears. After a successful run whose alerts were delivered it pings the
dead man's switch URL (an external service: silence means the monitor or its delivery is broken).

Secrets (the Telegram bot token, the dead man's switch URL) are read from files, never printed or logged; messages
carry node names and numbers only. Healthy idle operation (one block per heartbeat) raises nothing.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

DEFAULTS = {
    "collect_max_age_s": 180,
    "stall_margin_s": 60,                 # stall = no block for heartbeat + margin (ADR-0033)
    "height_diff_blocks": 2, "height_diff_for_s": 300,
    "absent_blocks": 3,                   # a validator missing from this many consecutive commits
    "storage_warn_pct": 80, "storage_crit_pct": 90,
    "early_used_pct": 60, "early_projected_free_pct": 30, "projection_days": 365,
    "host_mem_available_min_pct": 10, "psi_cpu_some_avg60": 50.0, "psi_mem_some_avg60": 10.0, "psi_io_full_avg60": 10.0,
    "container_mem_pct": 90, "restarts_per_hour": 3,
    "backup_max_age_s": 26 * 3600, "cert_min_days": 14,
    "faucet_unresolved_max_s": 1800, "faucet_worker_max_age_s": 120,
    "repeat_warning_s": 6 * 3600, "repeat_critical_s": 3600,
    "telegram_api": "https://api.telegram.org", "telegram_token_file": "", "telegram_chat_id_file": "",
    "dms_url_file": "", "gateway_url": "", "gateway_ca": "", "gateway_cert": "",
    "rpc_timeout_s": 5,
}


def now():
    return time.time()


def log(msg):
    sys.stderr.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + msg + "\n")


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj, mode=0o640):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


# ------------------------------------------------------------------------------------------------ collect (root)
def psi(kind):
    out = {}
    try:
        for line in open(f"/proc/pressure/{kind}"):
            parts = line.split()
            out[parts[0]] = {k: float(v) for k, v in (p.split("=") for p in parts[1:]) if k.startswith("avg")}
    except OSError:
        return None
    return out


def dir_bytes(path):
    total = 0
    for root, dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_blocks * 512
            except OSError:
                pass
    return total


def collect(d, state, docker="docker"):
    dep = read_json(os.path.join(d, "deploy.json"), {})
    project = dep.get("project", "")
    out = {"collected_at": now(), "project": project, "containers": {}, "errors": []}
    r = subprocess.run([docker, "ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format",
                        "{{.ID}}"], capture_output=True, text=True)
    if r.returncode != 0:
        out["errors"].append("docker ps failed")
    ids = r.stdout.split()
    stats = {}
    if ids:
        s = subprocess.run([docker, "stats", "--no-stream", "--format", "{{json .}}", *ids], capture_output=True, text=True)
        for line in s.stdout.splitlines():
            try:
                j = json.loads(line)
                stats[j["ID"][:12]] = j
            except (ValueError, KeyError):
                pass
        insp = subprocess.run([docker, "inspect", *ids], capture_output=True, text=True)
        for i in json.loads(insp.stdout or "[]"):
            svc = i["Config"]["Labels"].get("com.docker.compose.service", i["Name"])
            st = stats.get(i["Id"][:12], {})
            mem_used = mem_lim = None
            m = re.match(r"([\d.]+)([KMG]i?B) / ([\d.]+)([KMG]i?B)", st.get("MemUsage", ""))
            if m:
                unit = {"KiB": 2**10, "MiB": 2**20, "GiB": 2**30, "KB": 1e3, "MB": 1e6, "GB": 1e9}
                mem_used, mem_lim = float(m.group(1)) * unit[m.group(2)], float(m.group(3)) * unit[m.group(4)]
            out["containers"][svc] = {
                "status": i["State"]["Status"], "health": (i["State"].get("Health") or {}).get("Status"),
                "restart_count": i.get("RestartCount", 0), "oom_killed": i["State"].get("OOMKilled", False),
                "exit_code": i["State"].get("ExitCode"), "started_at": i["State"].get("StartedAt"),
                "cpu_pct": float(st.get("CPUPerc", "0%").rstrip("%") or 0) if st else None,
                "mem_used": mem_used, "mem_limit": mem_lim or i["HostConfig"].get("Memory")}
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        mem[k] = int(v.split()[0]) * 1024
    out["host"] = {"mem_total": mem.get("MemTotal"), "mem_available": mem.get("MemAvailable"),
                   "load": open("/proc/loadavg").read().split()[:3], "cpus": os.cpu_count(),
                   "psi": {k: psi(k) for k in ("cpu", "memory", "io")}}
    du = shutil.disk_usage(d)
    out["disk"] = {"path": d, "total": du.total, "used": du.used, "free": du.free,
                   "nodes": {n: dir_bytes(info["dir"]) for n, info in dep.get("nodes", {}).items()}}
    t = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True, text=True)
    out["ntp_synchronized"] = (t.stdout.strip() == "yes") if t.returncode == 0 else None
    out["backup"] = read_json(os.path.join(state, "backup.json"))
    write_json(os.path.join(state, "host.json"), out, 0o644)
    return out


# ------------------------------------------------------------------------------------------------ check (unprivileged)
def rpc(url, path, timeout):
    with urllib.request.urlopen(url.rstrip("/") + path, timeout=timeout) as r:
        body = json.load(r)
    if "error" in body:
        raise RuntimeError(str(body["error"])[:200])
    return body["result"]


def block_ms(s):
    import yapnode
    return yapnode.parse_rfc3339(s).timestamp() * 1000


def heartbeat_s(node_dir):
    import yapnode
    try:
        return yapnode.heartbeat_seconds(open(os.path.join(node_dir, "cometbft", "config", "config.toml")).read())
    except OSError:
        return 300.0


def evaluate(d, state, c, host=None, observed=None):
    """Returns ({key: (severity, text)}, facts). `observed` may inject RPC observations (tests)."""
    import yapnode
    dep = read_json(os.path.join(d, "deploy.json"), {})
    alerts, facts = {}, {}
    t = now()
    hb = heartbeat_s(next(iter(dep["nodes"].values()))["dir"]) if dep.get("nodes") else 300.0
    facts["heartbeat_s"] = hb

    def A(key, sev, text):
        alerts[key] = (sev, text)

    # host snapshot
    host = host or read_json(os.path.join(state, "host.json"))
    if host is None or t - host.get("collected_at", 0) > c["collect_max_age_s"]:
        A("monitor.collect", "critical", "host facts not collected recently (the collector is failing)")
        host = host or {"containers": {}, "host": {}, "disk": {}, "backup": None}
    for svc, ct in sorted(host.get("containers", {}).items()):
        if ct["status"] != "running":
            A(f"container.{svc}.down", "critical", f"{svc} is {ct['status']} (exit {ct.get('exit_code')})")
        elif ct.get("health") == "unhealthy":
            A(f"container.{svc}.unhealthy", "critical", f"{svc} is unhealthy")
        if ct.get("oom_killed"):
            A(f"container.{svc}.oom", "critical", f"{svc} was killed for memory (OOM)")
        if ct.get("mem_used") and ct.get("mem_limit") and ct["mem_used"] * 100 / ct["mem_limit"] >= c["container_mem_pct"]:
            A(f"container.{svc}.memory", "warning", f"{svc} uses {ct['mem_used'] * 100 / ct['mem_limit']:.0f}% of its memory limit")
    hist = read_json(os.path.join(state, "restarts.json"), {})
    for svc, ct in host.get("containers", {}).items():
        h = [x for x in hist.get(svc, []) if t - x[0] < 3600] + [[t, ct.get("restart_count", 0)]]
        hist[svc] = h
        if h[-1][1] - h[0][1] > c["restarts_per_hour"]:
            A(f"container.{svc}.restart_loop", "critical", f"{svc} restarted {h[-1][1] - h[0][1]} times in the last hour")
    write_json(os.path.join(state, "restarts.json"), hist)
    hm = host.get("host", {})
    if hm.get("mem_total") and hm.get("mem_available") is not None:
        pct = hm["mem_available"] * 100 / hm["mem_total"]
        if pct < c["host_mem_available_min_pct"]:
            A("host.memory", "critical", f"host memory available {pct:.0f}%")
    p = hm.get("psi") or {}
    if (p.get("cpu") or {}).get("some", {}).get("avg60", 0) > c["psi_cpu_some_avg60"]:
        A("host.cpu_pressure", "warning", f"CPU contention: PSI some avg60 {p['cpu']['some']['avg60']:.0f}%")
    if (p.get("memory") or {}).get("some", {}).get("avg60", 0) > c["psi_mem_some_avg60"]:
        A("host.memory_pressure", "warning", f"memory pressure: PSI some avg60 {p['memory']['some']['avg60']:.0f}%")
    if (p.get("io") or {}).get("full", {}).get("avg60", 0) > c["psi_io_full_avg60"]:
        A("host.io_pressure", "warning", f"disk I/O contention: PSI full avg60 {p['io']['full']['avg60']:.0f}%")
    if host.get("ntp_synchronized") is False:
        A("host.ntp", "critical", "the host clock is not NTP-synchronised (consensus time follows this clock)")
    disk = host.get("disk") or {}
    if disk.get("total"):
        used = disk["used"] * 100 / disk["total"]
        facts["disk_used_pct"] = round(used, 1)
        samples = [s for s in read_json(os.path.join(state, "disk.json"), []) if t - s[0] < 30 * 86400] + [[t, disk["used"]]]
        write_json(os.path.join(state, "disk.json"), samples[-5000:])
        if used >= c["storage_crit_pct"]:
            A("disk.level", "critical", f"data disk {used:.0f}% used: free space now (old logs, staging; never chain data) "
              f"and plan a larger volume (operations §16); the CometBFT WAL can overshoot under load")
        elif used >= c["storage_warn_pct"]:
            A("disk.level", "warning", f"data disk {used:.0f}% used: schedule the move to a larger volume before 90% "
              f"(operations §16, §19)")
        rate = 0.0
        if len(samples) >= 2 and samples[-1][0] - samples[0][0] >= 3600:
            rate = (samples[-1][1] - samples[0][1]) / (samples[-1][0] - samples[0][0])
        projected = disk["used"] + max(rate, 0) * c["projection_days"] * 86400
        facts["projected_used_pct"] = round(projected * 100 / disk["total"], 1)
        if used >= c["early_used_pct"] or 100 - projected * 100 / disk["total"] < c["early_projected_free_pct"]:
            A("disk.capacity_plan", "warning",
              f"capacity planning: {used:.0f}% used, {facts['projected_used_pct']:.0f}% projected in "
              f"{c['projection_days']} days: the 30% operational reserve will be reached; decide a larger disk or the "
              f"retention design (H2) now, before it is urgent")
    bk = host.get("backup")
    if not bk or not bk.get("last_success_at") or t - bk["last_success_at"] > c["backup_max_age_s"]:
        A("backup.stale", "critical", "no verified off-site backup in the last 26 h")
    elif bk.get("last_verified") is False or bk.get("last_error"):
        A("backup.failed", "critical", f"the last backup run failed: {str(bk.get('last_error', 'verification'))[:120]}")

    # chain
    obs = observed if observed is not None else {}
    heights = {}
    for n, info in dep.get("nodes", {}).items():
        o = obs.get(n)
        if o is None and observed is None:
            try:
                st = rpc(info["rpc"], "/status", c["rpc_timeout_s"])
                o = {"network": st["node_info"]["network"], "height": int(st["sync_info"]["latest_block_height"]),
                     "time_ms": block_ms(st["sync_info"]["latest_block_time"]), "catching_up": st["sync_info"]["catching_up"]}
            except Exception as e:  # noqa: BLE001
                o = {"error": type(e).__name__}
        if not o or "error" in o:
            A(f"rpc.{n}", "critical", f"{n}: RPC not answering")
            continue
        if o["network"] != dep.get("chain_id"):
            A(f"identity.{n}", "critical", f"{n} reports chain {o['network']!r}, expected {dep.get('chain_id')!r}")
        heights[n] = o["height"]
        lag = t - o["time_ms"] / 1000
        if o.get("catching_up"):
            A(f"sync.{n}", "warning", f"{n} is catching up")
        elif lag > hb + c["stall_margin_s"] + hb:   # block time lags creation by up to one heartbeat (ADR-0034)
            A(f"stall.{n}", "critical", f"{n}: no new block for {lag:.0f} s (heartbeat {hb:.0f} s): consensus stalled")
    facts["heights"] = heights
    if heights:
        diff = max(heights.values()) - min(heights.values())
        since = read_json(os.path.join(state, "heightdiff.json"), {})
        if diff > c["height_diff_blocks"]:
            since.setdefault("since", t)
            if t - since["since"] >= c["height_diff_for_s"]:
                A("height.diff", "warning", f"height difference {diff} blocks between nodes for {t - since['since']:.0f} s")
        else:
            since = {}
        write_json(os.path.join(state, "heightdiff.json"), since)
    # validator participation (from the full node's recent commits)
    full = next((info for info in dep.get("nodes", {}).values() if info["role"] == "full"), None)
    absent = obs.get("_absent") if observed is not None else None
    if absent is None and full and heights.get("fullnode0"):
        absent = {}
        try:
            top = heights["fullnode0"]
            for h in range(max(2, top - c["absent_blocks"] + 1), top + 1):
                sigs = rpc(full["rpc"], f"/block?height={h}", c["rpc_timeout_s"])["block"]["last_commit"]["signatures"]
                present = {s.get("validator_address", "").upper() for s in sigs if s.get("block_id_flag") == 2}
                for n, info in dep["nodes"].items():
                    if info["role"] == "validator" and info["validator_address"].upper() not in present:
                        absent[n] = absent.get(n, 0) + 1
        except Exception:  # noqa: BLE001
            absent = None
    for n, cnt in (absent or {}).items():
        if cnt >= c["absent_blocks"]:
            A(f"participation.{n}", "warning", f"validator {n} missing from the last {cnt} commits")
    # node status from yapnode (storage levels, LMDB map, heartbeat-aware progress)
    for n, info in dep.get("nodes", {}).items():
        if observed is not None and n not in obs:
            continue
        try:
            row = yapnode.node_status(info["dir"], rpc=info["rpc"])
        except Exception:  # noqa: BLE001
            continue
        lvl = ((row.get("storage") or {}).get("level")) or "ok"
        if lvl in ("warning", "critical"):
            A(f"storage.{n}", lvl, f"{n}: storage level {lvl} (map or file system)")
    # faucet
    fst = obs.get("_faucet") if observed is not None else faucet_status(c)
    if fst is not None:
        if fst.get("error"):
            A("faucet.unreachable", "critical", "faucet status not reachable through the gateway")
        else:
            if fst.get("halted"):
                A("faucet.halted", "critical", f"faucet signing halted: {str(fst.get('halt_reason'))[:160]}")
            if fst.get("low_balance"):
                A("faucet.low_balance", "warning", f"faucet balance low: {int(fst.get('balance_yip') or 0) / 1e6:.0f} YAP")
            us = fst.get("unresolved_since")
            if fst.get("unresolved") and us and t - us > c["faucet_unresolved_max_s"]:
                A("faucet.unresolved", "warning", f"a faucet issuance is unresolved for {(t - us) / 60:.0f} min")
            age = fst.get("worker_last_tick_age_s")
            if age is None or age > c["faucet_worker_max_age_s"]:
                A("faucet.worker", "critical", "the faucet signer is not running")
    # certificate
    days = cert_days_left(c.get("gateway_cert"))
    if days is not None:
        facts["cert_days_left"] = days
        if days < c["cert_min_days"]:
            A("gateway.certificate", "critical" if days < 3 else "warning", f"gateway TLS certificate expires in {days:.0f} days")
    return alerts, facts


def faucet_status(c):
    if not c.get("gateway_url"):
        return None
    try:
        ctx = ssl.create_default_context(cafile=c["gateway_ca"] or None)
        with urllib.request.urlopen(c["gateway_url"].rstrip("/") + "/faucet/v1/status", timeout=c["rpc_timeout_s"],
                                    context=ctx) as r:
            return json.load(r)
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}


def cert_days_left(path):
    if not path or not os.path.exists(path):
        return None
    r = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-enddate"], capture_output=True, text=True)
    m = re.search(r"notAfter=(.+)", r.stdout)
    if not m:
        return 0.0
    end = datetime.datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    return (end - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400


# ------------------------------------------------------------------------------------------------ delivery
def secret(path):
    if not path:
        return None
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise PermissionError(f"{path} is readable by others (chmod 600)")
    return open(path).read().strip()


def telegram(c, text):
    token, chat = secret(c["telegram_token_file"]), secret(c["telegram_chat_id_file"])
    if not token or not chat:
        raise RuntimeError("telegram not configured")
    data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4000], "disable_web_page_preview": "true"}).encode()
    # The Bot API carries the token in the URL path by design; the URL is never logged or printed.
    req = urllib.request.Request(f"{c['telegram_api'].rstrip('/')}/bot{token}/sendMessage", data=data, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        body = json.load(r)
    if not body.get("ok"):
        raise RuntimeError("telegram refused the message")


def deliver(state, c, alerts, sender=telegram, host_name=None):
    """Opens, repeats (escalation) and closes alerts. Returns True when every due message was delivered."""
    path = os.path.join(state, "alerts.json")
    known = read_json(path, {})
    t = now()
    ok = True
    prefix = f"[{host_name or 'yaptestnet'}] "
    for key, (sev, text) in sorted(alerts.items()):
        k = known.get(key)
        repeat = c["repeat_critical_s"] if sev == "critical" else c["repeat_warning_s"]
        due = k is None or k.get("severity") != sev or t - k.get("last_sent", 0) >= repeat
        if not due:
            continue
        label = "ALERT" if k is None or k.get("severity") != sev else "STILL"
        try:
            sender(c, f"{prefix}{label} {sev.upper()}: {text}")
            known[key] = {"severity": sev, "text": text, "first_seen": (k or {}).get("first_seen", t), "last_sent": t,
                          "sent": (k or {}).get("sent", 0) + 1}
        except Exception as e:  # noqa: BLE001
            ok = False
            log(f"delivery failed for {key}: {type(e).__name__}")
    for key in [k for k in known if k not in alerts]:
        try:
            sender(c, f"{prefix}RESOLVED: {known[key]['text']}")
            del known[key]
        except Exception as e:  # noqa: BLE001
            ok = False
            log(f"delivery failed for the recovery of {key}: {type(e).__name__}")
    write_json(path, known)
    return ok


def ping_dms(c):
    url = secret(c.get("dms_url_file"))
    if not url:
        return False
    with urllib.request.urlopen(url, timeout=15) as r:
        return 200 <= r.status < 300


def check(d, state, config_path, sender=telegram):
    c = dict(DEFAULTS)
    c.update(read_json(config_path, {}) if config_path else {})
    alerts, facts = evaluate(d, state, c)
    delivered = deliver(state, c, alerts, sender=sender)
    pinged = False
    if delivered:
        try:
            pinged = ping_dms(c)
        except Exception as e:  # noqa: BLE001
            log(f"dead man's switch ping failed: {type(e).__name__}")
    write_json(os.path.join(state, "last_check.json"),
               {"at": now(), "alerts": {k: v[0] for k, v in alerts.items()}, "facts": facts, "delivered": delivered,
                "dms_pinged": pinged}, 0o644)
    return alerts


def main(argv=None):
    ap = argparse.ArgumentParser(prog="yapmon")
    sub = ap.add_subparsers(dest="cmd", required=True)
    co = sub.add_parser("collect")
    co.add_argument("--dir", required=True)
    co.add_argument("--state", required=True)
    ch = sub.add_parser("check")
    ch.add_argument("--dir", required=True)
    ch.add_argument("--state", required=True)
    ch.add_argument("--config")
    a = ap.parse_args(argv)
    os.makedirs(a.state, exist_ok=True)
    if a.cmd == "collect":
        collect(os.path.abspath(a.dir), a.state)
        return 0
    alerts = check(os.path.abspath(a.dir), a.state, a.config)
    for k, (sev, text) in sorted(alerts.items()):
        print(f"{sev:8} {k}: {text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
