#!/usr/bin/env python3
"""netwatch: home network watcher for the UniFi Express. See README.md.

  netwatch.py check        one watch pass (run by the systemd user timer)
  netwatch.py signal-poll  run allowed `ux ...` commands sent to Signal Note to Self (netwatch-signal.timer)
  ux                       ssh into the router
  ux who                   who's on the network right now
  ux find <text>           search known clients by name, hostname, IP, MAC or vendor
  ux wake [analyzer|MAC]   send Wake-on-LAN from the router (default: analyzer-server)
  ux quiet [off]           pause analyzer-server down alerts until it's next back up
  ux status                watch targets, last run, recent changes
  ux log                   history of network state changes (git log)
  ux test-alert            send a test Signal message

Everything on the router is read-only. Alerts go to Signal Note to Self via `sig me`.
"""
import fcntl, json, os, subprocess, sys, time
from pathlib import Path

HOME = Path(__file__).resolve().parent
STATE = HOME / "state"      # git repo: the network's state over time (no secrets)
RUN = HOME / "run"          # runtime: counters, last snapshot, outbox
BACKUPS = HOME / "backups"  # console autobackups (.unf: contain secrets, never commit)
COLLECT = HOME / "collect.py"

SIG = str(Path.home() / ".local/bin/sig")

# Site settings live in config.json (not in git; see config.example.json).
_cfg = json.loads((HOME / "config.json").read_text())
ROUTER = _cfg["router"]
ROUTER_IP = ROUTER.split("@")[-1]  # the gateway's LAN address
GATEWAY_MAC = _cfg["gateway_mac"].lower()  # how we know the laptop is at home
# name, ip, mac (for wake), checks in a row before alerting (one check = 5 min)
WATCH = [tuple(w) for w in _cfg["watch"]]
SSH_FAIL_ALERT = 3  # failed checks in a row, while at home, before alerting
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10", ROUTER]


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def load(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def save(path, obj):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


def ago(seconds):
    m = int(seconds // 60)
    return f"{m} min" if m < 120 else f"{m // 60} h {m % 60} min"


def at_home():
    try:
        subprocess.run(["ping", "-c1", "-W2", ROUTER_IP], capture_output=True, timeout=5)
        out = subprocess.run(["ip", "neigh", "show", ROUTER_IP], capture_output=True, text=True).stdout
        return GATEWAY_MAC in out.lower()
    except Exception:
        return False


def collect(ips=()):
    r = subprocess.run(SSH + ["python3", "-"] + list(ips), stdin=open(COLLECT), capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or "ssh failed").strip().splitlines()[-1])
    return json.loads(r.stdout)


# ---------- Signal ----------

def send(msg):
    """Queue then flush, so nothing is lost if signal-cli is busy or offline."""
    outbox = load(RUN / "outbox.json", [])
    outbox.append(msg)
    save(RUN / "outbox.json", outbox)
    flush_outbox()


def signal_lock():
    """One signal-cli at a time across netwatch check and the Signal command poller."""
    RUN.mkdir(exist_ok=True)
    f = open(RUN / "signal.lock", "w")
    fcntl.flock(f, fcntl.LOCK_EX)
    return f


def flush_outbox():
    _lock = signal_lock()
    outbox = load(RUN / "outbox.json", [])
    while outbox:
        try:
            r = subprocess.run([SIG, "me", "🛜 " + outbox[0]], capture_output=True, text=True, timeout=120)
            ok = r.returncode == 0
        except Exception as e:
            ok, r = False, e
        if not ok:
            log("signal send failed, will retry next run:", getattr(r, "stderr", r))
            break
        log("sent:", outbox[0].splitlines()[0])
        outbox.pop(0)
        save(RUN / "outbox.json", outbox)


# ---------- helpers on a snapshot ----------

def client_index(snap):
    idx = {c["mac"]: c for c in (snap.get("clients") or [])}
    for l in snap.get("leases", []):
        idx.setdefault(l["mac"], {"mac": l["mac"], "hostname": l["hostname"]})
        idx[l["mac"]].setdefault("ip", l["ip"])
    return idx


def label(c):
    return c.get("name") or c.get("hostname") or "unnamed"


def present(snap):
    """MAC -> IP for devices on the network now (router sees them, or they hold a live lease)."""
    now = time.time()
    p = {n["mac"]: n["ip"] for n in snap.get("neigh", [])
         if n["state"] in ("REACHABLE", "STALE", "DELAY", "PROBE") and ":" not in n["ip"]}
    for l in snap.get("leases", []):
        if l["expires"] > now:
            p.setdefault(l["mac"], l["ip"])
    return p


# ---------- state history (git) ----------

def git(*args):
    return subprocess.run(["git", "-C", str(STATE)] + list(args), capture_output=True, text=True)


def write_state(snap):
    """Write the slow-changing parts of the network to the state repo. Returns a list of change summaries."""
    if not (STATE / ".git").exists():
        git("init", "-q")
    idx = client_index(snap)
    old_res = {r["mac"]: r["ip"] for r in load(STATE / "reservations.json", [])}
    old_dev = {d["mac"]: d for d in load(STATE / "devices.json", [])}

    reservations = [{"ip": r["ip"], "mac": r["mac"], "name": label(idx.get(r["mac"], {}))} for r in snap["reservations"]]
    devices = sorted(({k: d.get(k) for k in ("mac", "name", "model", "ip", "version")} for d in snap.get("devices") or []), key=lambda d: d["mac"])
    clients = {c["mac"]: {k: c.get(k) for k in ("name", "hostname", "oui", "is_wired", "fixed_ip", "first_seen", "blocked") if c.get(k) not in (None, "", False)}
               for c in snap.get("clients") or []}
    save(STATE / "reservations.json", reservations)
    save(STATE / "dhcp.json", {"pools": snap["dhcp_pools"]})
    save(STATE / "devices.json", devices)
    save(STATE / "clients.json", clients)
    if "netcfg" in snap:
        save(STATE / "gateway-config.json", snap["netcfg"])

    git("add", "-A")
    if not git("status", "--porcelain").stdout.strip():
        return []

    changes = []
    new_res = {r["mac"]: r["ip"] for r in snap["reservations"]}
    if old_res or old_dev:  # not the first commit
        for mac, ip in new_res.items():
            if mac not in old_res:
                changes.append(f"reservation added: {ip} → {label(idx.get(mac, {}))} ({mac})")
            elif old_res[mac] != ip:
                changes.append(f"reservation moved: {label(idx.get(mac, {}))} {old_res[mac]} → {ip}")
        for mac, ip in old_res.items():
            if mac not in new_res:
                changes.append(f"reservation removed: {ip} ({mac})")
        for d in devices:
            o = old_dev.get(d["mac"])
            name = d.get("name") or d.get("model")
            if not o:
                changes.append(f"UniFi device adopted: {name} {d.get('ip')}")
            elif o.get("version") != d.get("version"):
                changes.append(f"firmware: {name} {o.get('version')} → {d.get('version')}")
        for mac in set(old_dev) - {d["mac"] for d in devices}:
            changes.append(f"UniFi device removed: {old_dev[mac].get('name') or old_dev[mac].get('model')}")
        changed_files = git("diff", "--cached", "--name-only").stdout.split()
        if "gateway-config.json" in changed_files:
            changes.append("gateway config changed (see `ux log`)")
        if "dhcp.json" in changed_files:
            changes.append(f"DHCP pool now {', '.join(snap['dhcp_pools'])}")
    msg = "; ".join(changes) if changes else ("initial snapshot" if not (old_res or old_dev) else "client details updated")
    git("-c", "user.name=netwatch", "-c", "user.email=netwatch@localhost", "commit", "-q", "-m", msg)
    return changes


def copy_backups(snap):
    have = {p.name for p in BACKUPS.glob("*.unf")}
    for f in snap.get("backups", []):
        if f not in have:
            r = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{ROUTER}:/data/unifi/data/backup/autobackup/{f}", str(BACKUPS / f)], capture_output=True, text=True)
            if r.returncode == 0:
                os.chmod(BACKUPS / f, 0o600)
                log("copied backup", f)
            else:
                log("backup copy failed", f, r.stderr.strip())


# ---------- the watch pass ----------

def check():
    RUN.mkdir(exist_ok=True)
    BACKUPS.mkdir(mode=0o700, exist_ok=True)
    lock = open(RUN / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another check is running")
        return
    st = load(RUN / "status.json", {})
    now = time.time()
    flush_outbox()

    if not at_home():
        log("not on the home network; skipping")
        st["last_away"] = now
        save(RUN / "status.json", st)
        return

    try:
        snap = collect([w[1] for w in WATCH])
    except Exception as e:
        st["ssh_fails"] = st.get("ssh_fails", 0) + 1
        log("collect failed:", e)
        if st["ssh_fails"] == SSH_FAIL_ALERT:
            send("netwatch can't SSH into the router (UniFi Express) for the last "
                 f"{SSH_FAIL_ALERT * 5} min. A firmware update may have removed the key: "
                 f"re-run `ssh-copy-id -i ~/.ssh/id_ed25519.pub {ROUTER}`.\n" + str(e)[:200])
        save(RUN / "status.json", st)
        return
    if st.get("ssh_fails", 0) >= SSH_FAIL_ALERT:
        send("netwatch can reach the router again.")
    st["ssh_fails"] = 0
    save(RUN / "last.json", snap)

    first_run = "seen" not in st
    idx = client_index(snap)
    here = present(snap)

    # New devices
    seen = set(st.get("seen", []))
    new = [m for m in here if m not in seen] if not first_run else []
    if new:
        lines = []
        for m in new:
            c = idx.get(m, {})
            how = "wired" if c.get("is_wired") else ("Wi-Fi" if c.get("is_wired") is False else "")
            vendor = c.get("oui") or ("random MAC (phone/laptop privacy)" if int(m[1], 16) & 2 else "unknown vendor")
            lines.append(f"• {label(c)} — {here[m]} — {m} — {vendor}" + (f" — {how}" if how else ""))
        send("New device on the network:\n" + "\n".join(lines))
    seen |= set(here) | set(idx)
    st["seen"] = sorted(seen)

    # Watched hosts up/down
    hosts = st.setdefault("hosts", {})
    for name, ip, _mac, need in WATCH:
        h = hosts.setdefault(ip, {"fails": 0, "alerted": False, "down_since": None})
        if snap["ping"].get(ip):
            if h["alerted"]:
                send(f"{name} ({ip}) is back up after {ago(now - h['down_since'])}.")
            h.update(fails=0, alerted=False, down_since=None)
            if quiet_until_up(name) and quiet_age(name) > 120:  # ignore a brief blip right after `ux quiet`
                set_quiet(name, False)
                log(f"{name} back up; quiet cleared")
        else:
            h["fails"] += 1
            h["down_since"] = h["down_since"] or now
            if h["fails"] >= need and not h["alerted"] and not quiet_until_up(name):
                tip = " Wake it with `ux wake`." if name == "analyzer-server" else ""
                since = time.strftime("%H:%M", time.localtime(h["down_since"]))
                send(f"{name} ({ip}) is not responding (checked from the router; first missed at {since}).{tip}")
                h["alerted"] = True

    # History and backups
    changes = write_state(snap)
    if changes:
        send("Network change:\n" + "\n".join("• " + c for c in changes))
    copy_backups(snap)

    if first_run:
        down = [n for n, ip, _, _ in WATCH if not snap["ping"].get(ip)]
        send(f"netwatch is running: {len(here)} devices online, {len(snap['reservations'])} DHCP reservations, "
             f"{len(snap.get('backups', []))} console backups copied."
             + (f"\nNot responding right now: {', '.join(down)}." if down else ""))
    if snap.get("errors"):
        log("collector errors:", snap["errors"])
    st["last_ok"] = now
    save(RUN / "status.json", st)
    log(f"ok: {len(here)} online, new={len(new)}, changes={len(changes)}")


# ---------- commands from Signal (Note to Self) ----------
# Only messages you send to Note to Self from your own devices count; everything else is
# fetched (a linked device gets each message once) and discarded without being stored or logged.
# Allowlist only, no shell: the text never reaches a shell, and wake only targets analyzer-server.
SIGNAL_CLI = str(Path.home() / ".local/bin/signal-cli")
MAX_AGE = 10 * 60  # ignore commands older than this (no replaying a backlog)


def parse_command(text):
    """Return an argv for netwatch.py, or None if the text isn't an allowed command."""
    words = text.replace(" ", " ").strip().split()
    if len(words) < 2 or words[0].lower() != "ux":
        return None
    cmd, rest = words[1].lower(), words[2:]
    if cmd in ("status", "who") and not rest:
        return [cmd]
    if cmd == "quiet" and (not rest or (len(rest) == 1 and rest[0].lower() in ("off", "analyzer", "analyzer-server"))):
        return ["quiet"] + (["off"] if rest and rest[0].lower() == "off" else [])
    if cmd == "wake" and (not rest or (len(rest) == 1 and rest[0].lower() in ("analyzer", "analyzer-server"))):
        return ["wake", "analyzer"]
    if cmd == "find" and rest:
        q = " ".join(rest)
        if len(q) <= 40 and all(ch.isalnum() or ch in " .:-_'’" for ch in q):
            return ["find", q]
    return None


def signal_poll():
    lock = signal_lock()
    try:
        r = subprocess.run([SIGNAL_CLI, "-o", "json", "receive", "-t", "5", "--ignore-attachments",
                            "--ignore-stories", "--ignore-avatars", "--ignore-stickers"],
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        log("signal receive timed out")
        return
    finally:
        lock.close()
    handled = load(RUN / "handled.json", [])
    todo = []
    for line in r.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        acct, env = m.get("account"), m.get("envelope", {})
        sent = (env.get("syncMessage") or {}).get("sentMessage") or {}
        from_me = acct and env.get("sourceNumber") == acct
        to_me = acct in (sent.get("destinationNumber"), sent.get("destination")) or (
            sent.get("destinationUuid") and sent.get("destinationUuid") == env.get("sourceUuid"))
        text, ts = sent.get("message"), sent.get("timestamp") or env.get("timestamp")
        if not (from_me and to_me and text and ts):
            continue  # someone else's message, or not Note to Self: drop it
        if not text.strip().lower().startswith("ux"):
            continue
        if ts in handled:
            continue
        handled.append(ts)
        if time.time() - ts / 1000 > MAX_AGE:
            log("ignored stale command")
            send(f"Ignored `{text[:60]}`: older than {MAX_AGE // 60} min.")
            continue
        todo.append(text)
    save(RUN / "handled.json", handled[-200:])
    if r.returncode != 0 and not r.stdout:
        log("signal receive failed:", (r.stderr or "").strip()[-300:])

    for text in todo:
        argv = parse_command(text)
        if not argv:
            log("rejected command:", text[:60])
            send(f"Not an allowed command: `{text[:60]}`\nAllowed: ux wake, ux quiet [off], ux status, ux who, ux find <text>")
            continue
        log("running from Signal:", " ".join(argv))
        try:
            p = subprocess.run([sys.executable, str(Path(__file__).resolve())] + argv,
                               capture_output=True, text=True, timeout=240)
            out = (p.stdout + p.stderr).strip() or "(no output)"
        except subprocess.TimeoutExpired:
            out = "timed out"
        if argv[0] == "find" and out == "(no output)":
            out = "no matches"
        if len(out) > 1800:
            out = out[:1800] + "\n…(cut)"
        send(f"$ ux {' '.join(argv)}\n{out}")


# ---------- interactive commands ----------

def cmd_who():
    snap = collect()
    idx, here = client_index(snap), present(snap)
    rows = sorted(here.items(), key=lambda kv: tuple(int(x) for x in kv[1].split(".")))
    for mac, ip in rows:
        c = idx.get(mac, {})
        print(f"{ip:<13} {label(c)[:30]:<30} {mac}  {'wired' if c.get('is_wired') else 'wifi ' if c.get('is_wired') is False else '     '}  {(c.get('oui') or '')[:28]}")
    print(f"{len(rows)} online")


def cmd_find(q):
    q = q.lower()
    snap = load(RUN / "last.json", None) or collect()
    for mac, c in client_index(snap).items():
        hay = " ".join(str(v) for v in (mac, c.get("name"), c.get("hostname"), c.get("ip"), c.get("fixed_ip"), c.get("oui"))).lower()
        if q in hay:
            last = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["last_seen"])) if c.get("last_seen") else "?"
            print(f"{label(c)} | {mac} | ip {c.get('fixed_ip') or c.get('ip') or '?'}{' (reserved)' if c.get('use_fixedip') else ''} | {c.get('oui') or ''} | last seen {last}")


def cmd_wake(target):
    mac = next((w[2] for w in WATCH if target and target.lower() in w[0].lower() and w[2]), None) or target
    if not mac or mac.count(":") != 5:
        sys.exit("usage: ux wake [analyzer|aa:bb:cc:dd:ee:ff]")
    py = ("import socket\nm=bytes.fromhex('%s')\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
          "s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)\n"
          "s.setsockopt(socket.SOL_SOCKET,25,b'br0')\n"  # SO_BINDTODEVICE: send on the LAN bridge
          "for p in (9,7): s.sendto(b'\\xff'*6+m*16,('255.255.255.255',p))\n" % mac.replace(":", ""))
    subprocess.run(SSH + ["python3", "-"], input=py, text=True, check=True)
    print(f"magic packet sent to {mac} from the router. Give it a minute or two, then `ux status`.")


QUIET = RUN / "quiet.json"  # separate from status.json so `ux quiet` can't race a running check


def quiet_until_up(name):
    return name in load(QUIET, {})


def quiet_age(name):
    return time.time() - load(QUIET, {}).get(name, time.time())


def set_quiet(name, on):
    q = load(QUIET, {})
    if on:
        q[name] = time.time()
    else:
        q.pop(name, None)
    save(QUIET, q)


def cmd_quiet(arg):
    name = WATCH[0][0]  # analyzer-server
    if arg in ("off", "stop", "cancel"):
        set_quiet(name, False)
        print(f"{name} alerts back on.")
    else:
        set_quiet(name, True)
        print(f"{name} down alerts paused until it's next back up (or `ux quiet off`).")


def cmd_status():
    st = load(RUN / "status.json", {})
    t = lambda k: time.strftime("%Y-%m-%d %H:%M", time.localtime(st[k])) if st.get(k) else "never"
    print(f"last good check: {t('last_ok')}   ssh failures in a row: {st.get('ssh_fails', 0)}   pending alerts: {len(load(RUN / 'outbox.json', []))}")
    for name, ip, _, _ in WATCH:
        h = st.get("hosts", {}).get(ip, {})
        state = "up" if not h.get("fails") else f"DOWN for {ago(time.time() - h['down_since'])}"
        if quiet_until_up(name):
            state += " (quiet until back up)"
        print(f"  {name:<20} {ip:<12} {state}")
    print("recent changes:")
    print(git("log", "-5", "--format=  %ad  %s", "--date=format:%Y-%m-%d %H:%M").stdout.rstrip() or "  none")


def main():
    a = sys.argv[1:]
    if not a:
        os.execvp("ssh", ["ssh", ROUTER])
    cmd = a[0]
    if cmd == "check":
        check()
    elif cmd == "signal-poll":
        signal_poll()
    elif cmd == "who":
        cmd_who()
    elif cmd == "find" and len(a) > 1:
        cmd_find(" ".join(a[1:]))
    elif cmd == "wake":
        cmd_wake(a[1] if len(a) > 1 else "analyzer")
    elif cmd == "status":
        cmd_status()
    elif cmd == "quiet":
        cmd_quiet(a[1].lower() if len(a) > 1 else "")
    elif cmd == "log":
        os.execvp("git", ["git", "-C", str(STATE), "log", "--stat", "--format=%n%ad  %s", "--date=format:%Y-%m-%d %H:%M"])
    elif cmd == "test-alert":
        send("test alert from netwatch. If your phone showed a notification, alerts work.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
