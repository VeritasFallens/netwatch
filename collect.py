# Runs ON THE ROUTER (UniFi Express, Python 3.9), piped over SSH: `ssh ux python3 - < collect.py`.
# Read-only: reads files, queries the UniFi database, pings. Installs nothing, changes nothing.
# Prints one JSON object on stdout. Secret-looking fields are dropped before output.
import glob, json, os, re, subprocess, sys

SECRET = re.compile(r"pass|psk|secret|key|token|priv|cert|hash|auth_?code|x_", re.I)
DHCP_CONF = glob.glob("/run/dnsmasq.conf.d/dhcp.dhcpServers-*.conf")
LEASES = "/data/udapi-config/dnsmasq.lease"
NETCFG = "/data/udapi-config/udapi-net-cfg.json"
BACKUPS = "/data/unifi/data/backup/autobackup"
WATCH_IPS = sys.argv[1:]  # IPs to check, passed as arguments: python3 - 10.0.0.150 ...


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def scrub(o):
    if isinstance(o, dict):
        return {k: scrub(v) for k, v in o.items() if not SECRET.search(k)}
    if isinstance(o, list):
        return [scrub(v) for v in o]
    return o


def mongo(js):
    out = run(["mongo", "--quiet", "--port", "27117", "ace", "--eval", js])
    try:
        return json.loads(out.strip().splitlines()[-1])
    except Exception:
        return None


out = {"errors": []}

out["uptime_s"] = float(open("/proc/uptime").read().split()[0])

# DHCP reservations and pool, from the generated dnsmasq config
res, pools = [], []
for f in DHCP_CONF:
    for line in open(f):
        line = line.strip()
        if line.startswith("dhcp-host="):
            parts = line.split("=", 1)[1].split(",")
            mac = next((p.lower() for p in parts if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", p)), None)
            ip = next((p for p in parts if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", p)), None)
            res.append({"mac": mac, "ip": ip})
        elif line.startswith("dhcp-range="):
            pools.append(line.split("=", 1)[1].split(",", 1)[1])
out["reservations"] = sorted(res, key=lambda r: tuple(int(x) for x in (r["ip"] or "0.0.0.0").split(".")))
out["dhcp_pools"] = pools

# Current leases: expiry mac ip hostname client-id
leases = []
try:
    for line in open(LEASES):
        p = line.split()
        if len(p) >= 4:
            leases.append({"expires": int(p[0]), "mac": p[1].lower(), "ip": p[2], "hostname": None if p[3] == "*" else p[3]})
except Exception as e:
    out["errors"].append("leases: %s" % e)
out["leases"] = leases

# Neighbours the router can currently see on the LAN
neigh = []
for line in run(["ip", "-4", "neigh", "show", "dev", "br0"]).splitlines():
    m = re.match(r"(\S+) lladdr (\S+) (\S+)", line)
    if m:
        neigh.append({"ip": m.group(1), "mac": m.group(2).lower(), "state": m.group(3)})
out["neigh"] = neigh

# Known clients and adopted devices from the UniFi database (names, vendors, reservations)
out["clients"] = mongo(
    "print(JSON.stringify(db.user.find({},{_id:0,mac:1,name:1,hostname:1,oui:1,is_wired:1,use_fixedip:1,"
    "fixed_ip:1,first_seen:1,last_seen:1,blocked:1}).toArray().map(function(u){"
    "u.first_seen=Number(u.first_seen||0);u.last_seen=Number(u.last_seen||0);return u;})))"
)
out["devices"] = mongo(
    "print(JSON.stringify(db.device.find({},{_id:0,mac:1,name:1,model:1,ip:1,version:1,adopted:1}).toArray()))"
)
if out["clients"] is None:
    out["errors"].append("mongo clients query failed")

# Gateway config, secrets removed
try:
    out["netcfg"] = scrub(json.load(open(NETCFG)))
except Exception as e:
    out["errors"].append("netcfg: %s" % e)

# Backups available to copy
try:
    out["backups"] = sorted(f for f in os.listdir(BACKUPS) if f.endswith(".unf"))
except Exception:
    out["backups"] = []

# Reachability, checked from the router (wired, always home)
pings = {}
for ip in WATCH_IPS:
    ok = subprocess.run(["ping", "-c", "2", "-W", "2", ip], capture_output=True).returncode == 0
    if not ok:  # some hosts drop ICMP; an ARP reply still proves they're up
        ok = subprocess.run(["arping", "-c", "2", "-w", "3", "-I", "br0", ip], capture_output=True).returncode == 0
    pings[ip] = ok
out["ping"] = pings

print(json.dumps(out))
