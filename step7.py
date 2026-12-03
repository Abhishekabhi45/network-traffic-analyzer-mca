import ipaddress
import json
import math
import queue
import sqlite3
import threading
import time
from collections import Counter, defaultdict, deque
from flask import Flask, jsonify, render_template
from scapy.all import sniff
from pktparser import parse

# ---- settings you can tune ----------------------------------------------
WARMUP = 20           # seconds spent learning what is normal before alerts start
Z_LIMIT = 4.0         # how far above normal (in standard deviations) counts as a spike
MIN_SPIKE = 100_000   # ignore spikes smaller than 100 KB/s, however unusual
PERSIST = 2           # seconds in a row before a spike alert is raised
SCAN_PORTS = 15       # different ports probed on one target within one second
FLOOD_SYNS = 30       # connection requests (SYN) from one device to one target within one second
COOLDOWN = 60         # seconds before the same alert is repeated
# ---------------------------------------------------------------------------

q = queue.Queue(maxsize=20000)
dropped = 0
series = deque(maxlen=120)
devices = {}
alerts = deque(maxlen=50)
lock = threading.Lock()

db = sqlite3.connect("traffic.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS stats(ts INTEGER PRIMARY KEY, pkts INTEGER, bytes INTEGER, protos TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, type TEXT, "
           "severity TEXT, host TEXT, message TEXT, action TEXT)")

app = Flask(__name__)

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_local(ip):
    """True for real devices inside your own network (192.168.x.x, 10.x.x.x, fe80::...)."""
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    if not a.is_private or a.is_unspecified or a.is_multicast or ip == "255.255.255.255":
        return False
    return not any(a in n for n in DOC_NETS)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class Baseline:
    """Learns what 'normal' is for one device (a rolling average and its spread)."""
    def __init__(self):
        self.mean, self.var, self.n = 0.0, 0.0, 0

    def std(self):
        return max(math.sqrt(self.var), 0.25 * self.mean, 2000.0)

    def z(self, x):
        return (x - self.mean) / self.std()

    def update(self, x):
        if self.n:
            x = min(x, self.mean + 3 * self.std())      # one burst must not ruin the baseline
            d = x - self.mean
            self.mean += 0.05 * d
            self.var = 0.95 * (self.var + 0.05 * d * d)
        else:
            self.mean = x
        self.n += 1


class Detector:
    def __init__(self):
        self.base, self.streak, self.last, self.windows = {}, Counter(), {}, 0

    def fire(self, now, kind, severity, host, message, action):
        key = (kind, host)
        if now - self.last.get(key, 0) < COOLDOWN:
            return None
        self.last[key] = now
        return {"ts": now, "type": kind, "severity": severity, "host": host, "message": message, "action": action}

    def check(self, now, traffic, syn_ports, syn_count):
        """traffic: bytes per local device this second. Returns a list of alerts."""
        self.windows += 1
        found = []

        for ip in set(self.base) | set(traffic):                 # 1) traffic spike against each device's own normal
            x = traffic.get(ip, 0)
            b = self.base.setdefault(ip, Baseline())
            z = b.z(x)
            if self.windows > WARMUP and b.n > WARMUP and z > Z_LIMIT and x > MIN_SPIKE:
                self.streak[ip] += 1
                if self.streak[ip] >= PERSIST:
                    found.append(self.fire(now, "spike", "warning", ip,
                        f"{ip} is moving {human(x)}/s, far above its normal {human(b.mean)}/s.",
                        "Check what this device is doing (download, video, update). If you do not expect it, investigate."))
            else:
                self.streak[ip] = 0
            b.update(x)

        for (src, dst), ports in syn_ports.items():              # 2) port scan
            if len(ports) >= SCAN_PORTS:
                found.append(self.fire(now, "portscan", "critical", src,
                    f"{src} probed {len(ports)} different ports on {dst} within one second, which looks like a "
                    f"port scan. A normal device uses only a few ports.",
                    "Check whether this is a known device. If not, block it at the router."))

        for (src, dst), n in syn_count.items():                  # 3) SYN flood
            if n >= FLOOD_SYNS and len(syn_ports[(src, dst)]) < SCAN_PORTS:
                found.append(self.fire(now, "synflood", "critical", src,
                    f"{src} sent {n} connection requests (SYN) to {dst} within one second, a pattern typical "
                    f"of a SYN flood (denial of service).",
                    "Rate-limit or block this device and check the load on the target."))
        return [a for a in found if a]


detector = Detector()


def capture():
    def handle(pkt):
        global dropped
        rec = parse(pkt)
        if rec:
            try:
                q.put_nowait(rec)
            except queue.Full:
                dropped += 1
    sniff(prn=handle, store=False)


def report(sec, w):
    top = ", ".join(f"{ip} ({b / 1024:.1f} KB)" for ip, b in w["traffic"].most_common(3))
    print(f"{time.strftime('%H:%M:%S', time.localtime(sec))}  {w['pkts']:4d} pkts/s  "
          f"{w['bytes'] / 1024:7.1f} KB/s  {dict(w['protos'])}  top: {top}")
    db.execute("INSERT OR REPLACE INTO stats VALUES (?,?,?,?)", (sec, w["pkts"], w["bytes"], json.dumps(dict(w["protos"]))))
    new_ips = []
    with lock:
        series.append({"ts": sec, "pkts": w["pkts"], "bytes": w["bytes"],
                       "protos": dict(w["protos"]), "traffic": dict(w["traffic"])})
        for ip in set(w["sent"]) | set(w["recv"]):
            if ip not in devices:
                new_ips.append(ip)
            d = devices.setdefault(ip, {"mac": None, "first": sec, "last": sec, "sent": 0, "recv": 0})
            d["last"] = sec
            d["sent"] += w["sent"].get(ip, 0)
            d["recv"] += w["recv"].get(ip, 0)
            if w["macs"].get(ip):
                d["mac"] = w["macs"][ip]
    new_alerts = detector.check(sec, w["traffic"], w["syn_ports"], w["syn_count"])
    if detector.windows > WARMUP:                                # 4) a new device appears
        for ip in new_ips:
            a = detector.fire(sec, "newdevice", "info", ip, f"A new device appeared on the network: {ip}.",
                              "If you do not recognise it, find out who owns it.")
            if a:
                new_alerts.append(a)
    with lock:
        for a in new_alerts:
            alerts.appendleft(a)
    for a in new_alerts:
        db.execute("INSERT INTO alerts(ts,type,severity,host,message,action) VALUES (?,?,?,?,?,?)",
                   (a["ts"], a["type"], a["severity"], a["host"], a["message"], a["action"]))
        print(f"   ALERT [{a['severity']}] {a['message']}")
    db.commit()


def new_window():
    return {"pkts": 0, "bytes": 0, "protos": Counter(), "traffic": Counter(), "sent": Counter(), "recv": Counter(),
            "macs": {}, "syn_ports": defaultdict(set), "syn_count": Counter()}


def main():
    threading.Thread(target=capture, daemon=True).start()
    window = int(time.time())
    w = new_window()
    while True:
        try:
            rec = q.get(timeout=0.3)
        except queue.Empty:
            rec = None
        now = int(time.time())
        while now > window:
            report(window, w)
            w = new_window()
            window += 1
        if rec:
            size, src, dst = rec["size"], rec["src"], rec["dst"]
            w["pkts"] += 1
            w["bytes"] += size
            w["protos"][rec["proto"]] += 1
            if is_local(src):
                w["sent"][src] += size
                w["traffic"][src] += size
                if rec["mac"]:
                    w["macs"][src] = rec["mac"]
            if is_local(dst):
                w["recv"][dst] += size
                w["traffic"][dst] += size
            if rec["proto"] == "TCP" and rec["flags"] == "S":
                w["syn_ports"][(src, dst)].add(rec["dport"])
                w["syn_count"][(src, dst)] += 1


@app.route("/")
def index():
    return render_template("dashboard7.html")


@app.route("/api/live")
def live():
    with lock:
        points = [{"ts": s["ts"], "pkts": s["pkts"], "bytes": s["bytes"]} for s in series]
        protos, talk = Counter(), Counter()
        for s in series:
            protos.update(s["protos"])
            talk.update(s["traffic"])
        newest = sorted(devices.items(), key=lambda kv: -kv[1]["last"])[:15]
        devs = [dict(ip=ip, **d) for ip, d in newest]
        recent = list(alerts)[:20]
    return jsonify(series=points, protos=dict(protos), top=[{"ip": ip, "bytes": b} for ip, b in talk.most_common(5)],
                   devices=devs, alerts=recent, learning=detector.windows <= WARMUP, dropped=dropped)


if __name__ == "__main__":
    threading.Thread(target=main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", dropped)
