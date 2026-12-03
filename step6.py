import ipaddress
import json
import queue
import sqlite3
import threading
import time
from collections import Counter, deque
from flask import Flask, jsonify, render_template
from scapy.all import sniff
from pktparser import parse

q = queue.Queue(maxsize=20000)
dropped = 0
series = deque(maxlen=120)
devices = {}
lock = threading.Lock()

db = sqlite3.connect("traffic.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS stats(ts INTEGER PRIMARY KEY, pkts INTEGER, bytes INTEGER, protos TEXT)")

app = Flask(__name__)


def is_local(ip):
    """True for addresses inside your own network (192.168.x.x, 10.x.x.x, fe80::...)."""
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not a.is_unspecified
    except (ValueError, TypeError):
        return False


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


def report(sec, pkts, nbytes, protos, talkers, macs):
    top = ", ".join(f"{ip} ({b / 1024:.1f} KB)" for ip, b in talkers.most_common(3))
    print(f"{time.strftime('%H:%M:%S', time.localtime(sec))}  {pkts:4d} pkts/s  "
          f"{nbytes / 1024:7.1f} KB/s  {dict(protos)}  top: {top}")
    db.execute("INSERT OR REPLACE INTO stats VALUES (?,?,?,?)",
               (sec, pkts, nbytes, json.dumps(dict(protos))))
    db.commit()
    with lock:
        series.append({"ts": sec, "pkts": pkts, "bytes": nbytes,
                       "protos": dict(protos), "talkers": dict(talkers)})
        for ip, sent in talkers.items():
            if is_local(ip):
                d = devices.setdefault(ip, {"mac": macs.get(ip), "first": sec, "last": sec, "bytes": 0})
                d["last"] = sec
                d["bytes"] += sent
                if macs.get(ip):
                    d["mac"] = macs[ip]


def main():
    threading.Thread(target=capture, daemon=True).start()
    window = int(time.time())
    pkts = nbytes = 0
    protos, talkers, macs = Counter(), Counter(), {}
    while True:
        try:
            rec = q.get(timeout=0.3)
        except queue.Empty:
            rec = None
        now = int(time.time())
        while now > window:
            report(window, pkts, nbytes, protos, talkers, macs)
            pkts = nbytes = 0
            protos, talkers, macs = Counter(), Counter(), {}
            window += 1
        if rec:
            pkts += 1
            nbytes += rec["size"]
            protos[rec["proto"]] += 1
            talkers[rec["src"]] += rec["size"]
            if rec["mac"]:
                macs[rec["src"]] = rec["mac"]


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/live")
def live():
    with lock:
        points = [{"ts": s["ts"], "pkts": s["pkts"], "bytes": s["bytes"]} for s in series]
        protos, talk = Counter(), Counter()
        for s in series:
            protos.update(s["protos"])
            for ip, b in s["talkers"].items():
                if is_local(ip):
                    talk[ip] += b
        newest = sorted(devices.items(), key=lambda kv: -kv[1]["last"])[:15]
        devs = [dict(ip=ip, **d) for ip, d in newest]
    return jsonify(series=points, protos=dict(protos),
                   top=[{"ip": ip, "bytes": b} for ip, b in talk.most_common(5)],
                   devices=devs, dropped=dropped)


if __name__ == "__main__":
    threading.Thread(target=main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", dropped)