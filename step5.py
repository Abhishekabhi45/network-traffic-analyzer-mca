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
lock = threading.Lock()

db = sqlite3.connect("traffic.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS stats(ts INTEGER PRIMARY KEY, pkts INTEGER, bytes INTEGER, protos TEXT)")

app = Flask(__name__)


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


def report(sec, pkts, nbytes, protos, talkers):
    top = ", ".join(f"{ip} ({b / 1024:.1f} KB)" for ip, b in talkers.most_common(3))
    print(f"{time.strftime('%H:%M:%S', time.localtime(sec))}  {pkts:4d} pkts/s  "
          f"{nbytes / 1024:7.1f} KB/s  {dict(protos)}  top: {top}")
    db.execute("INSERT OR REPLACE INTO stats VALUES (?,?,?,?)",
               (sec, pkts, nbytes, json.dumps(dict(protos))))
    db.commit()
    with lock:
        series.append({"ts": sec, "pkts": pkts, "bytes": nbytes})


def main():
    threading.Thread(target=capture, daemon=True).start()
    window = int(time.time())
    pkts = nbytes = 0
    protos, talkers = Counter(), Counter()
    while True:
        try:
            rec = q.get(timeout=0.3)
        except queue.Empty:
            rec = None
        now = int(time.time())
        while now > window:
            report(window, pkts, nbytes, protos, talkers)
            pkts = nbytes = 0
            protos, talkers = Counter(), Counter()
            window += 1
        if rec:
            pkts += 1
            nbytes += rec["size"]
            protos[rec["proto"]] += 1
            talkers[rec["src"]] += rec["size"]


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/live")
def live():
    with lock:
        data = list(series)
    return jsonify(series=data, dropped=dropped)


if __name__ == "__main__":
    threading.Thread(target=main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", dropped)