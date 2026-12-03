import csv
import io
import json
import sqlite3
import threading
import time
from collections import Counter
from flask import Response, render_template, request
import step7
from step7 import app, devices, human, lock

LINKS = ('<div style="margin:-4px 0 12px;font-size:14px">'
         '<a href="/report" target="_blank">Open report</a> &middot; '
         '<a href="/export/alerts.csv">Download alerts (CSV)</a> &middot; '
         '<a href="/export/stats.csv">Download traffic (CSV)</a></div>')


def home():
    page = render_template("dashboard7.html")
    return page.replace("<h1>Network Traffic Analyzer</h1>", "<h1>Network Traffic Analyzer</h1>" + LINKS, 1)


app.view_functions["index"] = home          # the main page now also shows the report and download links


def query(sql, args=()):
    """Read the database with a fresh connection (safe to call from web requests)."""
    conn = sqlite3.connect("traffic.db", timeout=5)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def csv_response(rows, filename):
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def stamp(ts, fmt="%H:%M:%S"):
    return time.strftime(fmt, time.localtime(ts))


@app.route("/export/stats.csv")
def export_stats_csv():
    rows = query("SELECT ts, pkts, bytes FROM stats ORDER BY ts")
    return csv_response([["time", "timestamp", "packets", "bytes"]] +
                        [[stamp(ts, "%Y-%m-%d %H:%M:%S"), ts, p, b] for ts, p, b in rows], "traffic_stats.csv")


@app.route("/export/alerts.csv")
def export_alerts_csv():
    rows = query("SELECT ts, type, severity, host, message, action FROM alerts ORDER BY ts")
    return csv_response([["time", "type", "severity", "host", "message", "suggested_action"]] +
                        [[stamp(ts, "%Y-%m-%d %H:%M:%S"), t, sev, h, m, a] for ts, t, sev, h, m, a in rows],
                        "alerts.csv")


@app.route("/report")
def report_page():
    try:
        minutes = min(max(int(request.args.get("minutes", 60)), 1), 10080)
    except ValueError:
        minutes = 60
    since = int(time.time()) - minutes * 60
    rows = query("SELECT ts, pkts, bytes, protos FROM stats WHERE ts >= ? ORDER BY ts", (since,))
    alert_rows = query("SELECT ts, type, severity, host, message, action FROM alerts WHERE ts >= ? ORDER BY ts DESC",
                       (since,))
    total_bytes = sum(r[2] for r in rows)
    total_pkts = sum(r[1] for r in rows)
    peak = max(rows, key=lambda r: r[2]) if rows else None
    protos = Counter()
    for r in rows:
        protos.update(json.loads(r[3]))
    proto_total = sum(protos.values()) or 1

    chart = None
    if len(rows) > 1:
        step = -(-len(rows) // 300)
        vals = [max(r[2] for r in rows[i:i + step]) / 1024 for i in range(0, len(rows), step)]
        vmax = max(vals) or 1
        w, h = 720, 160
        pts = " ".join(f"{i * w / max(len(vals) - 1, 1):.1f},{h - v / vmax * h:.1f}" for i, v in enumerate(vals))
        chart = {"points": pts, "vmax": vmax, "start": stamp(rows[0][0]), "end": stamp(rows[-1][0])}

    with lock:
        devs = sorted(devices.items(), key=lambda kv: -(kv[1]["sent"] + kv[1]["recv"]))[:15]
        dev_rows = [{"ip": ip, "mac": d["mac"] or "-", "sent": human(d["sent"]), "recv": human(d["recv"])}
                    for ip, d in devs]
    return render_template(
        "report.html", minutes=minutes, generated=stamp(time.time(), "%d %b %Y, %H:%M:%S"), seconds=len(rows),
        total_mb=total_bytes / 1048576, total_pkts=total_pkts, avg_kb=(total_bytes / len(rows) / 1024) if rows else 0,
        peak_time=stamp(peak[0]) if peak else "-", peak_kb=(peak[2] / 1024) if peak else 0, chart=chart,
        protos=[(k, v, 100 * v / proto_total) for k, v in protos.most_common()],
        alerts=[{"time": stamp(t), "type": ty, "severity": sev, "message": m, "action": a}
                for t, ty, sev, h, m, a in alert_rows],
        alert_counts=Counter(r[1] for r in alert_rows).most_common(), devices=dev_rows)


if __name__ == "__main__":
    threading.Thread(target=step7.main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", step7.dropped)