import csv
import sqlite3
import sys
import time

TARGET = "192.0.2.1"    # reserved documentation address: no real computer is ever probed
TRIALS = 5              # how many times each attack is repeated
WAIT = 10               # seconds to wait for the alert after each attack
GAP = 65                # seconds between attacks (the detector repeats the same alert only every 60 s)


def attack(kind):
    """Launch one test attack. Returns (rate, unit) so the report shows how hard it really was."""
    if kind == "spike":
        import urllib.request
        start = time.time()
        n = len(urllib.request.urlopen("https://speed.cloudflare.com/__down?bytes=30000000", timeout=90).read())
        return n / max(time.time() - start, 0.001) / 1024, "KB/s downloaded"
    from scapy.all import IP, TCP, send
    if kind == "portscan":
        pkts = [IP(dst=TARGET) / TCP(dport=p, flags="S") for p in range(1, 61)]
    else:
        pkts = [IP(dst=TARGET) / TCP(dport=80, flags="S") for _ in range(400)]
    start = time.time()
    send(pkts, verbose=0)
    return len(pkts) / max(time.time() - start, 0.001), "packets/s sent"


def find_alert(kind, t0):
    """Time of the first matching alert raised after t0, or None."""
    sql, args = "SELECT ts FROM alerts WHERE type = ? AND ts >= ?", [kind, int(t0) - 1]
    if kind != "spike":
        sql, args = sql + " AND message LIKE ?", args + ["%" + TARGET + "%"]
    db = sqlite3.connect("traffic.db", timeout=5)
    try:
        row = db.execute(sql + " ORDER BY ts LIMIT 1", args).fetchone()
    finally:
        db.close()
    return row[0] if row else None


def run(kinds):
    results = []
    for kind in kinds:
        for i in range(1, TRIALS + 1):
            t0 = time.time()
            rate, unit = attack(kind)
            time.sleep(WAIT)
            ts = find_alert(kind, t0)
            delay = None if ts is None else max(ts - t0, 0.0)
            results.append((kind, i, ts is not None, delay, rate, unit))
            print(f"{kind:9s} trial {i}/{TRIALS}: {'DETECTED' if ts else 'missed  '}"
                  + (f" after {delay:.1f} s" if ts else "") + f"   ({rate:,.0f} {unit})", flush=True)
            if not (kind == kinds[-1] and i == TRIALS):
                time.sleep(max(GAP - WAIT, 0))
    print("\nSUMMARY")
    for kind in kinds:
        rows = [r for r in results if r[0] == kind]
        hit = [r for r in rows if r[2]]
        avg = f"{sum(r[3] for r in hit) / len(hit):.1f} s" if hit else "-"
        print(f"  {kind:9s} detected {len(hit)}/{len(rows)} ({100 * len(hit) / len(rows):.0f}%), average delay {avg}")
    with open("evaluation.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["attack", "trial", "detected", "delay_seconds", "rate", "unit"])
        w.writerows(results)
    print("\nsaved evaluation.csv")
    return results


def normal_report():
    """Alerts raised during normal use. YOU decide for each one whether it was right or a false alarm."""
    db = sqlite3.connect("traffic.db", timeout=5)
    first, last, n = db.execute("SELECT MIN(ts), MAX(ts), COUNT(*) FROM stats").fetchone()
    rows = db.execute("SELECT ts, type, severity, message FROM alerts WHERE message NOT LIKE ? ORDER BY ts",
                      ("%" + TARGET + "%",)).fetchall()
    hours = n / 3600
    print(f"Recorded {n} seconds ({hours:.2f} hours) of traffic.")
    print(f"{len(rows)} alert(s), not counting the test attacks:\n")
    for ts, kind, sev, msg in rows:
        print(f"  {time.strftime('%H:%M:%S', time.localtime(ts))}  [{sev}] {kind}: {msg}")
    if rows and hours:
        print(f"\nAlerts per hour: {len(rows) / hours:.1f}")
    print("\nNext: mark each alert above as correct (a real event) or a false alarm, then")
    print("false alarms per hour = false alarms / hours recorded.")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["normal"]:
        normal_report()
    else:
        kinds = args or ["portscan", "synflood"]
        bad = [k for k in kinds if k not in ("portscan", "synflood", "spike")]
        if bad:
            sys.exit("usage: python evaluate.py [portscan] [synflood] [spike]   or   python evaluate.py normal")
        run(kinds)