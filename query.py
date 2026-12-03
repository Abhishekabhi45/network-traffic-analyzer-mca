import sqlite3
import time

db = sqlite3.connect("traffic.db")
print("last 10 seconds:")
for ts, pkts, nbytes in db.execute("SELECT ts, pkts, bytes FROM stats ORDER BY ts DESC LIMIT 10"):
    print(" ", time.strftime("%H:%M:%S", time.localtime(ts)),
          f"{pkts:4d} pkts", f"{nbytes / 1024:7.1f} KB")
print("rows stored:", db.execute("SELECT COUNT(*) FROM stats").fetchone()[0])
ts, nbytes = db.execute("SELECT ts, MAX(bytes) FROM stats").fetchone()
print("busiest second:", time.strftime("%H:%M:%S",
      time.localtime(ts)), f"{nbytes / 1024:.1f} KB")
