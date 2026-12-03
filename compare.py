import sqlite3
import sys
import time

if len(sys.argv) != 3:
    sys.exit("usage: python compare.py START END   (clock times today, for example: python compare.py 10:42:00 10:43:00)")
today = time.strftime("%Y-%m-%d")


def epoch(hms):
    return int(time.mktime(time.strptime(f"{today} {hms}", "%Y-%m-%d %H:%M:%S")))


a, b = epoch(sys.argv[1]), epoch(sys.argv[2])
db = sqlite3.connect("traffic.db")
pkts, nbytes, secs = db.execute(
    "SELECT COALESCE(SUM(pkts), 0), COALESCE(SUM(bytes), 0), COUNT(*) FROM stats WHERE ts >= ? AND ts < ?", (a, b)).fetchone()
print(f"Your analyzer, {sys.argv[1]} to {sys.argv[2]} ({secs} seconds recorded):")
print(f"  packets: {pkts}")
print(f"  bytes:   {nbytes}")
print("\nIn Wireshark, type this display filter and press Enter:")
print(f'  frame.time >= "{today} {sys.argv[1]}" && frame.time < "{today} {sys.argv[2]}"')
print("Then compare 'Displayed' packets (bottom status bar) and Bytes (Statistics > Capture File Properties).")