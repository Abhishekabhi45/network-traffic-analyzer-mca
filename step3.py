import queue
import threading
import time
from collections import Counter
from scapy.all import sniff
from pktparser import parse

q = queue.Queue(maxsize=20000)   # waiting line between capture and analysis
dropped = 0                      # packets lost because the line was full


def capture():
    """Background thread: sniff packets, parse them, put the records in the queue."""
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
    top = ", ".join(f"{ip} ({b / 1024:.1f} KB)" for ip,
                    b in talkers.most_common(3))
    print(f"{time.strftime('%H:%M:%S', time.localtime(sec))}  {pkts:4d} pkts/s  "
          f"{nbytes / 1024:7.1f} KB/s  {dict(protos)}  top: {top}")


def main():
    threading.Thread(target=capture, daemon=True).start()
    # the second we are currently counting
    window = int(time.time())
    pkts = nbytes = 0
    protos, talkers = Counter(), Counter()
    while True:
        try:
            rec = q.get(timeout=0.3)
        except queue.Empty:
            rec = None
        now = int(time.time())
        while now > window:                   # a second (or more) has finished
            report(window, pkts, nbytes, protos, talkers)
            pkts = nbytes = 0
            protos, talkers = Counter(), Counter()
            window += 1
        if rec:
            pkts += 1
            nbytes += rec["size"]
            protos[rec["proto"]] += 1
            talkers[rec["src"]] += rec["size"]


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped. packets dropped:", dropped)
