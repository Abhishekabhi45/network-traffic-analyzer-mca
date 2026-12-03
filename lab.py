import sys
from scapy.all import IP, TCP, send

# 192.0.2.1 is a reserved "documentation" address, so no real computer is ever probed.
TARGET = "192.0.2.1"
mode = sys.argv[1] if len(sys.argv) > 1 else ""

if mode == "scan":
    send([IP(dst=TARGET) / TCP(dport=p, flags="S") for p in range(1, 61)], verbose=0)
    print("sent 60 SYN packets to 60 different ports (a fake port scan)")
elif mode == "flood":
    send([IP(dst=TARGET) / TCP(dport=80, flags="S") for _ in range(400)], verbose=0)
    print("sent 400 SYN packets to one port (a fake SYN flood)")
else:
    print("usage:  python lab.py scan     or     python lab.py flood")
