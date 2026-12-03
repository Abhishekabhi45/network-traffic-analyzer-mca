import time
from scapy.all import sniff, Ether, IP, IPv6, TCP, UDP, ICMP, ARP


def parse(pkt):
    rec = {"ts": time.time(), "size": len(pkt), "src": None, "dst": None,
           "proto": "OTHER", "sport": None, "dport": None, "flags": "", "mac": None}
    if pkt.haslayer(Ether):
        rec["mac"] = pkt[Ether].src
    if pkt.haslayer(ARP):                      # ARP has no IP layer
        rec.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, proto="ARP")
        return rec
    if pkt.haslayer(IP):
        ip = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
    else:
        return None                            # ignore non-IP frames
    rec["src"], rec["dst"] = ip.src, ip.dst
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        rec.update(proto="TCP", sport=t.sport,
                   dport=t.dport, flags=str(t.flags))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        rec.update(proto="UDP", sport=u.sport, dport=u.dport)
    elif pkt.haslayer(ICMP):
        rec["proto"] = "ICMP"
    return rec


def show(pkt):
    r = parse(pkt)
    if r:
        print(r)


sniff(prn=show, count=30, store=False)
