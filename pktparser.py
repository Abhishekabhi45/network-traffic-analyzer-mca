import time
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR


def extract_sni(data):
    """Read the website name from a TLS ClientHello (it is sent unencrypted). None if not found."""
    try:
        if len(data) < 45 or data[0] != 0x16 or data[5] != 0x01:
            return None
        i = 9 + 2 + 32                                  # record header, handshake header, version, random
        i += 1 + data[i]                                # session id
        i += 2 + int.from_bytes(data[i:i + 2], "big")   # cipher suites
        i += 1 + data[i]                                # compression methods
        end = i + 2 + int.from_bytes(data[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(data)):
            ext = int.from_bytes(data[i:i + 2], "big")
            ln = int.from_bytes(data[i + 2:i + 4], "big")
            if ext == 0:                                # the server_name extension
                n = int.from_bytes(data[i + 7:i + 9], "big")
                return data[i + 9:i + 9 + n].decode("ascii", "ignore").lower() or None
            i += 4 + ln
    except (IndexError, ValueError):
        pass
    return None


def parse(pkt):
    rec = {"ts": time.time(), "size": len(pkt), "src": None, "dst": None, "proto": "OTHER",
           "sport": None, "dport": None, "flags": "", "mac": None, "dns_answers": None, "sni": None}
    if pkt.haslayer(Ether):
        rec["mac"] = pkt[Ether].src
    if pkt.haslayer(ARP):
        rec.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, proto="ARP")
        return rec
    if pkt.haslayer(IP):
        ip = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
    else:
        return None
    rec["src"], rec["dst"] = ip.src, ip.dst
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        rec.update(proto="TCP", sport=t.sport, dport=t.dport, flags=str(t.flags))
        if t.dport == 443:
            rec["sni"] = extract_sni(bytes(t.payload))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        rec.update(proto="UDP", sport=u.sport, dport=u.dport)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            d = pkt[DNS]
            if d.qr == 1 and d.ancount:                 # a DNS answer: which IP belongs to which name
                ips = [str(d.an[k].rdata) for k in range(d.ancount) if getattr(d.an[k], "type", 0) in (1, 28)]
                if ips:
                    rec["dns_answers"] = (pkt[DNSQR].qname.decode(errors="ignore").rstrip("."), ips)
    elif pkt.haslayer(ICMP):
        rec["proto"] = "ICMP"
    else:
        num = ip.proto if pkt.haslayer(IP) else ip.nh
        rec["proto"] = {"58": "ICMPv6", "2": "IGMP"}.get(str(num), "OTHER")
    return rec