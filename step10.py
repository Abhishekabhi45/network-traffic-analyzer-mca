import ipaddress
import queue
import socket
import threading
import time
from collections import Counter
from flask import jsonify, render_template
import step7
import step9
from step7 import app, is_local


def is_remote(ip):
    """A real public internet address. (Python wrongly counts IPv6 multicast such as ff02::1 as public.)"""
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_global and not a.is_multicast


step9.is_remote = is_remote              # fixes Step 9 too

# ---------------------------------------------------------------------------
# Improvement 1: say what "Unidentified" traffic really is
#   - a reverse-DNS lookup (a "guess" from the server's own name) for the busiest unknown addresses
#   - a table of the biggest unknown addresses, so you can see what that traffic was
# ---------------------------------------------------------------------------
LOOKUP_AFTER = 50_000        # only look up addresses that moved at least 50 KB

ulock = threading.Lock()
unk = Counter()              # unknown remote IP -> bytes
ptr_cache = {}               # IP -> name found by reverse lookup ("" = none found)
pending = set()
ptr_q = queue.Queue()


def ptr_worker():
    """Looks up server names in the background (a lookup can take seconds, so it must not block capture)."""
    while True:
        ip = ptr_q.get()
        try:
            name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        except (OSError, UnicodeError):
            name = ""
        ptr_cache[ip] = name


def track_site(rec, sw):
    """Same as step9's version, plus the reverse-lookup fallback for unknown addresses."""
    src, dst, size = rec["src"], rec["dst"], rec["size"]
    now = rec.get("ts", time.time())
    if rec.get("dns_answers"):
        name, ips = rec["dns_answers"]
        for ip in ips:
            step9.ip_domain[ip] = (name.lower().rstrip("."), now)
    if rec.get("sni"):
        step9.ip_domain[dst] = (rec["sni"], now)
    if is_local(src) and step9.is_remote(dst):
        local, remote, direction = src, dst, "up"
    elif is_local(dst) and step9.is_remote(src):
        local, remote, direction = dst, src, "down"
    else:
        return
    dom = step9.ip_domain.get(remote, (None,))[0]
    if dom:
        site = step9.site_of(dom)
    else:
        with ulock:
            unk[remote] += size
            total = unk[remote]
        guess = ptr_cache.get(remote)
        if guess:
            site, dom = step9.site_of(guess) + " (guess)", guess + " (reverse lookup)"
        else:
            site = step9.UNKNOWN
            if total > LOOKUP_AFTER and remote not in ptr_cache and remote not in pending:
                pending.add(remote)
                ptr_q.put(remote)
    sw["bytes"][(site, direction)] += size
    sw["dev"][(site, local)] += size
    if dom:
        sw["dom"][(site, dom)] += size


step9.track_site = track_site            # step9's main loop now uses this version


@app.route("/api/unidentified")
def api_unidentified():
    with ulock:
        top = unk.most_common(8)
    return jsonify([{"ip": ip, "bytes": b, "name": ptr_cache.get(ip)} for ip, b in top])


# ---------------------------------------------------------------------------
# Improvement 2: a device that speaks IPv6 as well as IPv4 is ONE device, not a new one
# ---------------------------------------------------------------------------
original_fire = step7.detector.fire


def fire(now, kind, severity, host, message, action):
    if kind == "newdevice" and ":" in host:                    # an IPv6 address...
        mac = step7.devices.get(host, {}).get("mac")
        if mac and any(ip != host and ":" not in ip and d["mac"] == mac for ip, d in step7.devices.items()):
            return None                                        # ...whose MAC already belongs to a known IPv4 device
    return original_fire(now, kind, severity, host, message, action)


step7.detector.fire = fire


def home():
    page = step9.home()                                        # dashboard, report links and Websites panel
    return page.replace("</body>", render_template("unknown_panel.html") + "\n</body>", 1)


app.view_functions["index"] = home

if __name__ == "__main__":
    threading.Thread(target=ptr_worker, daemon=True).start()
    threading.Thread(target=step9.main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", step7.dropped)