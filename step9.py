import ipaddress
import queue
import threading
import time
from collections import Counter, defaultdict, deque
from flask import jsonify, render_template, request
import step7
import step8
from step7 import app, is_local

# ---- which domain names belong to which website (add your own lines here) ----
SITE_RULES = {
    "YouTube": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "ggpht.com"],
    "Netflix": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net"],
    "Instagram": ["instagram.com", "cdninstagram.com"],
    "Facebook": ["facebook.com", "fbcdn.net", "fb.com"],
    "WhatsApp": ["whatsapp.com", "whatsapp.net"],
    "Google": ["google.com", "gstatic.com", "googleapis.com", "gvt1.com"],
    "Microsoft": ["microsoft.com", "office.com", "live.com", "windowsupdate.com", "msftconnecttest.com"],
    "GitHub": ["github.com", "githubusercontent.com", "githubassets.com"],
    "Wikipedia": ["wikipedia.org", "wikimedia.org"],
    "Amazon": ["amazon.com", "amazonaws.com", "media-amazon.com"],
    "X (Twitter)": ["twitter.com", "x.com", "twimg.com"],
    "Spotify": ["spotify.com", "scdn.co"],
}
SUFFIX = {d: site for site, doms in SITE_RULES.items() for d in doms}
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu"}
UNKNOWN = "Unidentified"


def site_of(domain):
    """'rr2---sn-x.googlevideo.com' -> 'YouTube'. Unknown domains fall back to their main domain."""
    parts = domain.lower().rstrip(".").split(".")
    for i in range(len(parts) - 1):
        hit = SUFFIX.get(".".join(parts[i:]))
        if hit:
            return hit
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def is_remote(ip):
    """True for ordinary public internet addresses (not your network, not multicast)."""
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


slock = threading.Lock()
ip_domain = {}                                          # remote IP -> (domain name, time), learned from DNS and TLS
site_series = defaultdict(lambda: deque(maxlen=300))    # website -> [(second, downloaded, uploaded)]
site_tot = defaultdict(lambda: [0, 0])                  # website -> [downloaded, uploaded]
site_dev = defaultdict(Counter)                         # website -> bytes per local device
site_dom = defaultdict(Counter)                         # website -> bytes per domain name


def new_site_window():
    return {"bytes": Counter(), "dev": Counter(), "dom": Counter()}


def track_site(rec, sw):
    """Learn names from DNS answers and TLS, then credit this packet's bytes to a website."""
    src, dst, size = rec["src"], rec["dst"], rec["size"]
    now = rec.get("ts", time.time())
    if rec.get("dns_answers"):
        name, ips = rec["dns_answers"]
        for ip in ips:
            ip_domain[ip] = (name.lower().rstrip("."), now)
    if rec.get("sni"):
        ip_domain[dst] = (rec["sni"], now)
    if is_local(src) and is_remote(dst):
        local, remote, direction = src, dst, "up"
    elif is_local(dst) and is_remote(src):
        local, remote, direction = dst, src, "down"
    else:
        return
    dom = ip_domain.get(remote, (None,))[0]
    site = site_of(dom) if dom else UNKNOWN
    sw["bytes"][(site, direction)] += size
    sw["dev"][(site, local)] += size
    if dom:
        sw["dom"][(site, dom)] += size


def site_close(sec, sw):
    per = defaultdict(lambda: [0, 0])
    for (site, direction), n in sw["bytes"].items():
        per[site][0 if direction == "down" else 1] += n
    with slock:
        for site, (down, up) in per.items():
            if site in site_series or len(site_series) < 300:
                site_series[site].append((sec, down, up))
                site_tot[site][0] += down
                site_tot[site][1] += up
        for (site, dev), n in sw["dev"].items():
            site_dev[site][dev] += n
        for (site, dom), n in sw["dom"].items():
            site_dom[site][dom] += n
    if sec % 300 == 0:                                   # forget old name guesses after an hour
        for k in [k for k, v in ip_domain.items() if sec - v[1] > 3600]:
            del ip_domain[k]


def count_record(rec, w):
    """The same per-packet counting that step7 does, so the dashboard and alerts keep working."""
    size, src, dst = rec["size"], rec["src"], rec["dst"]
    w["pkts"] += 1
    w["bytes"] += size
    w["protos"][rec["proto"]] += 1
    if is_local(src):
        w["sent"][src] += size
        w["traffic"][src] += size
        if rec["mac"]:
            w["macs"][src] = rec["mac"]
    if is_local(dst):
        w["recv"][dst] += size
        w["traffic"][dst] += size
    if rec["proto"] == "TCP" and rec["flags"] == "S":
        w["syn_ports"][(src, dst)].add(rec["dport"])
        w["syn_count"][(src, dst)] += 1


def main():
    threading.Thread(target=step7.capture, daemon=True).start()
    window = int(time.time())
    w, sw = step7.new_window(), new_site_window()
    while True:
        try:
            rec = step7.q.get(timeout=0.3)
        except queue.Empty:
            rec = None
        now = int(time.time())
        while now > window:
            step7.report(window, w)
            site_close(window, sw)
            w, sw = step7.new_window(), new_site_window()
            window += 1
        if rec:
            count_record(rec, w)
            track_site(rec, sw)


@app.route("/api/sites")
def api_sites():
    now, out = int(time.time()), []
    with slock:
        for site, (down, up) in site_tot.items():
            rate = sum(d + u for ts, d, u in site_series[site] if ts > now - 6) / 5
            out.append({"site": site, "down": down, "up": up, "rate": rate, "devices": len(site_dev[site])})
    return jsonify(sorted(out, key=lambda x: -(x["down"] + x["up"]))[:15])


@app.route("/api/site")
def api_site():
    q, now, seconds = request.args.get("q", "").strip().lower(), int(time.time()), 120
    with slock:
        hits = [s for s in site_tot if q == s.lower()] or [s for s in site_tot if q in s.lower()] or \
               [s for s in site_tot if any(q in d for d in site_dom[s])]
        if not q or not hits:
            return jsonify(error="no traffic seen for that website yet"), 404
        site = max(hits, key=lambda s: sum(site_tot[s]))
        pts = {ts: (d, u) for ts, d, u in site_series[site]}
        stamps = list(range(now - seconds + 1, now + 1))
        return jsonify(site=site, down=site_tot[site][0], up=site_tot[site][1], labels=stamps,
                       series_down=[pts.get(t, (0, 0))[0] for t in stamps],
                       series_up=[pts.get(t, (0, 0))[1] for t in stamps],
                       devices=[{"ip": k, "bytes": v} for k, v in site_dev[site].most_common(6)],
                       domains=[{"domain": k, "bytes": v} for k, v in site_dom[site].most_common(8)])


def home():
    page = step8.home()                                  # dashboard + report links from Step 8
    return page.replace("</body>", render_template("sites_panel.html") + "\n</body>", 1)


app.view_functions["index"] = home

if __name__ == "__main__":
    threading.Thread(target=main, daemon=True).start()
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.")
    try:
        app.run(host="127.0.0.1", port=5000)
    except KeyboardInterrupt:
        pass
    print("\nstopped. packets dropped:", step7.dropped)