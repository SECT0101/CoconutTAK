#!/usr/bin/env python3
# CoconutTAK - the Hak5 WiFi Coconut on TAK: a facility WiFi sensor. Runs on the computer the Coconut is plugged
# into (Linux / Raspberry Pi, Windows, macOS). Hears all 14 2.4 GHz channels at once through Hak5's wifi_coconut tool,
# or through a Kismet server that uses the Coconut, and reports to TAK: evil twins of your networks, deauth attacks,
# new access points and devices, watched devices, drone Remote ID, busy / quiet / jammed channels, Coconut unplugged.
# Listen only: nothing is ever transmitted. GeoChat, alerts, web console.
# Standard library only (Python 3.8+). Use only where you are authorized to monitor the airwaves.
import base64, binascii, calendar, collections, ctypes, ctypes.util, hashlib, hmac, json, math, os, random, re
import select, shutil, socket, ssl, struct, subprocess, sys, threading, time, traceback, uuid, zipfile, io
import urllib.request, urllib.error, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ctcrypto as ttcrypto
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from xml.sax.saxutils import escape as _xesc

VERSION = "1.0.0"
PRODUCT = "CoconutTAK"
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_ANDROID = IS_LINUX and (sys.platform == "android" or os.path.exists("/system/build.prop"))   # rooted phone, Termux
OS_NAME = "Windows" if IS_WIN else ("macOS" if IS_MAC else ("Android" if IS_ANDROID else "Linux"))
APP = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get("CT_BASE", os.path.join(APP, "data"))
CERTS = os.path.join(BASE, "certs")
LOGS = os.path.join(BASE, "logs")
QUEUE = os.path.join(BASE, "queue.jsonl")
BASELINES = os.path.join(BASE, "baselines")
SITES = os.path.join(BASE, "sites.txt")
STATEF = os.path.join(BASE, "state.json")
CFG_FILE = os.path.join(BASE, "coconuttak.cfg")
LOOT = os.path.join(BASE, "loot")
SUB = {"creationflags": 0x08000000} if IS_WIN else {}   # CREATE_NO_WINDOW: no console flashes on Windows


# ---- DNS: the Hub's C library (musl) can fail a lookup that asks for IPv4 and IPv6 at once
# ("[Errno -5] Name has no usable address") while an IPv4-only lookup works - that is why ping works.
# Fall back to IPv4 only, then IPv6 only, then the system's nslookup. Covers TAK, enrollment and urllib.
_getaddrinfo = socket.getaddrinfo
DNS_CACHE = {}


def _nslookup(host):
    try:
        out = subprocess.run(["nslookup", host], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=10, **SUB).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    ips, after_name = [], False
    for line in out.splitlines():
        if line.strip().lower().startswith("name:"):
            after_name = True
            continue
        m = re.search(r"Address(?:es)?(?:\s+\d+)?:\s*([0-9.]+)\s*$", line)
        if after_name and m:
            ips.append(m.group(1))
    return ips


def _gai(host, port, family=0, type=0, proto=0, flags=0):
    try:
        res = _getaddrinfo(host, port, family, type, proto, flags)
        if host:
            DNS_CACHE[host] = "system"
        return res
    except socket.gaierror as first:
        if not host or family not in (0, socket.AF_UNSPEC):
            raise
        for fam, how in ((socket.AF_INET, "IPv4 only"), (socket.AF_INET6, "IPv6 only")):
            try:
                res = _getaddrinfo(host, port, fam, type, proto, flags)
                DNS_CACHE[host] = how
                return res
            except socket.gaierror:
                pass
        ips = _nslookup(host)
        if ips:
            DNS_CACHE[host] = "nslookup %s" % ips[0]
            return _getaddrinfo(ips[0], port, socket.AF_INET, type, proto, flags | socket.AI_NUMERICHOST)
        DNS_CACHE[host] = "failed: %s" % first
        raise



# ----------------------------------------------------------------------------------------------
# settings (data/coconuttak.cfg, "KEY: value", one per line; edited in the web console)
# ----------------------------------------------------------------------------------------------
DEFAULTS = [
    ("# TAK Server", None),
    ("TAK_HOST", "takserver.example.com"),
    ("TAK_PROTO", "tls"),            # tls (8089, client cert) | tcp (8087/8088) | udp (send only)
    ("TAK_PORT", "8089"),
    ("TAK_VERIFY_HOST", "0"),        # 1 = check the server name against its certificate
    ("CLIENT_PASSWORD", "atakatak"), # client certificate (.p12) password - TAK default atakatak
    ("CA_PASSWORD", "atakatak"),     # truststore / CA (.p12) password - can differ from the client one
    ("API_PORT", "8443"),
    ("ENROLL_PORT", "8446"),
    ("CERT_WARN_DAYS", "30"),        # warn this many days before the client certificate expires
    ("# Identity", None),
    ("CALLSIGN", "COCO-14"),
    ("UID", ""),                     # blank = made once from this computer
    ("TEAM", "Cyan"),
    ("ROLE", "Team Member"),
    ("COT_TYPE", "a-f-G-E-S"),       # a-f-G-E-S sensor | a-f-G-I facility | a-f-G-U-C team member (team color) | custom
    ("SA_INTERVAL", "60"),           # seconds between position/status reports
    ("# Location", None),
    ("LOC_MODE", "auto"),            # primary source: auto | gps | atak | site | manual | ip (then the rest, in that order)
    ("GPS_SOURCE", "auto"),          # auto | windows (Windows location) | android (rooted phone) | gpsd | serial | off
    ("GPS_DEVICE", "auto"),          # serial GPS: auto | COM3 | /dev/ttyACM0 | /dev/cu.usbmodem1101
    ("GPS_BAUD", "9600"),
    ("GPS_MAX_AGE", "30"),           # seconds a GPS fix stays usable
    ("MY_ATAK", ""),                 # your ATAK callsign, for "anchor to my ATAK"
    ("ANCHOR_MAX_AGE", "1800"),      # seconds your ATAK position stays usable
    ("SITE", ""),
    ("MANUAL_LAT", ""),
    ("MANUAL_LON", ""),
    ("IPGEO", "1"),
    ("IPGEO_URL", "https://ipinfo.io/json"),
    ("# WiFi Coconut", None),
    ("SOURCE", "auto"),              # auto | direct (Hak5's wifi_coconut tool) | kismet (a Kismet server that uses the Coconut)
    ("COCONUT_TOOL", "auto"),        # path of wifi_coconut / wifi_coconut.exe; auto = next to CoconutTAK, then the PATH
    ("COCONUT_DEVICE", ""),          # blank = the first Coconut, or its number when several are plugged in
    ("COCONUT_PARTIAL", "0"),        # 1 = start even when not all 14 radios were found
    ("COCONUT_LEDS", "on"),          # on | invert (light only on traffic) | off (dark)
    ("COCONUT_STREAM", "auto"),      # how frames come from the tool: auto (Windows pipe, else stdout) | stdout | pipe | file
    ("KISMET_URL", "http://localhost:2501"),
    ("KISMET_USER", ""),
    ("KISMET_PASSWORD", ""),
    ("KISMET_APIKEY", ""),           # instead of user + password
    ("# WiFi watch", None),
    ("OWN_SSIDS", ""),               # comma list of your network names: anyone else broadcasting them is an evil twin
    ("OWN_BSSIDS", ""),              # comma list of your access points; blank = the ones heard with your names while learning
    ("AUTO_BASELINE", "1"),          # 1 = everything heard in the first BASELINE_LEARN seconds at a site is its baseline
    ("BASELINE_LEARN", "600"),
    ("NEW_AP", "1"),                 # new access point after learning
    ("NEW_CLIENT", "1"),             # new WiFi device after learning (random MACs of phones are never "new")
    ("CLIENT_MIN_FRAMES", "3"),      # frames before a new device counts
    ("MIN_SIGNAL", "-85"),           # dBm: weaker (farther) new access points and devices raise no alert
    ("DEAUTH_FLOOD", "30"),          # deauth / disassociation frames for one network in 10 seconds = an attack
    ("WATCH_REMOTEID", "1"),         # drone Remote ID (WiFi beacon and NAN) on the map
    ("CHANNEL_WATCH", "1"),          # channel suddenly busy, damaged frames (interference), a busy channel going quiet
    ("CHANNEL_BUSY", "5"),           # times the normal frame rate that counts as "suddenly busy"
    ("CHANNEL_BAD_PCT", "60"),       # percent damaged frames in a minute that counts as interference
    ("CHANNEL_QUIET", "300"),        # seconds a normally busy channel may be silent
    ("MISSING_AFTER", "1800"),       # seconds a watched device can be silent before "gone"
    ("UPLINK_WATCH", "1"),           # TAK link lost for longer than UPLINK_GRACE
    ("UPLINK_GRACE", "120"),
    ("# Packet captures (.pcap files in data/loot/captures, open them in Wireshark)", None),
    ("CAPTURE_SECONDS", "60"),       # length of a capture from the web console, chat or an alert
    ("CAPTURE_PREROLL", "10"),       # seconds heard just before the capture started that are included
    ("CAPTURE_MAX_MB", "100"),       # one capture stops at this size
    ("CAPTURE_KEEP_MB", "500"),      # the oldest captures are deleted to keep the folder under this size
    ("CAPTURE_ON_CRITICAL", "0"),    # 1 = start a capture when a critical alert is raised
    ("# Alerts", None),
    ("ALERTS_ON", "evil_twin,deauth,new_ap,new_client,watch,drone,channel,coconut,uplink,cert"),  # alert types that are raised
    ("ALERT_MARKER", "1"),           # 1 = alert markers on the map for the types in MARKER_KINDS
    ("MARKER_KINDS", "watch,test"),  # alert types that get a map marker (drones always get their own); e.g. add evil_twin,deauth
    ("MARKER_MIN_LEVEL", "warning"), # info | warning | critical - lowest level that gets a map marker
    ("ALERT_CHAT", "1"),             # alert line to All Chat Rooms
    ("CHAT_MIN_LEVEL", "info"),      # lowest level that goes to chat
    ("QUIET_HOURS", ""),             # e.g. 22-06: no chat lines then (still logged + marked)
    ("QUIET_CRITICAL", "1"),         # 1 = critical alerts still go out in quiet hours
    ("ALERT_TO", ""),                # blank = everyone, or a callsign for a direct chat instead
    ("ALERT_STALE_HOURS", "12"),
    ("# Privacy", None),
    ("ID_SSID", "show"),             # network names in TAK chat, markers and survey: show | partial | hide
    ("ID_MAC", "show"),              # MAC addresses in TAK chat, markers and survey: show | partial | hide
    ("# Map", None),
    ("MAP_SOURCE", "usgs_topo"),     # usgs_topo | usgs_imagery | usgs_hybrid | osm (osm: live only, never bulk-saved)
    ("TILE_CACHE_MB", "500"),        # map tile cache limit
    ("TILE_MAX_DOWNLOAD", "20000"),  # most tiles one "Save this area" may fetch
    ("# Console", None),
    ("CHAT_COMMANDS", "1"),          # answer "status", "where", "alerts", "channels", "capture", "help" sent to this callsign
    ("CHAT_COMMANDS_FROM", ""),      # blank = anyone on the server, or a comma list of callsigns
    ("WEB", "1"),
    ("WEB_PORT", "8484"),
    ("WEB_BIND", "0.0.0.0"),         # every interface, so it is reachable by hostname or IP
    ("WEB_TLS", "0"),
    ("WEB_PASS_HASH", ""),
]
CFG = {}
CFG_LOCK = threading.Lock()

CFG = {}
CFG_LOCK = threading.Lock()


def cfg_load():
    vals = {k: v for k, v in DEFAULTS if v is not None}
    if os.path.exists(CFG_FILE):
        for line in open(CFG_FILE, encoding="utf-8", errors="replace"):
            if ":" in line and not line.lstrip().startswith("#"):
                k, v = line.split(":", 1)
                vals[k.strip()] = v.strip()
    with CFG_LOCK:
        CFG.clear()
        CFG.update(vals)
    cfg_write()


def cfg_write():
    out = ["# CoconutTAK settings - KEY: value. Changed in the web console or in this file (stop CoconutTAK first)."]
    known = set()
    with CFG_LOCK:
        for k, v in DEFAULTS:
            if v is None:
                out.append("")
                out.append(k)
            else:
                out.append("%s: %s" % (k, CFG.get(k, v)))
                known.add(k)
        extra = [k for k in CFG if k not in known]
        if extra:
            out.append("")
            out.append("# Other")
            out += ["%s: %s" % (k, CFG[k]) for k in extra]
    tmp = "%s.%d.%d.tmp" % (CFG_FILE, os.getpid(), threading.get_ident())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(out) + "\n")
    os.replace(tmp, CFG_FILE)


def cfg(k, default=""):
    with CFG_LOCK:
        return CFG.get(k, default)


def cfgi(k, default=0):
    try:
        return int(float(cfg(k, default)))
    except (TypeError, ValueError):
        return default


def cfgb(k):
    return cfg(k, "0").strip().lower() in ("1", "yes", "true", "on")


def cfg_set(changes):
    with CFG_LOCK:
        for k, v in changes.items():
            CFG[k] = str(v).replace("\n", " ").strip()
    cfg_write()




def cfgf(k, default=0.0):
    try:
        return float(cfg(k, str(default)))
    except (TypeError, ValueError):
        return default
LOGQ = []
LOG_LOCK = threading.Lock()


def log(msg, level="info"):
    line = "%s [%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), level, msg)
    with LOG_LOCK:
        LOGQ.append(line)
        del LOGQ[:-400]
        try:
            with open(os.path.join(LOGS, "coconuttak.log"), "a") as fh:
                fh.write(line + "\n")
            p = os.path.join(LOGS, "coconuttak.log")
            if os.path.getsize(p) > 512 * 1024:
                os.replace(p, p + ".1")
        except OSError:
            pass
    print(line, flush=True)
def sh_quote(s):
    if re.match(r"^[A-Za-z0-9_./:@,+=-]+$", s):
        return s
    return "'" + s.replace("'", "'\\''") + "'"


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, **SUB)
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def have(prog):
    return shutil.which(prog) is not None


def notify(level, msg):
    """No device notifications on a computer: important lines go to the console window and the log."""
    log(msg, {"error": "error", "warning": "warning"}.get(level, "info"))


# ----------------------------------------------------------------------------------------------
# shared state
# ----------------------------------------------------------------------------------------------
S = {
    "started": time.time(),
    "tak": {"state": "starting", "since": time.time(), "error": "", "tx": 0, "rx": 0, "last_rx": 0},
    "pos": {"lat": None, "lon": None, "ce": 9999999, "hae": 0, "src": "none", "time": 0},
    "gps": {"source": "", "device": "", "fix": False, "sats": 0, "time": 0, "lat": None, "lon": None, "error": ""},
    "contacts": {},       # uid -> {callsign, lat, lon, type, team, time, how}
    "chat": [],           # {time, dir, from, to, room, text, id}
    "alerts": [],         # {id, time, kind, level, title, detail}
    "radio": {"state": "starting", "source": "", "tool": "", "error": "", "frames": 0, "bad": 0, "last": 0, "rate": 0, "since": time.time()},
    "channels": {},       # channel -> {frames, bad, last, rate (per minute), normal, sig, aps}
    "aps": {},            # bssid -> {ssid, ch, enc, sig, first, last, frames, known, hidden}
    "clients": {},        # mac -> {bssid, probes, sig, first, last, frames, random, known}
    "drones": {},         # Remote ID key -> {lat, lon, alt, ua_type, operator_id, ...}
    "net": {},            # baseline state, missing watched devices
    "capture": {"running": False, "files": []},
    "status": {},
    "unread": 0,          # chat messages in since the Chat tab was last open
}
SL = threading.RLock()


def save_state():
    try:
        with SL:
            keep = {"pos": S["pos"], "alerts": S["alerts"][-200:], "chat": S["chat"][-300:], "unread": S["unread"],
                    "missing": S["net"].get("missing", {})}
        tmp = "%s.%d.%d.tmp" % (STATEF, os.getpid(), threading.get_ident())
        with open(tmp, "w") as fh:
            json.dump(keep, fh)
        os.replace(tmp, STATEF)
    except Exception as e:
        log("state save failed: %s" % e, "warning")


def load_state():
    try:
        d = json.load(open(STATEF))
        with SL:
            if d.get("pos", {}).get("lat") is not None:
                S["pos"] = d["pos"]
                S["pos"]["src"] = "last known"
            S["alerts"] = d.get("alerts", [])
            S["chat"] = d.get("chat", [])
            S["unread"] = int(d.get("unread", 0))
            S["net"]["missing"] = d.get("missing", {}) or {}
    except Exception:
        pass


def idm(mac):
    """A MAC address as it may go out to TAK (ID_MAC = show | partial | hide). Local files keep the full one."""
    mode = cfg("ID_MAC", "show").lower()
    if not mac or mode == "show":
        return mac
    if mode == "partial":
        return mac[:8] + ":xx:xx:xx"
    return "(MAC hidden)"


def my_uid():
    u = cfg("UID")
    if not u:
        node = uuid.getnode()
        u = "CoconutTAK-%s" % ("%012x" % node)[-8:]
        cfg_set({"UID": u})
    return u


def sa_event():
    p = S["pos"]
    uid = my_uid()
    remarks = status_text()
    interval = max(10, cfgi("SA_INTERVAL", 30))
    return (ev_open(uid, cfg("COT_TYPE", "a-f-G-E-S"), interval * 3 + 30, "m-g" if p["src"] == "gps" else "h-e")
            + point_xml(p["lat"], p["lon"], p["ce"], p.get("hae", 0))
            + "<detail>"
            + '<contact callsign="%s" endpoint="*:-1:stcp"/>' % x(cfg("CALLSIGN"))
            + '<__group name="%s" role="%s"/>' % (x(team_name(cfg("TEAM"))), x(cfg("ROLE")))
            + '<takv device="Hak5 WiFi Coconut" platform="%s" os="%s" version="%s"/>' % (PRODUCT, x(OS_NAME), VERSION)
            + '<precisionlocation geopointsrc="%s" altsrc="%s"/>' % (("GPS", "GPS") if p["src"] == "gps" else ("USER", "???"))
            + '<uid Droid="%s"/>' % x(cfg("CALLSIGN"))
            + "<remarks>%s</remarks>" % x(remarks)
            + "</detail></event>")

def x(v):
    return _xesc(str(v), {'"': "&quot;"})


def iso(t=None):
    t = time.time() if t is None else t
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)



def point_xml(lat, lon, ce=9999999, hae=0):
    if lat is None:
        lat, lon, ce = 0.0, 0.0, 9999999
    return '<point lat="%.7f" lon="%.7f" hae="%s" ce="%s" le="9999999"/>' % (lat, lon, hae or 0, int(ce))


def ev_open(uid, ctype, stale_s, how="h-e", t=None):
    t = time.time() if t is None else t
    return '<event version="2.0" uid="%s" type="%s" how="%s" time="%s" start="%s" stale="%s">' % (
        x(uid), x(ctype), how, iso(t), iso(t), iso(t + stale_s))



def chat_event(text, to_cs=None, to_uid=None):
    uid = my_uid()
    cs = cfg("CALLSIGN")
    mid = str(uuid.uuid4())
    if to_uid:
        room, rid = to_cs, to_uid
    else:
        room, rid = "All Chat Rooms", "All Chat Rooms"
    p = S["pos"]
    dest = '<marti><dest callsign="%s"/></marti>' % x(to_cs) if to_uid else ""
    return (ev_open("GeoChat.%s.%s.%s" % (uid, rid, mid), "b-t-f", 86400, "h-g-i-g-o")
            + point_xml(p["lat"], p["lon"], p["ce"])
            + "<detail>"
            + '<__chat parent="RootContactGroup" groupOwner="false" messageId="%s" chatroom="%s" id="%s" senderCallsign="%s">'
            % (mid, x(room), x(rid), x(cs))
            + '<chatgrp uid0="%s" uid1="%s" id="%s"/></__chat>' % (x(uid), x(rid), x(rid))
            + '<link uid="%s" type="%s" relation="p-p"/>' % (x(uid), x(cfg("COT_TYPE")))
            + '<remarks source="BAO.F.ATAK.%s" to="%s" time="%s">%s</remarks>' % (x(uid), x(rid), iso(), x(text))
            + dest + "</detail></event>"), mid, room


def marker_event(uid, ctype, title, remarks, lat, lon, ce, stale_s):
    return (ev_open(uid, ctype, stale_s, "h-e") + point_xml(lat, lon, ce)
            + "<detail>"
            + '<contact callsign="%s"/>' % x(title)
            + '<link uid="%s" production_time="%s" type="%s" parent_callsign="%s" relation="p-p"/>'
            % (x(my_uid()), iso(), x(cfg("COT_TYPE")), x(cfg("CALLSIGN")))
            + '<archive/><usericon iconsetpath="COT_MAPPING_2525B/%s/%s"/>' % (ctype[:3], ctype)
            + "<remarks>%s</remarks></detail></event>" % x(remarks))


ATTR_RE = re.compile(r'([A-Za-z_:][-\w:.]*)\s*=\s*"([^"]*)"|([A-Za-z_:][-\w:.]*)\s*=\s*\'([^\']*)\'')


def attrs(tag):
    out = {}
    for m in ATTR_RE.finditer(tag):
        if m.group(1):
            out[m.group(1)] = xml_unesc(m.group(2))
        else:
            out[m.group(3)] = xml_unesc(m.group(4))
    return out


def xml_unesc(v):
    return (v.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
            .replace("&#10;", "\n").replace("&amp;", "&"))


def tag(ev, name):
    m = re.search(r"<%s\b([^>]*?)/?>" % re.escape(name), ev)
    return attrs(m.group(1)) if m else None


def parse_time(s):
    try:
        base, _, frac = s.rstrip("Z").partition(".")
        return calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S")) + float("0." + (re.sub(r"\D", "", frac) or "0"))
    except Exception:
        return time.time()
def write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def b64_cert(v):
    """Server/file value -> clean base64 DER of one certificate (strips PEM headers, whitespace, escapes)."""
    v = re.sub(r"-----[A-Z0-9 ]+-----", "", str(v)).replace("\\n", "").replace("\\r", "")
    v = re.sub(r"[^A-Za-z0-9+/=]", "", v)
    der = base64.b64decode(v + "=" * (-len(v) % 4))
    if not der or der[0] != 0x30:
        raise ValueError("not a certificate")
    return base64.b64encode(der).decode()


def cert_pem(v):
    b = b64_cert(v)
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(b[i:i + 64] for i in range(0, len(b), 64))


def pem_summary(path):
    """What is in a PEM file, without showing it: e.g. 'CERTIFICATE x1, RSA PRIVATE KEY x1'."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return "missing"
    kinds = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----", text)
    if not kinds:
        return "no PEM blocks (%d bytes)" % len(text)
    out = []
    for k in sorted(set(kinds)):
        out.append("%s x%d" % (k, kinds.count(k)))
    if text.count("-----BEGIN") != text.count("-----END"):
        out.append("UNBALANCED begin/end")
    return ", ".join(out)


def save_cert_files(client=None, ca=None, why=""):
    """Check new client / CA PEM text loads in TLS before using it; keep the old files in certs/backup/."""
    tmp = {}
    try:
        for kind, text in (("client", client), ("ca", ca)):
            if text is None:
                continue
            t = os.path.join(CERTS, ".new-%s.pem" % kind)
            write_secret(t, text)
            tmp[kind] = t
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if "client" in tmp:
            try:
                ctx.load_cert_chain(tmp["client"])
            except (ssl.SSLError, OSError) as e:
                raise RuntimeError("the new client certificate does not load (%s; %s) - your old certificates are unchanged"
                                   % (e, pem_summary(tmp["client"])))
        if "ca" in tmp:
            try:
                ctx.load_verify_locations(tmp["ca"])
            except (ssl.SSLError, OSError) as e:
                raise RuntimeError("the new truststore does not load (%s; %s) - your old certificates are unchanged"
                                   % (e, pem_summary(tmp["ca"])))
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for kind, t in tmp.items():
            cur = os.path.join(CERTS, kind + ".pem")
            if os.path.exists(cur):
                bdir = os.path.join(CERTS, "backup", stamp)
                os.makedirs(bdir, exist_ok=True)
                os.replace(cur, os.path.join(bdir, kind + ".pem"))
            os.replace(t, cur)
        if tmp:
            log("certificates updated (%s)%s" % (", ".join(sorted(tmp)), (" - " + why) if why else ""))
            threading.Thread(target=cert_check, daemon=True).start()
    finally:
        for t in tmp.values():
            if os.path.exists(t):
                os.unlink(t)


def restore_certs():
    bdir = os.path.join(CERTS, "backup")
    snaps = sorted(os.listdir(bdir)) if os.path.isdir(bdir) else []
    if not snaps:
        raise RuntimeError("no earlier certificates saved")
    last = os.path.join(bdir, snaps[-1])
    for kind in ("client", "ca"):
        f = os.path.join(last, kind + ".pem")
        if os.path.exists(f):
            os.replace(f, os.path.join(CERTS, kind + ".pem"))
    shutil.rmtree(last, ignore_errors=True)
    TAK.reconnect()
    return "restored the certificates from %s" % snaps[-1]


def p12_to_pem(p12, out, passwords, nokeys=False):
    """Convert a .p12 to PEM with the built-in reader (no openssl needed); openssl is only a fallback.
    passwords: one password or a list to try in order. Client: out gets leaf cert + key (+ CA certs go
    to ca.pem if there is none). CA: out gets every certificate."""
    if isinstance(passwords, str):
        passwords = [passwords]
    tried, errors = [], []
    data = open(p12, "rb").read()
    for pw in passwords:
        if pw is None or pw in tried:
            continue
        tried.append(pw)
        try:
            key, certs = ttcrypto.read_p12(data, pw)
        except ValueError as e:
            errors.append(str(e))
            if "wrong password" in str(e) or "padding" in str(e):
                continue
            break                                  # unsupported format: try openssl below
        kind_out = "ca" if os.path.basename(out).startswith("ca") else "client"
        if nokeys:
            if not certs:
                raise RuntimeError("%s has no certificates" % os.path.basename(p12))
            save_cert_files(**{kind_out: "".join(certs)}, why=os.path.basename(p12))
            return pw
        if not key:
            raise RuntimeError("%s has no private key - is it the truststore instead of the client cert?" % os.path.basename(p12))
        leaf, rest = ttcrypto.split_chain(key, certs)
        if not leaf:
            raise RuntimeError("%s: no certificate matches its private key" % os.path.basename(p12))
        ca = os.path.join(os.path.dirname(out), "ca.pem")
        save_cert_files(client=leaf + key, ca=("".join(rest) if rest and not os.path.exists(ca) else None),
                        why=os.path.basename(p12))
        return pw
    if have("openssl") and errors and not any("wrong password" in e for e in errors):
        for pw in tried:
            for legacy in (["-legacy"], []):
                p = subprocess.run(["openssl", "pkcs12"] + legacy + ["-in", p12, "-out", out, "-passin", "pass:" + pw]
                                   + (["-nokeys"] if nokeys else ["-nodes"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                if p.returncode == 0 and os.path.getsize(out) > 0:
                    os.chmod(out, 0o600)
                    return pw
    if any("wrong password" in e or "padding" in e for e in errors):
        raise RuntimeError("wrong password for %s - type its password in Setup (client and truststore passwords are separate)"
                           % os.path.basename(p12))
    raise RuntimeError("could not read %s: %s" % (os.path.basename(p12), "; ".join(errors) or "unknown format"))


def pref(xmltext, key):
    m = re.search(r'<entry[^>]*key="%s"[^>]*>([^<]*)</entry>' % re.escape(key), xmltext)
    return xml_unesc(m.group(1).strip()) if m else ""


def import_package(path, client_pw=None, ca_pw=None):
    """ATAK connection data package -> server settings + certs/client.pem + certs/ca.pem."""
    z = zipfile.ZipFile(path)
    names = z.namelist()
    prefs = [n for n in names if n.lower().endswith(".pref")]
    if not prefs:
        raise RuntimeError("no .pref file in %s - is it an ATAK connection package?" % os.path.basename(path))
    text = "\n".join(z.read(n).decode("utf-8", "replace") for n in prefs)
    conn = pref(text, "connectString0")
    parts = conn.split(":")
    if len(parts) < 2:
        raise RuntimeError("no TAK Server (connectString0) in the package")
    changes = {"TAK_HOST": parts[0], "TAK_PORT": parts[1],
               "TAK_PROTO": {"ssl": "tls", "tcp": "tcp", "udp": "udp"}.get((parts[2] if len(parts) > 2 else "ssl").lower(), "tls")}
    by_base = {os.path.basename(n): n for n in names if n.lower().endswith(".p12")}
    for kind, key, pwkey in (("client", "certificateLocation", "clientPassword"), ("ca", "caLocation", "caPassword")):
        base = os.path.basename(pref(text, key))
        src = by_base.get(base)
        if not src:
            continue
        tmp = os.path.join(CERTS, ".%s.p12" % kind)
        with open(tmp, "wb") as fh:
            fh.write(z.read(src))
        try:
            typed = client_pw if kind == "client" else ca_pw
            setting = "CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"
            used = p12_to_pem(tmp, os.path.join(CERTS, kind + ".pem"),
                              [typed, pref(text, pwkey), cfg(setting), "atakatak"], nokeys=(kind == "ca"))
            changes[setting] = used
        finally:
            os.unlink(tmp)
    cfg_set(changes)
    log("imported connection package %s -> %s:%s (%s)" % (os.path.basename(path), changes["TAK_HOST"],
                                                         changes["TAK_PORT"], changes["TAK_PROTO"]))
    done = os.path.join(CERTS, "imported")
    os.makedirs(done, exist_ok=True)
    os.replace(path, os.path.join(done, os.path.basename(path)))
    return changes


def cert_kind(name):
    return "ca" if re.search(r"trust|(^|[^a-z])ca([^a-z]|$)|root", name, re.I) else "client"


def scan_certs():
    """Pick up a connection package or .p12 files dropped in certs/."""
    try:
        for n in sorted(os.listdir(CERTS)):
            p = os.path.join(CERTS, n)
            if n.lower().endswith(".zip"):
                try:
                    import_package(p)
                    notify("info", "Imported TAK connection package %s" % n)
                    TAK.reconnect()
                except Exception as e:
                    log("package %s: %s" % (n, e), "error")
                    notify("error", "Connection package %s: %s" % (n, e))
                    os.replace(p, p + ".failed")
            elif n.lower().endswith(".p12"):
                kind = cert_kind(n)
                try:
                    p12_to_pem(p, os.path.join(CERTS, kind + ".pem"),
                               [cfg("CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"), "atakatak"], nokeys=(kind == "ca"))
                    os.makedirs(os.path.join(CERTS, "imported"), exist_ok=True)
                    os.replace(p, os.path.join(CERTS, "imported", n))
                    log("converted %s -> %s.pem" % (n, kind))
                    TAK.reconnect()
                except Exception as e:
                    log(str(e), "error")
                    os.replace(p, p + ".failed")
    except FileNotFoundError:
        pass


def enroll(user, password):
    """TAK Server certificate enrollment (port 8446). Key and CSR are made in Python - no openssl needed."""
    if not user or not password:
        raise RuntimeError("enter your TAK Server username and password")
    host, port = cfg("TAK_HOST"), cfgi("ENROLL_PORT", 8446)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def call(path, body=None, ctype="text/plain"):
        req = urllib.request.Request("https://%s:%d%s" % (host, port, path), data=body,
                                     headers={"Authorization": auth, "Content-Type": ctype, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise RuntimeError("the TAK Server rejected that username or password")
            raise RuntimeError("enrollment %s failed: HTTP %d" % (path.split("?")[0], e.code))
        except (urllib.error.URLError, OSError) as e:
            raise RuntimeError("cannot reach %s:%d for enrollment: %s" % (host, port, getattr(e, "reason", e)))

    conf = call("/Marti/api/tls/config")
    names = dict(re.findall(r'<nameEntry[^>]*name="([^"]+)"[^>]*value="([^"]*)"', conf))
    subject = [(k, v) for k, v in names.items() if k.upper() != "CN"] + [("CN", user)]
    log("enrollment: making a 2048-bit key")
    key = ttcrypto.rsa_generate(2048)
    csr = ttcrypto.pem("CERTIFICATE REQUEST", ttcrypto.csr_der(key, subject))
    body = "".join(l for l in csr.splitlines(True) if "CERTIFICATE REQUEST" not in l)
    raw = call("/Marti/api/tls/signClient/v2?clientUid=%s&version=%s" % (my_uid(), VERSION), body.encode())
    try:
        resp = json.loads(raw)
    except ValueError:   # some servers answer in XML
        resp = {m[0]: m[1] for m in re.findall(r"<(signedCert|ca\d*)>\s*([^<]+?)\s*</\1>", raw)}
        if "ca" in resp:
            resp["ca0"] = resp.pop("ca")
    log("enrollment reply fields: %s" % ", ".join("%s(%d)" % (k, len(str(v))) for k, v in sorted(resp.items())))
    if "signedCert" not in resp:
        raise RuntimeError("the TAK Server did not return a certificate (fields: %s)" % ", ".join(sorted(resp)))
    try:
        client_text = cert_pem(resp["signedCert"]) + ttcrypto.rsa_key_pem(key)
    except ValueError as e:
        raise RuntimeError("the certificate the TAK Server sent could not be read (%s) - your old certificates are unchanged" % e)
    cas = []
    for k, v in sorted(resp.items()):
        if re.match(r"^ca\d*$", k):
            try:
                cas.append(cert_pem(v))
            except ValueError:
                log("enrollment: skipped %s (not a certificate)" % k, "warning")
    save_cert_files(client=client_text, ca=("".join(cas) if cas else None), why="enrollment")
    cfg_set({"TAK_PROTO": "tls"})
    log("enrolled with %s:%d" % (host, port))
    TAK.reconnect()

class TakLink:
    def __init__(self):
        self.sock = None
        self.lock = threading.Lock()
        self.kick = threading.Event()
        self.down_since = time.time()
        self.alerted_down = False
        self.recent_down = {}          # uid -> time, events we repeated onto the mesh (loop guard)

    def connected(self):
        return self.sock is not None

    def reconnect(self):
        with self.lock:
            self._close()
        self.kick.set()

    def _close(self):
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)     # wakes a read blocked in another thread (close alone does not)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def set_state(self, st, err=""):
        with SL:
            if (S["tak"]["state"] == "connected") != (st == "connected"):
                S["tak"]["since"] = time.time()
            S["tak"]["state"] = st
            S["tak"]["error"] = err

    def open(self):
        host, port, proto = cfg("TAK_HOST"), cfgi("TAK_PORT", 8089), cfg("TAK_PROTO", "tls").lower()
        if not host or host.endswith("example.com"):
            raise RuntimeError("set TAK_HOST (Settings, or drop a connection package in certs/)")
        if proto == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((host, port))
            return s
        raw = socket.create_connection((host, port), timeout=15)
        if proto != "tls":
            raw.settimeout(None)
            return raw
        client = os.path.join(CERTS, "client.pem")
        ca = os.path.join(CERTS, "ca.pem")
        if not os.path.exists(client):
            raw.close()
            raise RuntimeError("no client certificate - drop an ATAK connection package (.zip) in %s, or enroll" % CERTS)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        keyf = os.path.join(CERTS, "client.key")
        ctx.load_cert_chain(client, keyf if os.path.exists(keyf) else None)
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.check_hostname = cfgb("TAK_VERIFY_HOST")
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            log("no ca.pem - the server certificate is not checked", "warning")
        s = ctx.wrap_socket(raw, server_hostname=host)
        s.settimeout(None)
        return s

    def send(self, xml, queue=False):
        data = xml.encode("utf-8")
        with self.lock:
            if self.sock:
                try:
                    self.sock.sendall(data)
                    with SL:
                        S["tak"]["tx"] += 1
                    return True
                except OSError as e:
                    log("TAK send failed: %s" % e, "warning")
                    self._close()
                    self.kick.set()
        if queue:
            with open(QUEUE, "a") as fh:
                fh.write(json.dumps({"t": time.time(), "xml": xml}) + "\n")
        return False

    def flush_queue(self):
        if not os.path.exists(QUEUE):
            return
        lines = open(QUEUE).read().splitlines()
        os.unlink(QUEUE)
        sent = 0
        for i, l in enumerate(lines):
            try:
                xml = json.loads(l)["xml"]
            except Exception:
                continue
            if not self.send(xml):
                with open(QUEUE, "a") as fh:
                    fh.write("\n".join(lines[i:]) + "\n")
                break
            sent += 1
        if sent:
            log("sent %d queued message(s)" % sent)

    def run(self):
        backoff = 5
        while True:
            self.kick.clear()
            try:
                self.set_state("connecting")
                s = self.open()
                with self.lock:
                    self.sock = s
                self.set_state("connected")
                log("TAK connected to %s:%s (%s)" % (cfg("TAK_HOST"), cfg("TAK_PORT"), cfg("TAK_PROTO")))
                if self.alerted_down:
                    raise_alert("uplink", "info", "TAK link restored",
                                "Back on the TAK Server after %s." % dur(time.time() - self.down_since), marker=False)
                self.alerted_down = False
                backoff = 5
                self.send(sa_event())
                self.flush_queue()
                if cfg("TAK_PROTO") == "udp":
                    while not self.kick.wait(30):
                        pass
                else:
                    self.read_loop(s)
            except Exception as e:
                err = str(e) or e.__class__.__name__
                self.set_state("down", err)
                if S["tak"]["error"] != getattr(self, "_last_err", None):
                    log("TAK: %s" % err, "warning")
                self._last_err = err
            with self.lock:
                self._close()
            if S["tak"]["state"] == "connected":
                self.set_state("down", "disconnected")
            self.kick.wait(backoff)
            backoff = min(backoff * 2, 60)

    def read_loop(self, s):
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except OSError as e:
                raise RuntimeError("read: %s" % e)
            if not chunk:
                raise RuntimeError("server closed the connection")
            buf += chunk
            if len(buf) > 2 * 1024 * 1024:
                buf = buf[-65536:]
            while b"</event>" in buf:
                ev, buf = buf.split(b"</event>", 1)
                start = ev.find(b"<event")
                if start < 0:
                    continue
                handle_event((ev[start:] + b"</event>").decode("utf-8", "replace"), source="server")

    def watchdog(self):
        """Raise an alert when the TAK link has been down longer than UPLINK_GRACE."""
        while True:
            time.sleep(10)
            if not cfgb("UPLINK_WATCH") or self.connected() or self.alerted_down:
                continue
            if S["tak"]["state"] in ("down", "connecting") and time.time() - S["tak"]["since"] > cfgi("UPLINK_GRACE", 120):
                if S["tak"]["error"].startswith("set TAK_HOST") or "certificate" in S["tak"]["error"]:
                    continue
                self.alerted_down = True
                self.down_since = S["tak"]["since"]
                raise_alert("uplink", "warning", "TAK link down",
                            "No TAK Server for %s: %s" % (dur(time.time() - S["tak"]["since"]), S["tak"]["error"]),
                            marker=False)


TAK = TakLink()
def handle_event(ev, source="server"):
    uid = (re.search(r'<event[^>]*\suid="([^"]*)"', ev) or [None, ""])[1]
    ctype = (re.search(r'<event[^>]*\stype="([^"]*)"', ev) or [None, ""])[1]
    if not uid or uid == my_uid():
        return
    with SL:
        S["tak"]["rx"] += 1
        S["tak"]["last_rx"] = time.time()
    if ctype.startswith("b-t-f"):
        chat_in(ev, ctype)
        return
    if ctype.startswith("t-x"):
        return
    pt = tag(ev, "point") or {}
    contact = tag(ev, "contact") or {}
    if not contact.get("callsign"):
        return
    try:
        lat, lon = float(pt.get("lat", 0)), float(pt.get("lon", 0))
    except ValueError:
        return
    grp = tag(ev, "__group") or {}
    stale = (re.search(r'<event[^>]*\sstale="([^"]*)"', ev) or [None, ""])[1]
    with SL:
        S["contacts"][uid] = {"callsign": contact["callsign"], "lat": lat, "lon": lon,
                              "ce": float(pt.get("ce", 9999999) or 9999999), "type": ctype, "team": grp.get("name", ""),
                              "role": grp.get("role", ""), "time": time.time(), "stale": parse_time(stale) if stale else 0,
                              "source": source, "endpoint": contact.get("endpoint", "")}
        if len(S["contacts"]) > 2000:
            for k in sorted(S["contacts"], key=lambda k: S["contacts"][k]["time"])[:200]:
                del S["contacts"][k]

def chat_in(ev, ctype):
    if ctype != "b-t-f":
        return
    c = tag(ev, "__chat") or {}
    m = re.search(r"<remarks[^>]*>(.*?)</remarks>", ev, re.S)
    text = xml_unesc(m.group(1)) if m else ""
    sender_uid = ((tag(ev, "link") or {}).get("uid")) or ""
    mid = c.get("messageId", "")
    with SL:
        if mid and any(cc.get("id") == mid for cc in S["chat"][-200:]):
            return
        to_me = c.get("id") == my_uid() or c.get("chatroom") == cfg("CALLSIGN")
        S["chat"].append({"time": time.time(), "dir": "in", "from": c.get("senderCallsign", "?"), "from_uid": sender_uid,
                          "room": "Direct" if to_me else c.get("chatroom", ""), "text": text, "id": mid})
        del S["chat"][:-300]
        S["unread"] += 1
    log("chat from %s: %s" % (c.get("senderCallsign", "?"), text[:120]))
    if to_me and cfgb("CHAT_COMMANDS"):
        chat_command(text.strip(), c.get("senderCallsign", ""), sender_uid)
    save_state()


def dm_targets():
    """callsign -> uid for everyone CoconutTAK can direct-message: friendly TAK contacts, chat clients (they send
    an endpoint), mesh nodes, and anyone who has messaged it (CloudTAK users, sensors) even when their
    position is stale. Same as BunnyTAK and SquirrelTAK."""
    out = {}
    with SL:
        for m in S["chat"]:
            if m.get("dir") == "in" and m.get("from_uid") and m.get("from"):
                out[m["from"]] = m["from_uid"]
        for u, c in S["contacts"].items():
            if c["type"].startswith("a-f-") or c.get("endpoint") or c.get("team") or c.get("source") == "mesh":
                out[c["callsign"]] = u
    out.pop(cfg("CALLSIGN"), None)
    return out


def chat_delete(mid=None, t=None):
    """One chat line, by its TAK message id, or by its time when it has none (same as BunnyTAK)."""
    with SL:
        n = len(S["chat"])
        if mid:
            S["chat"] = [m for m in S["chat"] if m.get("id") != mid]
        elif t is not None:
            S["chat"] = [m for m in S["chat"] if abs(float(m.get("time", 0)) - float(t)) > 0.001]
        gone = n - len(S["chat"])
    if not gone:
        raise RuntimeError("message not found")
    save_state()
    return "message deleted"


def chat_send(text, to_cs=None):
    to_uid = None
    if to_cs:
        to_uid = dm_targets().get(to_cs)
        if not to_uid:
            raise RuntimeError("no TAK contact called %s" % to_cs)
    xml, mid, room = chat_event(text, to_cs, to_uid)
    ok = TAK.send(xml, queue=True)
    with SL:
        S["chat"].append({"time": time.time(), "dir": "out", "from": cfg("CALLSIGN"), "room": room, "text": text,
                          "id": mid, "sent": ok})
        del S["chat"][:-300]
    save_state()
    return ok


def chat_command(text, cs, uid):
    allow = [a.strip() for a in cfg("CHAT_COMMANDS_FROM").split(",") if a.strip()]
    if allow and cs not in allow:
        return
    cmd = text.lower().split()[0] if text else ""
    if cmd == "status":
        reply = status_text()
    elif cmd == "where":
        p = S["pos"]
        if p["lat"] is None:
            reply = "%s location unknown (no GPS, ATAK, site or manual position yet)" % cfg("CALLSIGN")
        else:
            reply = "%s at %s (%s, +/- %s m)" % (cfg("CALLSIGN"), fmt_ll(p["lat"], p["lon"]), p["src"],
                                                 int(p["ce"]) if p["ce"] < 9999999 else "?")
    elif cmd in ("channels", "radios"):
        reply = channels_text()
    elif cmd == "capture":
        arg = text.split()[1] if len(text.split()) > 1 else ""
        try:
            reply = REC.stop() if arg.lower() == "stop" else REC.start(int(arg) if arg.isdigit() else None, "chat from %s" % cs)
        except RuntimeError as e:
            reply = "No capture: %s" % e
    elif cmd == "alerts":
        with SL:
            al = S["alerts"][-5:]
        reply = "; ".join("%s %s" % (time.strftime("%H:%M", time.localtime(a["time"])), a["title"]) for a in al) or "No alerts."
    elif cmd == "help":
        reply = "CoconutTAK commands: status, where, alerts, channels, capture [seconds|stop], help"
    else:
        return
    try:
        chat_send(reply, cs)
    except RuntimeError:
        pass


# ----------------------------------------------------------------------------------------------
# alerts
# ----------------------------------------------------------------------------------------------
ALERT_TYPES = {"warning": "a-u-G", "critical": "a-h-G", "info": "a-n-G"}
LEVELS = {"info": 0, "warning": 1, "critical": 2}
ALERT_KINDS = [("evil_twin", "Evil twin of your network"), ("deauth", "Deauth attack"), ("new_ap", "New access point"),
               ("new_client", "New WiFi device"), ("watch", "Watched device here / gone"), ("drone", "Drone Remote ID"),
               ("channel", "Channel busy / quiet / interference"), ("coconut", "Coconut unplugged / back"),
               ("uplink", "TAK link down / restored"), ("cert", "Certificate expiring")]



def channels_text():
    with SL:
        ch = {k: dict(v) for k, v in S["channels"].items()}
        r = dict(S["radio"])
    if r.get("state") != "listening":
        return "Coconut not listening: %s" % (r.get("error") or r.get("state"))
    now = time.time()
    parts = []
    for c in range(1, 15):
        v = ch.get(c)
        if not v:
            parts.append("%d:-" % c)
        else:
            parts.append("%d:%d/min%s" % (c, v.get("rate", 0), "" if now - v["last"] < 60 else " (quiet)"))
    return "Channels " + ", ".join(parts)
def in_quiet_hours(now=None):
    q = cfg("QUIET_HOURS").replace(" ", "")
    m = re.match(r"^(\d{1,2})(?::(\d\d))?-(\d{1,2})(?::(\d\d))?$", q)
    if not m:
        return False
    t = time.localtime(now or time.time())
    cur = t.tm_hour * 60 + t.tm_min
    start = int(m.group(1)) * 60 + int(m.group(2) or 0)
    end = int(m.group(3)) * 60 + int(m.group(4) or 0)
    return start <= cur < end if start < end else (cur >= start or cur < end)


def raise_alert(kind, level, title, detail, marker=True, key=None):
    """level: info | warning | critical. Goes to TAK (marker + chat), the console window and the web console -
    filtered by ALERTS_ON, MARKER_MIN_LEVEL, CHAT_MIN_LEVEL and QUIET_HOURS."""
    now = time.time()
    if kind != "test" and kind not in [k.strip() for k in cfg("ALERTS_ON").split(",")]:
        log("alert type %s is off: %s - %s" % (kind, title, detail), "debug")
        return
    with SL:
        if key and any(a.get("key") == key and now - a["time"] < 3600 for a in S["alerts"]):
            return
        aid = "%s-%d-%04d" % (kind, int(now), random.randint(0, 9999))
        a = {"id": aid, "key": key, "time": now, "kind": kind, "level": level, "title": title, "detail": detail}
        S["alerts"].append(a)
        del S["alerts"][:-200]
    rank = LEVELS.get(level, 0)
    quiet = in_quiet_hours(now) and not (level == "critical" and cfgb("QUIET_CRITICAL"))
    log("ALERT [%s] %s - %s%s" % (level, title, detail, " (quiet hours)" if quiet else ""), "warning" if level != "info" else "info")
    if level == "critical" and cfgb("CAPTURE_ON_CRITICAL") and S["radio"].get("state") == "listening":
        try:
            REC.start(None, "critical alert: %s" % title)
        except Exception as e:
            log("capture on critical alert: %s" % e, "warning")
    line = "[%s] %s %s - %s" % (cfg("CALLSIGN"), {"critical": "CRITICAL", "warning": "WARNING"}.get(level, "INFO"),
                                title, detail)
    p = S["pos"]
    if marker and cfgb("ALERT_MARKER") and kind in [k.strip() for k in cfg("MARKER_KINDS").split(",")] and p["lat"] is not None and rank >= LEVELS.get(cfg("MARKER_MIN_LEVEL"), 1):
        ang = random.uniform(0, 2 * math.pi)
        dlat = 15 * math.cos(ang) / 111111.0
        dlon = 15 * math.sin(ang) / (111111.0 * max(0.1, math.cos(math.radians(p["lat"]))))
        rem = "%s\n%s\nFrom %s (%s) at %s. Position is the computer's, offset a few meters." % (
            title, detail, cfg("CALLSIGN"), PRODUCT, time.strftime("%Y-%m-%d %H:%M:%S %Z"))
        TAK.send(marker_event("%s.alert.%s" % (my_uid(), aid), ALERT_TYPES.get(level, "a-u-G"),
                              "%s %s" % (cfg("CALLSIGN"), title), rem, p["lat"] + dlat, p["lon"] + dlon,
                              max(15, p["ce"]), cfgi("ALERT_STALE_HOURS", 12) * 3600), queue=True)
    if cfgb("ALERT_CHAT") and not quiet and rank >= LEVELS.get(cfg("CHAT_MIN_LEVEL"), 0):
        to = cfg("ALERT_TO").strip() or None
        try:
            chat_send(line, to)
        except RuntimeError:
            chat_send(line, None)
    save_state()

DEVICES_FILE = os.path.join(BASE, "devices.json")
DEV_LOCK = threading.Lock()


def devices():
    with DEV_LOCK:
        try:
            return json.load(open(DEVICES_FILE))
        except (OSError, ValueError):
            return {}


def set_device(mac, name=None, watch=None):
    mac = mac.lower()
    if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
        raise RuntimeError("bad MAC address")
    with DEV_LOCK:
        try:
            d = json.load(open(DEVICES_FILE))
        except (OSError, ValueError):
            d = {}
        e = d.get(mac, {})
        if name is not None:
            e["name"] = name.strip()[:40]
        if watch is not None:
            e["watch"] = bool(watch)
        if e.get("name") or e.get("watch"):
            d[mac] = e
        else:
            d.pop(mac, None)
        tmp = "%s.%d.%d.tmp" % (DEVICES_FILE, os.getpid(), threading.get_ident())
        json.dump(d, open(tmp, "w"), indent=1)
        os.replace(tmp, DEVICES_FILE)
    return e


def dev_label(mac, ip=""):
    n = devices().get((mac or "").lower(), {}).get("name")
    return "%s (%s)" % (n, ip or mac) if n else (ip or mac)



def cert_info():
    path = os.path.join(CERTS, "client.pem")
    if not os.path.exists(path):
        return {}
    try:
        d = ssl._ssl._test_decode_cert(path)
        exp = ssl.cert_time_to_seconds(d["notAfter"])
        subj = ", ".join("%s=%s" % kv for rdn in d.get("subject", ()) for kv in rdn)
        return {"subject": subj, "expires": exp, "days": int((exp - time.time()) // 86400),
                "issuer": ", ".join("%s=%s" % kv for rdn in d.get("issuer", ()) for kv in rdn)}
    except Exception as e:
        return {"error": str(e)}


def cert_check():
    c = cert_info()
    with SL:
        S["cert"] = c
    if "days" not in c:
        return
    day = time.strftime("%Y-%m-%d")
    if c["days"] < 0:
        raise_alert("cert", "critical", "Client certificate expired",
                    "Expired %s - CoconutTAK cannot connect until it is renewed (Setup > Enroll)" %
                    time.strftime("%Y-%m-%d", time.localtime(c["expires"])), marker=False, key="certexp:" + day)
    elif c["days"] <= cfgi("CERT_WARN_DAYS", 30):
        raise_alert("cert", "warning", "Client certificate expires in %d days" % c["days"],
                    "Expires %s - renew it (Setup > Enroll, or a new certificate)" %
                    time.strftime("%Y-%m-%d", time.localtime(c["expires"])), marker=False, key="certwarn:" + day)

def dur(s):
    s = int(max(0, s))
    if s < 90:
        return "%ds" % s
    if s < 5400:
        return "%dm" % (s // 60)
    if s < 172800:
        return "%dh%02dm" % (s // 3600, (s % 3600) // 60)
    return "%dd%02dh" % (s // 86400, (s % 86400) // 3600)


def fmt_ll(lat, lon):
    return "unknown" if lat is None else "%.5f, %.5f" % (lat, lon)



def sites():
    out = []
    for line in (open(SITES).read().splitlines() if os.path.exists(SITES) else []):
        p = line.split("|")
        if len(p) >= 3:
            try:
                out.append({"name": p[0], "lat": float(p[1]), "lon": float(p[2])})
            except ValueError:
                pass
    return out


def save_site(name, lat, lon):
    rows = [s for s in sites() if s["name"] != name] + [{"name": name, "lat": lat, "lon": lon}]
    with open(SITES, "w") as fh:
        fh.write("".join("%s|%.7f|%.7f\n" % (s["name"].replace("|", "/"), s["lat"], s["lon"]) for s in rows))


IPGEO = {"t": 0, "lat": None, "lon": None}


def ipgeo():
    if time.time() - IPGEO["t"] < 3600:
        return IPGEO
    IPGEO["t"] = time.time()
    try:
        with urllib.request.urlopen(cfg("IPGEO_URL"), timeout=10) as r:
            d = json.loads(r.read().decode())
        if "loc" in d:
            IPGEO["lat"], IPGEO["lon"] = [float(v) for v in d["loc"].split(",")]
        elif "lat" in d:
            IPGEO["lat"], IPGEO["lon"] = float(d["lat"]), float(d.get("lon", d.get("lng")))
        with SL:
            S["status"]["public_ip"] = d.get("ip") or d.get("query", "")
            S["status"]["isp"] = d.get("org") or d.get("isp", "")
    except Exception as e:
        log("IP geolocation failed: %s" % e, "debug")
    return IPGEO

# ----------------------------------------------------------------------------------------------
# this computer: PowerShell (Windows), admin check
# ----------------------------------------------------------------------------------------------
def ps(script, timeout=30):
    """Run a PowerShell snippet (Windows) -> (returncode, output)."""
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **SUB)
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()
    except Exception as e:
        return 1, str(e)


def is_admin():
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def rd(p):
    try:
        return open(p).read().strip()
    except OSError:
        return ""


def norm_mac(m):
    m = re.sub(r"[^0-9a-fA-F]", "", m or "").lower()
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


# ----------------------------------------------------------------------------------------------
# the WiFi Coconut: 14 receive-only 2.4 GHz radios, one per channel. Two ways in:
#   direct  Hak5's wifi_coconut tool (userspace driver, Linux / Windows / macOS) writes a pcap stream to stdout
#   kismet  a Kismet server that already uses the Coconut: its live pcapng stream (REST /pcap/all_packets.pcapng)
# Both give 802.11 frames with a radiotap header (channel, signal). CoconutTAK only listens - nothing is sent.
# ----------------------------------------------------------------------------------------------
TOOL_NAMES = ["wifi_coconut.exe"] if IS_WIN else ["wifi_coconut"]
COCONUT_SETTLE = 5     # seconds to let a replugged Coconut bring up all 14 radios before the capture starts
COCONUT_STALL = 45     # seconds with no frame on any channel before the tool is restarted


def find_tool():
    """-> path of Hak5's wifi_coconut tool, or ''."""
    want = cfg("COCONUT_TOOL", "auto").strip().strip('"')
    if want and want.lower() != "auto":
        return want if os.path.isfile(want) else (shutil.which(want) or "")
    for d in (APP, os.path.join(APP, "coconut"), os.path.join(APP, "wifi_coconut"), BASE):
        for n in TOOL_NAMES:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    if IS_WIN:      # the Hak5 download unzips into a folder of its own: look one level down
        for d in (APP, os.path.join(os.path.expanduser("~"), "Downloads")):
            try:
                for sub in sorted(os.listdir(d)):
                    p = os.path.join(d, sub, "wifi_coconut.exe")
                    if os.path.isfile(p):
                        return p
            except OSError:
                pass
    for n in TOOL_NAMES:
        p = shutil.which(n)
        if p:
            return p
    return ""


def tool_args(tool):
    a = [tool, "--no-display", "--wait"]
    if cfg("COCONUT_DEVICE").strip().isdigit():
        a.append("--coconut-device=%s" % cfg("COCONUT_DEVICE").strip())
    if cfgb("COCONUT_PARTIAL"):
        a.append("--enable-partial")
    leds = cfg("COCONUT_LEDS", "on").lower()
    if leds == "off":
        a.append("--disable-leds")
    elif leds == "invert":
        a.append("--invert-leds")
    return a


def list_coconuts():
    """wifi_coconut --list-coconuts -> (ok, text)."""
    tool = find_tool()
    if not tool:
        return False, "Hak5's wifi_coconut tool was not found (COCONUT_TOOL in Settings)"
    try:
        p = subprocess.run([tool, "--list-coconuts"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40, **SUB)
        out = p.stdout.decode("utf-8", "replace").strip()
        return p.returncode == 0, out or "(no output)"
    except Exception as e:
        return False, str(e)


class PcapReader:
    """Reads classic pcap or pcapng from a byte stream -> (time, linktype, data) records."""

    def __init__(self, fh):
        self.fh = fh
        self.kind = None
        self.end = "<"
        self.links = []          # pcapng interfaces: linktype per interface id
        self.link = 127

    def _read(self, n):
        b = b""
        while len(b) < n:
            c = self.fh.read(n - len(b))
            if not c:
                raise EOFError("stream ended")
            b += c
        return b

    def start(self):
        head = self._read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            self.kind = "pcapng"
            self._shb(head)
        else:
            m = struct.unpack("<I", head)[0]
            if m in (0xA1B2C3D4, 0xA1B23C4D):
                self.end = "<"
            elif m in (0xD4C3B2A1, 0x4D3CB2A1):
                self.end = ">"
            else:
                raise RuntimeError("not a pcap stream (got %r)" % head)
            self.nano = m in (0xA1B23C4D, 0x4D3CB2A1)
            rest = self._read(20)
            self.link = struct.unpack(self.end + "I", rest[16:20])[0]
            self.kind = "pcap"

    def _shb(self, head):
        ln_raw = self._read(4)
        bom = self._read(4)
        self.end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        ln = struct.unpack(self.end + "I", ln_raw)[0]
        self._read(ln - 12)
        self.links = []

    def next(self):
        if self.kind == "pcap":
            h = self._read(16)
            sec, usec, incl, _orig = struct.unpack(self.end + "IIII", h)
            if incl > 262144:
                raise RuntimeError("broken pcap stream (record of %d bytes)" % incl)
            data = self._read(incl)
            return sec + usec / (1e9 if self.nano else 1e6), self.link, data
        while True:
            bt = self._read(4)
            if bt == b"\x0a\x0d\x0d\x0a":
                self._shb(bt)
                continue
            btype = struct.unpack(self.end + "I", bt)[0]
            ln = struct.unpack(self.end + "I", self._read(4))[0]
            if ln < 12 or ln > 1 << 20:
                raise RuntimeError("broken pcapng stream")
            body = self._read(ln - 12)
            self._read(4)
            if btype == 1:                                     # interface description
                self.links.append(struct.unpack(self.end + "H", body[0:2])[0])
            elif btype == 6:                                   # enhanced packet
                ifid, th, tl, cap = struct.unpack(self.end + "IIII", body[0:16])
                link = self.links[ifid] if ifid < len(self.links) else 127
                ts = ((th << 32) | tl) / 1e6
                return ts, link, body[20:20 + cap]
            elif btype == 3:                                   # simple packet
                cap = struct.unpack(self.end + "I", body[0:4])[0]
                return time.time(), self.links[0] if self.links else 127, body[4:4 + cap]


RT_FIELDS = [(8, 8), (1, 1), (1, 1), (4, 2), (2, 1), (1, 1)]   # tsft, flags, rate, channel, fhss, dbm signal


def radiotap(pkt):
    """-> (802.11 frame, channel, signal dBm or None, bad FCS, fcs present)"""
    if len(pkt) < 8:
        return b"", 0, None, False, False
    ln = struct.unpack("<H", pkt[2:4])[0]
    present = struct.unpack("<I", pkt[4:8])[0]
    off = 8
    p = present
    while p & 0x80000000 and off + 4 <= len(pkt):
        p = struct.unpack("<I", pkt[off:off + 4])[0]
        off += 4
    chan, sig, flags = 0, None, 0
    try:
        for bit, (size, align) in enumerate(RT_FIELDS):
            if not present & (1 << bit):
                continue
            off = (off + align - 1) // align * align
            if bit == 1:
                flags = pkt[off]
            elif bit == 3:
                freq = struct.unpack("<H", pkt[off:off + 2])[0]
                chan = freq_chan(freq)
            elif bit == 5:
                sig = struct.unpack("<b", pkt[off:off + 1])[0]
            off += size
    except (struct.error, IndexError):
        pass
    frame = pkt[ln:]
    if flags & 0x10 and len(frame) >= 4:                       # frame includes the FCS: drop it
        frame = frame[:-4]
    return frame, chan, sig, bool(flags & 0x40), bool(flags & 0x10)


def freq_chan(f):
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f <= 5900:
        return (f - 5000) // 5
    return 0


def to_radiotap(link, data):
    """Every frame as radiotap + 802.11 (so captures are one link type) -> bytes or None."""
    if link == 127:
        return data
    if link == 105:
        return struct.pack("<BBHI", 0, 0, 8, 0) + data
    return None


class Rotate(Exception):
    """The live capture file (COCONUT_STREAM = file) is big: restart the tool on a fresh file."""


class FollowFile:
    """Reads the tool's growing pcap file (COCONUT_STREAM = file), like tail -f."""

    def __init__(self, path, proc):
        self.path, self.proc, self.fh, self.pos = path, proc, None, 0
        self.limit = 256 * 1048576

    def read(self, n):
        while True:
            if self.fh is None:
                try:
                    self.fh = open(self.path, "rb")
                except OSError:
                    if self.proc.poll() is not None:
                        return b""
                    time.sleep(0.2)
                    continue
            b = self.fh.read(n)
            if b:
                self.pos += len(b)
                if self.pos > self.limit:
                    raise Rotate()
                return b
            if self.proc.poll() is not None:
                return b""
            time.sleep(0.05)

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None


class WinPipe:
    """A Windows named pipe the tool writes its pcap into (COCONUT_STREAM = pipe). The tool's stdout is a text
    stream on Windows, which would change the bytes, so the pcap goes through a pipe it opens as a binary file."""

    def __init__(self, name):
        self.name = name
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.CreateNamedPipeW.restype = ctypes.c_void_p
        self.k.CreateNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                                            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        self.k.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.k.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        self.k.CloseHandle.argtypes = [ctypes.c_void_p]
        self.k.CreateFileW.restype = ctypes.c_void_p
        self.k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                       ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        # PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, one instance, 1 MB buffer
        self.h = self.k.CreateNamedPipeW(name, 0x1, 0x8, 1, 0, 1 << 20, 0, None)
        if not self.h or self.h == ctypes.c_void_p(-1).value:
            raise RuntimeError("cannot create the pipe for wifi_coconut (error %d) - set COCONUT_STREAM to file" % ctypes.get_last_error())
        self.connected = False
        self.done = False

    def watch(self, proc):
        """If the tool ends before it opened the pipe, open it ourselves so the waiting read returns."""
        def w():
            proc.wait()
            if not self.connected and not self.done:
                h = self.k.CreateFileW(self.name, 0x40000000, 0, None, 3, 0, None)
                if h and h != ctypes.c_void_p(-1).value:
                    self.k.CloseHandle(h)
        threading.Thread(target=w, daemon=True).start()

    def read(self, n):
        if self.done:
            return b""
        if not self.connected:
            if not self.k.ConnectNamedPipe(self.h, None) and ctypes.get_last_error() != 535:   # ERROR_PIPE_CONNECTED
                self.done = True
                return b""
            self.connected = True
        buf = ctypes.create_string_buffer(min(n, 1 << 20))
        got = ctypes.c_uint32(0)
        if not self.k.ReadFile(self.h, buf, len(buf), ctypes.byref(got), None) or not got.value:
            self.done = True                               # ERROR_BROKEN_PIPE: the tool stopped
            return b""
        return buf.raw[:got.value]

    def close(self):
        self.done = True
        h, self.h = self.h, None
        if h:
            self.k.CloseHandle(h)


class Radio:
    """Keeps one source running: starts it, reads frames, restarts it when it stops."""

    def __init__(self):
        self.kick = threading.Event()
        self.proc = None
        self.http = None
        self.mode = ""
        self.stream = None

    def want_mode(self):
        m = cfg("SOURCE", "auto").lower()
        if m in ("direct", "kismet"):
            return m
        if os.environ.get("CT_TEST_PCAP"):
            return "file"
        return "direct" if find_tool() or IS_WIN else ("kismet" if self._kismet_up() else "direct")

    def _kismet_up(self):
        try:
            u = urllib.parse.urlparse(cfg("KISMET_URL", "http://localhost:2501"))
            socket.create_connection((u.hostname or "localhost", u.port or 2501), timeout=2).close()
            return True
        except OSError:
            return False

    def status(self, **kw):
        with SL:
            S["radio"].update(kw)

    def run(self):
        fails = 0
        while True:
            if os.environ.get("CT_TEST_PCAP"):
                mode = "file"
            else:
                mode = self.want_mode()
            self.mode = mode
            self.kick.clear()
            t0 = time.time()
            try:
                if mode == "file":
                    self.run_file(os.environ["CT_TEST_PCAP"])
                elif mode == "kismet":
                    self.run_kismet()
                else:
                    self.run_direct()
                err = ""
            except Rotate:
                self.close()
                log("live capture file rotated")
                continue
            except Exception as e:
                err = str(e)
            finally:
                self.close()
            if getattr(self, "stopping", False):
                return                      # CoconutTAK is closing (Ctrl+C): not an unplug, no alert
            was = S["radio"].get("state")
            planned, self.planned = getattr(self, "planned", False), False
            self.status(state="stopped", error=err)
            if planned:
                log("restarting the WiFi Coconut source (settings changed)")
                fails = 0
                continue
            WIFI.source_lost(mode, err, was == "listening")
            if time.time() - t0 > 60:
                fails = 0
            fails += 1
            if err:
                log("WiFi Coconut (%s): %s" % (mode, err), "warning" if fails < 3 else "error")
            self.kick.wait(min(15 if mode == "direct" else 60, 3 * fails))

    def close(self):
        p, self.proc = self.proc, None
        if p:
            self.kill(p)
        st, self.stream = getattr(self, "stream", None), None
        if st is not None and hasattr(st, "close"):
            try:
                st.close()
            except Exception:
                pass
        h, self.http = self.http, None
        if h:
            try:
                h.close()
            except Exception:
                pass

    def kill(self, p):
        """Stop a wifi_coconut tool and make sure it is gone: one left behind keeps the Coconut's radios and the
        next start cannot open them."""
        if p.poll() is not None:
            return
        try:
            p.terminate()
            p.wait(5)
            return
        except Exception:
            pass
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True, timeout=15, **SUB)
            else:
                p.kill()
            p.wait(10)
        except Exception:
            log("the old wifi_coconut (process %d) does not stop: unplug the Coconut and plug it back in, "
                "or restart CoconutTAK" % p.pid, "error")

    def restart(self):
        """Restart on purpose (settings changed): no 'stopped listening' alert."""
        self.planned = bool(self.proc or self.http or getattr(self, "stream", None))
        self.kick.set()   # before close(): the loop clears it when it starts the new run
        self.close()

    # ---- the three sources
    def run_direct(self):
        tool = find_tool()
        if not tool:
            raise RuntimeError("Hak5's wifi_coconut tool was not found. Put it next to coconuttak.py or set COCONUT_TOOL "
                               "(Windows: the win64 tools from downloads.hak5.org/coconut; Linux: build hak5-wifi-coconut).")
        if not IS_WIN and not is_admin():
            raise RuntimeError("the Coconut needs root for USB access - start CoconutTAK with sudo (coconuttak.sh does)")
        self.why = ""
        if not self.wait_present(tool):
            return
        how = cfg("COCONUT_STREAM", "auto").lower()
        if how not in ("stdout", "pipe", "file"):
            how = "pipe" if IS_WIN else "stdout"
        if how == "pipe" and not IS_WIN:
            how = "stdout"
        target, stream = "-", None
        if how == "pipe":
            self.runs = getattr(self, "runs", 0) + 1     # a new pipe name for every start
            stream = WinPipe(r"\\.\pipe\coconuttak-%d-%d" % (os.getpid(), self.runs))
            target = stream.name
        elif how == "file":
            os.makedirs(os.path.join(BASE, "run"), exist_ok=True)
            target = os.path.join(BASE, "run", "coconut-live.pcap")
            try:
                os.remove(target)
            except OSError:
                pass
        args = tool_args(tool) + ["--pcap=%s" % target]
        self.status(source="direct", tool=tool, state="starting", error="", since=time.time(), stream=how)
        log("starting %s" % " ".join('"%s"' % a if " " in a else a for a in args))
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE if how == "stdout" else subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, bufsize=0, **SUB)
        if how == "pipe":
            stream.watch(self.proc)
        elif how == "file":
            stream = FollowFile(target, self.proc)
        else:
            stream = self.proc.stdout
        self.stream = stream
        errs = collections.deque(maxlen=20)

        def drain(fh):
            for line in iter(fh.readline, b""):
                t = line.decode("utf-8", "replace").strip()
                if not t:
                    continue
                m = re.search(r"Opened coconut-(\d+) radio (\d+)", t)
                if m:
                    with SL:
                        S["radio"]["radios"] = max(S["radio"].get("radios", 0), int(m.group(2)))
                        S["radio"]["coconut"] = "coconut-%s" % m.group(1)
                    continue
                errs.append(t)
                log("wifi_coconut: %s" % t, "debug")
                if "Waiting for a Wi-Fi Coconut" in t or "No Wi-Fi Coconut" in t:
                    self.status(state="waiting", error="plug in the WiFi Coconut (data port)" if "Waiting" in t else t)
        threading.Thread(target=drain, args=(self.proc.stderr,), daemon=True).start()
        threading.Thread(target=self.watchdog, args=(self.proc,), daemon=True).start()
        try:
            self.read(PcapReader(stream), "Hak5 wifi_coconut")
        except Rotate:
            raise
        finally:
            if how != "stdout":
                stream.close()
        rc = self.proc.poll() if self.proc else None
        tail = " / ".join(list(errs)[-3:])
        if self.why:
            raise RuntimeError(self.why)
        raise RuntimeError("wifi_coconut stopped%s%s" % (" (exit %s)" % rc if rc is not None else "", ": " + tail if tail else ""))

    def wait_present(self, tool):
        """Start the capture only once the whole Coconut is there. Each check is a fresh short
        `wifi_coconut --list-coconuts`: a tool left waiting (--wait) across an unplug can keep an old view of the
        USB radios and fail on the replugged ones (seen on Windows), while a fresh start opens them fine.
        -> True to start the capture, False when CoconutTAK is restarting the source."""
        first, told, checks = None, False, 0
        want = cfg("COCONUT_DEVICE").strip()
        while not self.kick.is_set():
            checks += 1
            try:
                r = subprocess.run([tool, "--list-coconuts"], stdin=subprocess.DEVNULL, capture_output=True,
                                   timeout=10, **SUB)
                out = (r.stdout + r.stderr).decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
                return True                        # no answer: let wifi_coconut --wait handle it
            except OSError as e:
                raise RuntimeError("cannot run %s: %s" % (tool, e))
            found = re.findall(r"coconut-(\d+)", out)
            if found and (not want.isdigit() or want in found):
                if checks == 1:
                    return True                    # already plugged in: start now
                if first is None:
                    first = time.time()
                    log("WiFi Coconut found again: starting in %d s, once all its radios are ready" % COCONUT_SETTLE)
                    self.status(state="waiting", error="the Coconut is starting up")
                if time.time() - first >= COCONUT_SETTLE:
                    return True
            elif found or re.search(r"No Wi-Fi Coconut radios|could not find a Wi-Fi Coconut", out):
                first = None
                if not told:
                    told = True
                    log("waiting for the WiFi Coconut (data port)")
                self.status(state="waiting", error="plug in the WiFi Coconut (data port)" if not found else
                            "Coconut %s not found (COCONUT_DEVICE)" % want)
            else:
                return True                        # an answer we do not know: let wifi_coconut --wait handle it
            self.kick.wait(2)
        return False

    def watchdog(self, p):
        """Restart the tool when it is running but the Coconut went silent (no frames on any channel), or when
        it never got going: covers a tool that hangs after an unplug instead of stopping."""
        while self.proc is p and p.poll() is None:
            time.sleep(5)
            r = S["radio"]
            now = time.time()
            if r.get("state") == "listening" and now - max(r.get("last", 0), r.get("started", 0)) > COCONUT_STALL:
                self.why = "no frames from the WiFi Coconut for %d s - restarted wifi_coconut" % COCONUT_STALL
            elif r.get("state") == "starting" and now - r.get("since", now) > 90:
                self.why = "wifi_coconut did not start in 90 s - restarted it"
            else:
                continue
            log(self.why, "warning")
            self.kill(p)
            return

    def run_kismet(self):
        base = cfg("KISMET_URL", "http://localhost:2501").rstrip("/")
        url = base + "/pcap/all_packets.pcapng"
        hdr = {"User-Agent": "CoconutTAK/%s" % VERSION}
        if cfg("KISMET_APIKEY"):
            hdr["Cookie"] = "KISMET=%s" % cfg("KISMET_APIKEY")
        elif cfg("KISMET_USER"):
            tok = base64.b64encode(("%s:%s" % (cfg("KISMET_USER"), cfg("KISMET_PASSWORD"))).encode()).decode()
            hdr["Authorization"] = "Basic " + tok
        self.status(source="kismet", tool=base, state="starting", error="", since=time.time())
        try:
            self.http = urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=30)
        except urllib.error.HTTPError as e:
            raise RuntimeError("Kismet refused the packet stream: HTTP %d%s" % (
                e.code, " - set KISMET_USER / KISMET_PASSWORD or KISMET_APIKEY" if e.code in (401, 403) else ""))
        except (urllib.error.URLError, OSError) as e:
            raise RuntimeError("cannot reach Kismet at %s: %s" % (base, getattr(e, "reason", e)))
        self.read(PcapReader(self.http), "Kismet " + base)
        raise RuntimeError("the Kismet packet stream ended")

    def run_file(self, path):
        """Test / demo mode: play a capture file (CT_TEST_PCAP), in real time, over and over."""
        self.status(source="file", tool=path, state="starting", error="", since=time.time())
        while True:
            with open(path, "rb") as fh:
                r = PcapReader(fh)
                r.start()
                self.status(state="listening", started=time.time())
                last = None
                while True:
                    try:
                        ts, link, data = r.next()
                    except EOFError:
                        break
                    if last is not None and ts > last:
                        time.sleep(min(1.0, (ts - last) / max(0.1, float(os.environ.get("CT_TEST_SPEED", "1")))))
                    last = ts
                    self.frame(link, data)
                    if self.kick.is_set():
                        return
            time.sleep(1)

    def read(self, r, name):
        r.start()
        self.status(state="listening", started=time.time(), reader=name, error="")
        log("listening: %s (%s)" % (name, r.kind))
        WIFI.source_up(self.mode)
        while not self.kick.is_set():
            try:
                ts, link, data = r.next()
            except EOFError:
                return
            self.frame(link, data)

    def frame(self, link, data):
        rt = to_radiotap(link, data)
        if rt is None:
            return
        REC.write(rt)
        try:
            WIFI.frame(rt)
        except Exception as e:
            log("frame: %s" % e, "debug")


RADIO = Radio()
# ----------------------------------------------------------------------------------------------
# packet captures: everything the Coconut hears (all 14 channels), saved as .pcap files (Wireshark) in data/loot/captures
# from the web console, the "capture" chat command, or a critical alert (CAPTURE_ON_CRITICAL)
# ----------------------------------------------------------------------------------------------
CAPTURES = os.path.join(LOOT, "captures")
CAPTURE_NAME = re.compile(r"^coconut-\d{8}-\d{6}\.pcap$")


class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.fh = None
        self.name = ""
        self.until = 0
        self.frames = 0
        self.size = 0
        self.why = ""
        self.pre = collections.deque(maxlen=20000)   # the last seconds before a capture starts (CAPTURE_PREROLL)

    def start(self, seconds=None, why="web console"):
        if S["radio"].get("state") != "listening":
            raise RuntimeError("the WiFi Coconut is not listening")
        seconds = max(5, min(int(seconds or cfgi("CAPTURE_SECONDS", 60)), 3600))
        with self.lock:
            if self.fh:
                self.until = max(self.until, time.time() + seconds)
                msg = "Capture %s already running, now until %s" % (self.name, time.strftime("%H:%M:%S", time.localtime(self.until)))
            else:
                os.makedirs(CAPTURES, exist_ok=True)
                self.prune()
                self.name = "coconut-%s.pcap" % time.strftime("%Y%m%d-%H%M%S")
                self.fh = open(os.path.join(CAPTURES, self.name), "wb")
                self.fh.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))   # pcap, 802.11 + radiotap
                self.until, self.frames, self.size, self.why = time.time() + seconds, 0, 24, why
                cut = time.time() - max(0, cfgi("CAPTURE_PREROLL", 10))
                for t, data in list(self.pre):          # include what was heard just before (the frames behind an alert)
                    if t >= cut:
                        self._rec(t, data)
                msg = "Capture started: %s for %ss (%s)" % (self.name, seconds, why)
        log(msg)
        self.publish()
        return msg

    def _rec(self, t, data):
        self.fh.write(struct.pack("<IIII", int(t), int((t % 1) * 1000000), len(data), len(data)) + data)
        self.frames += 1
        self.size += 16 + len(data)

    def write(self, data):
        now = time.time()
        if self.fh is None:
            self.pre.append((now, data))
            return
        with self.lock:
            if self.fh is None:
                return
            if now >= self.until or self.size >= max(1, cfgi("CAPTURE_MAX_MB", 100)) * 1048576:
                self._stop("time is up" if now >= self.until else "size limit reached")
                return
            self._rec(now, data)
            if self.frames % 200 == 0:
                self.fh.flush()

    def tick(self):
        """Called every second, so a capture still ends on time when the air is quiet."""
        if self.fh is not None:
            try:
                self.fh.flush()
            except (OSError, ValueError, AttributeError):
                pass
        if self.fh is not None and time.time() >= self.until:
            with self.lock:
                if self.fh is not None:
                    self._stop("time is up")

    def stop(self, why="stopped"):
        with self.lock:
            if self.fh is None:
                return "No capture is running"
            return self._stop(why)

    def _stop(self, why):
        self.pre.clear()
        self.fh.close()
        self.fh = None
        msg = "Capture saved: %s, %d frames, %s (%s)" % (self.name, self.frames, human_size(self.size), why)
        log(msg)
        threading.Thread(target=self.publish, daemon=True).start()
        return msg

    def files(self):
        try:
            names = [n for n in os.listdir(CAPTURES) if CAPTURE_NAME.match(n)]
        except OSError:
            return []
        out = []
        for n in sorted(names, reverse=True):
            st = os.stat(os.path.join(CAPTURES, n))
            out.append({"name": n, "size": st.st_size, "time": st.st_mtime, "running": n == self.name and self.fh is not None})
        return out

    def prune(self):
        """Keep the captures folder under CAPTURE_KEEP_MB: the oldest files go first."""
        keep = max(10, cfgi("CAPTURE_KEEP_MB", 500)) * 1048576
        files = self.files()[::-1]
        total = sum(f["size"] for f in files)
        for f in files:
            if total <= keep:
                break
            try:
                os.remove(os.path.join(CAPTURES, f["name"]))
                total -= f["size"]
                log("capture %s deleted to stay under CAPTURE_KEEP_MB" % f["name"])
            except OSError:
                pass

    def delete(self, name):
        if not CAPTURE_NAME.match(name or "") or (name == self.name and self.fh is not None):
            raise RuntimeError("cannot delete that capture")
        os.remove(os.path.join(CAPTURES, name))
        self.publish()
        return "Deleted %s" % name

    def cleanup(self):
        """At start: remove captures that hold no frames (CoconutTAK was stopped while one was starting)."""
        for f in self.files():
            if f["size"] <= 24:
                try:
                    os.remove(os.path.join(CAPTURES, f["name"]))
                except OSError:
                    pass
        self.publish()

    def publish(self):
        with SL:
            S["capture"] = {"running": self.fh is not None, "name": self.name if self.fh is not None else "", "until": self.until,
                            "frames": self.frames, "size": self.size, "why": self.why, "files": self.files()[:50]}


def human_size(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024.0


REC = Recorder()
# ----------------------------------------------------------------------------------------------
# WiFi watch, all passive: every 802.11 frame the Coconut hears comes here
# ----------------------------------------------------------------------------------------------
def mac_str(b):
    return ":".join("%02x" % c for c in b)


BCAST = "ff:ff:ff:ff:ff:ff"
ODID_OUI = b"\xfa\x0b\xbc"           # ASD-STAN Remote ID, WiFi beacon vendor element
WFA_OUI = b"\x50\x6f\x9a"            # Wi-Fi Alliance (NAN Remote ID)
NAN_SERVICE_ID = hashlib.sha256(b"org.opendroneid.remoteid").digest()[:6]
UA_NAMES = {0: "Unknown", 1: "Aeroplane", 2: "Multirotor", 3: "Gyroplane", 4: "Hybrid VTOL", 5: "Ornithopter", 6: "Glider",
            7: "Kite", 8: "Free balloon", 9: "Captive balloon", 10: "Airship", 11: "Parachute", 12: "Rocket",
            13: "Tethered aircraft", 14: "Ground obstacle", 15: "Other"}
DEAUTH_REASONS = {1: "unspecified", 2: "auth no longer valid", 3: "station leaving", 4: "inactivity", 5: "AP full",
                  6: "class 2 frame from unauthenticated station", 7: "class 3 frame from unassociated station",
                  8: "station leaving BSS", 15: "4-way handshake timeout"}


def is_random(mac):
    """Locally administered MAC (bit 2 of the first byte): phones use these, changing them often."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


def is_group(mac):
    try:
        return bool(int(mac[:2], 16) & 0x01)
    except ValueError:
        return True


def ies(body):
    i = 0
    while i + 2 <= len(body):
        eid, ln = body[i], body[i + 1]
        yield eid, body[i + 2:i + 2 + ln]
        i += 2 + ln


def ssid_text(b):
    if not b or not b.strip(b"\0"):
        return ""
    return b.decode("utf-8", "replace").replace("\n", " ")[:32]


def ids(ssid):
    """An SSID as it may go out to TAK (ID_SSID = show | partial | hide). Local files keep the full one."""
    mode = cfg("ID_SSID", "show").lower()
    if not ssid or mode == "show":
        return ssid
    if mode == "partial":
        return ssid[:max(2, len(ssid) // 3)] + "***"
    return "(SSID hidden)"


def enc_of(cap, elems):
    """Encryption from the capability bits and the RSN / WPA elements."""
    rsn = elems.get(48)
    if rsn and len(rsn) >= 8:
        akms = []
        try:
            n = struct.unpack("<H", rsn[6:8])[0]
            p = 8 + 4 * n
            m = struct.unpack("<H", rsn[p:p + 2])[0]
            akms = [rsn[p + 2 + 4 * i + 3] for i in range(m)]
        except (struct.error, IndexError):
            pass
        if 8 in akms or 24 in akms:
            return "WPA3" + ("/WPA2" if 2 in akms else "")
        if 1 in akms or 5 in akms:
            return "WPA2-Enterprise"
        return "WPA2"
    if elems.get("wpa"):
        return "WPA"
    return "WEP" if cap & 0x10 else "Open"


ENC_RANK = {"Open": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA2-Enterprise": 4, "WPA3/WPA2": 4, "WPA3": 5}


def odid_message(m, rec):
    """One 25-byte ASTM F3411 Remote ID message -> rec (from PagerTAK's decoder)."""
    if len(m) < 25:
        return None
    t = m[0] >> 4
    txt = lambda b: b.split(b"\0", 1)[0].decode("ascii", "replace").strip()
    alt = lambda r: None if r == 0 else r * 0.5 - 1000.0
    if t == 0:
        uid = txt(m[2:22])
        if uid and (m[1] >> 4) in (1, 2, 3, 4):
            rec["uas_id"] = uid
        rec["ua_type"] = m[1] & 0x0F
    elif t == 1:
        flags = m[1]
        rec["status"] = flags >> 4
        if m[2] <= 179:
            rec["course"] = m[2] + (180 if flags & 0x02 else 0)
        if m[3] != 255:
            rec["speed"] = round(m[3] * 0.25 if not flags & 0x01 else m[3] * 0.75 + 63.75, 2)
        lat, lon = struct.unpack("<ii", m[5:13])
        if (lat or lon) and abs(lat) <= 900000000 and abs(lon) <= 1800000000:
            rec["lat"], rec["lon"] = lat / 1e7, lon / 1e7
        _baro, geo, height = struct.unpack("<HHH", m[13:19])
        rec["alt"] = alt(geo)
        rec["height"] = alt(height)
    elif t == 3:
        d = txt(m[2:25])
        if d:
            rec["desc"] = d
    elif t == 4:
        lat, lon = struct.unpack("<ii", m[2:10])
        if (lat or lon) and abs(lat) <= 900000000 and abs(lon) <= 1800000000:
            rec["op_lat"], rec["op_lon"] = lat / 1e7, lon / 1e7
    elif t == 5:
        o = txt(m[2:22])
        if o:
            rec["operator_id"] = o
    return t


def odid_payload(data, rec):
    if len(data) < 25:
        return 0
    if data[0] >> 4 == 0x0F:                                   # message pack
        if len(data) < 3 or data[1] != 25 or data[2] > 9:
            return 0
        return sum(1 for i in range(data[2]) if odid_message(data[3 + i * 25:3 + (i + 1) * 25], rec) is not None)
    return 1 if odid_message(data[:25], rec) is not None else 0


def nan_odid(body):
    i = 0
    while i + 3 <= len(body):
        aid = body[i]
        ln = struct.unpack("<H", body[i + 1:i + 3])[0]
        a = body[i + 3:i + 3 + ln]
        i += 3 + ln
        if aid != 0x03 or len(a) < 9 or a[0:6] != NAN_SERVICE_ID:
            continue
        ctrl, p = a[8], 9
        if ctrl & 0x40:
            p += 2
        if ctrl & 0x04:
            p += 1 + (a[p] if p < len(a) else 0)
        if ctrl & 0x08:
            p += 1 + (a[p] if p < len(a) else 0)
        if ctrl & 0x10 and p < len(a):
            return a[p + 1:p + 1 + a[p]]
    return None


class Wifi:
    def __init__(self):
        self.lock = threading.RLock()
        self.baseline = None
        self.key = None
        self.dirty = False
        self.deauth = {}           # bssid -> [window start, count, targets set, reasons]
        self.ch_min = {}           # channel -> [minute start, frames, bad]
        self.seen_watch = {}       # mac -> last time a "seen" alert went out
        self.drone_sent = {}       # drone key -> last CoT time
        self.src_alerted = False
        self.lost_at = 0

    # ---- baseline: the access points and devices that belong here
    def site_key(self):
        return "site-" + (re.sub(r"[^A-Za-z0-9_-]", "_", cfg("SITE").strip()) or "default")

    def load_baseline(self):
        key = self.site_key()
        with self.lock:
            if key == self.key:
                return
            self.save_baseline()
            self.key = key
            path = os.path.join(BASELINES, key + ".json")
            try:
                self.baseline = json.load(open(path))
            except (OSError, ValueError):
                self.baseline = None
            if self.baseline is None and cfgb("AUTO_BASELINE"):
                self.baseline = {"created": time.time(), "learn_until": time.time() + cfgi("BASELINE_LEARN", 600),
                                 "aps": {}, "clients": {}}
                self.dirty = True
                log("learning the WiFi here for %s: everything heard now becomes the baseline" % dur(cfgi("BASELINE_LEARN", 600)))
            for a in S["aps"].values():
                a["known"] = self.known_ap(a["bssid"])
            for m, c in S["clients"].items():
                c["known"] = self.known_client(m)
        self.publish()

    def save_baseline(self):
        with self.lock:
            if not self.dirty or not self.key or self.baseline is None:
                return
            path = os.path.join(BASELINES, self.key + ".json")
            tmp = "%s.%d.tmp" % (path, os.getpid())
            try:
                with open(tmp, "w") as fh:
                    json.dump(self.baseline, fh, indent=1)
                os.replace(tmp, path)
                self.dirty = False
            except OSError as e:
                log("baseline save failed: %s" % e, "warning")

    def learning(self):
        b = self.baseline
        return bool(b) and time.time() < b.get("learn_until", 0)

    def known_ap(self, bssid):
        b = self.baseline
        return bool(b) and bssid in b.get("aps", {})

    def known_client(self, mac):
        b = self.baseline
        return bool(b) and mac in b.get("clients", {})

    def accept_all(self):
        with self.lock, SL:
            if self.baseline is None:
                self.baseline = {"created": time.time(), "learn_until": 0, "aps": {}, "clients": {}}
            for a in S["aps"].values():
                self.baseline["aps"][a["bssid"]] = a.get("ssid", "")
                a["known"] = True
            for m, c in S["clients"].items():
                if not c.get("random"):
                    self.baseline["clients"][m] = 1
                    c["known"] = True
            self.dirty = True
        self.save_baseline()
        self.publish()
        return "baseline now %d access points, %d devices" % (len(self.baseline["aps"]), len(self.baseline["clients"]))

    def relearn(self):
        with self.lock:
            self.baseline = {"created": time.time(), "learn_until": time.time() + cfgi("BASELINE_LEARN", 600), "aps": {}, "clients": {}}
            self.dirty = True
            with SL:
                for a in S["aps"].values():
                    a["known"] = False
                for c in S["clients"].values():
                    c["known"] = False
        self.save_baseline()
        self.publish()
        return "learning again for %s" % dur(cfgi("BASELINE_LEARN", 600))

    def publish(self):
        b = self.baseline or {}
        with SL:
            S["net"].update({"learning": self.learning(), "learn_until": b.get("learn_until", 0), "baseline": bool(b),
                             "baseline_aps": len(b.get("aps", {})), "baseline_clients": len(b.get("clients", {})),
                             "site_key": self.key or "",
                             "new_aps": sum(1 for a in S["aps"].values() if not a.get("known")),
                             "new_clients": sum(1 for c in S["clients"].values() if not c.get("known") and not c.get("random"))})

    # ---- the source (Coconut / Kismet) came up or went away
    def source_up(self, mode):
        if self.src_alerted:
            self.src_alerted = False
            raise_alert("coconut", "info", "WiFi Coconut listening again",
                        "Back after %s (%s)" % (dur(time.time() - self.lost_at), mode), marker=False)

    def resume_lost(self):
        """After a restart of CoconutTAK: if the last Coconut alert was 'stopped listening', the next start
        still sends 'listening again', so TAK users see the Coconut came back."""
        with SL:
            last = [a for a in S["alerts"] if a.get("kind") == "coconut"][-1:]
        if last and last[0]["level"] != "info":
            self.src_alerted = True
            self.lost_at = last[0]["time"]

    def source_lost(self, mode, err, was_up):
        if was_up and not self.src_alerted:
            self.src_alerted = True
            self.lost_at = time.time()
            raise_alert("coconut", "warning", "WiFi Coconut stopped listening" if mode != "kismet" else "Kismet stream lost",
                        (err or "the source stopped") + " - CoconutTAK keeps retrying", marker=False)

    # ---- every frame
    def frame(self, rt):
        frame, ch, sig, bad, _fcs = radiotap(rt)
        now = time.time()
        with SL:
            r = S["radio"]
            r["frames"] = r.get("frames", 0) + 1
            r["last"] = now
            c = S["channels"].setdefault(ch, {"frames": 0, "bad": 0, "last": 0, "rate": 0, "sig": None, "aps": 0})
            c["frames"] += 1
            c["last"] = now
            if bad:
                c["bad"] += 1
                r["bad"] = r.get("bad", 0) + 1
            elif sig is not None:
                c["sig"] = sig if c["sig"] is None else max(sig, int(c["sig"] * 0.98 + sig * 0.02 - 0.5))
            m = self.ch_min.setdefault(ch, [now, 0, 0])
            m[1] += 1
            m[2] += 1 if bad else 0
        if bad or len(frame) < 10:
            return                                         # broken frames: counted, never trusted for addresses
        fc0, fc1 = frame[0], frame[1]
        ftype, sub = (fc0 >> 2) & 3, fc0 >> 4
        if ftype == 0 and len(frame) >= 24:
            self.mgmt(sub, frame, ch, sig, now)
        elif ftype == 2 and len(frame) >= 24:
            ds = fc1 & 3
            a1, a2 = mac_str(frame[4:10]), mac_str(frame[10:16])
            if ds == 1:                                    # to the AP
                self.client(a2, ch, sig, now, bssid=a1)
            elif ds == 2:                                  # from the AP
                self.ap_seen(a2, ch, sig, now)
                if not is_group(a1):
                    self.client(a1, None, None, now, bssid=a2)

    def mgmt(self, sub, f, ch, sig, now):
        a1, a2, a3 = mac_str(f[4:10]), mac_str(f[10:16]), mac_str(f[16:22])
        if sub in (8, 5):                                  # beacon, probe response
            if len(f) < 36:
                return
            cap = struct.unpack("<H", f[34:36])[0]
            elems = {}
            for eid, v in ies(f[36:]):
                if eid == 221 and len(v) >= 4:
                    if v[0:4] == b"\x00\x50\xf2\x01":
                        elems["wpa"] = v
                    elif v[0:3] == ODID_OUI and len(v) > 5 and v[3] == 0x0D:
                        self.drone(a2, v[5:], sig, "WiFi beacon", now)
                        return                             # a drone's Remote ID beacon, not an access point
                elif eid not in elems:
                    elems[eid] = v
            if not cap & 0x01:                             # not an AP (IBSS / mesh beacons)
                return
            chan = elems.get(3, b"")[:1]
            self.ap_seen(a3, chan[0] if chan else ch, sig, now, ssid=ssid_text(elems.get(0, b"")),
                         hidden=not ssid_text(elems.get(0, b"")), enc=enc_of(cap, elems), beacon=sub == 8)
        elif sub == 4:                                     # probe request
            ssid = ""
            for eid, v in ies(f[24:]):
                if eid == 0:
                    ssid = ssid_text(v)
                    break
            self.client(a2, ch, sig, now, probe=ssid)
        elif sub in (12, 10):                              # deauth, disassoc
            reason = struct.unpack("<H", f[24:26])[0] if len(f) >= 26 else 0
            self.deauth_frame(a3, a1, a2, reason, sub, now)
        elif sub == 13:                                    # action: NAN Remote ID
            b = f[24:]
            if len(b) > 6 and b[0] == 0x04 and b[1] == 0x09 and b[2:5] == WFA_OUI and b[5] == 0x13:
                info = nan_odid(b[6:])
                if info and len(info) > 1:
                    self.drone(a2, info[1:], sig, "WiFi NAN", now)

    # ---- access points
    def ap_seen(self, bssid, ch, sig, now, ssid=None, hidden=False, enc=None, beacon=False):
        if is_group(bssid) or bssid == "00:00:00:00:00:00":
            return
        new = False
        with SL:
            a = S["aps"].get(bssid)
            if a is None:
                if ssid is None:                           # only data frames so far: wait for a beacon
                    return
                if len(S["aps"]) >= 5000:
                    return
                a = S["aps"][bssid] = {"bssid": bssid, "ssid": ssid, "ch": ch, "enc": enc, "first": now, "last": now, "frames": 0,
                                       "sig": sig, "hidden": hidden, "known": self.known_ap(bssid), "clients": 0}
                new = True
            a["last"] = now
            a["frames"] += 1
            if sig is not None:
                a["sig"] = sig if a.get("sig") is None else int(round(a["sig"] * 0.8 + sig * 0.2))
            if ch:
                a["ch"] = ch
            if ssid is not None and ssid:
                if a.get("ssid") and ssid != a["ssid"]:
                    a["ssid_prev"] = a["ssid"]
                a["ssid"] = ssid
                a["hidden"] = False
            if enc:
                a["enc"] = enc
        if new:
            self.new_ap(a, now)

    def own_ssids(self):
        return [s.strip() for s in cfg("OWN_SSIDS").split(",") if s.strip()]

    def own_bssids(self):
        listed = [norm_mac(b) for b in cfg("OWN_BSSIDS").split(",") if norm_mac(b)]
        if listed:
            return set(listed)
        b = self.baseline or {}
        own = set(self.own_ssids())
        return {k for k, v in b.get("aps", {}).items() if v in own}

    def new_ap(self, a, now):
        label = devices().get(a["bssid"], {}).get("name")
        if self.learning():
            with self.lock:
                self.baseline["aps"][a["bssid"]] = a.get("ssid", "")
                self.dirty = True
            a["known"] = True
            self.publish()
            return
        own = self.own_ssids()
        if a.get("ssid") in own and a["bssid"] not in self.own_bssids():
            weaker = ENC_RANK.get(a.get("enc"), 3) < max([ENC_RANK.get(x.get("enc"), 3) for x in S["aps"].values()
                                                           if x.get("ssid") == a["ssid"] and x["bssid"] != a["bssid"]] or [0])
            raise_alert("evil_twin", "critical", "Evil twin: %s from an unknown radio" % ids(a["ssid"]),
                        "Access point %s on channel %s (%s%s, %s) broadcasts your network name %s. Your own access points: %s." % (
                            idm(a["bssid"]), a.get("ch"), a.get("enc"), " - WEAKER than yours" if weaker else "",
                            sig_txt(a.get("sig")), ids(a["ssid"]), ", ".join(idm(b) for b in sorted(self.own_bssids())) or "none listed"),
                        key="twin:" + a["bssid"])
        elif self.baseline is not None and not a.get("known") and cfgb("NEW_AP") and (a.get("sig") is None or a["sig"] >= cfgi("MIN_SIGNAL", -85)):
            raise_alert("new_ap", "warning", "New access point: %s" % (label or ids(a.get("ssid")) or "hidden network"),
                        "%s on channel %s, %s, %s. Not in this site's baseline." % (
                            idm(a["bssid"]), a.get("ch"), a.get("enc"), sig_txt(a.get("sig"))), key="newap:" + a["bssid"])
        self.publish()

    # ---- client devices
    def client(self, mac, ch, sig, now, bssid=None, probe=None):
        if is_group(mac) or mac == "00:00:00:00:00:00":
            return
        with SL:
            if mac in S["aps"]:
                return
            c = S["clients"].get(mac)
            first = c is None
            if first:
                if len(S["clients"]) >= 20000:
                    return
                c = S["clients"][mac] = {"first": now, "last": now, "frames": 0, "sig": sig, "bssid": "", "probes": [],
                                         "random": is_random(mac), "known": self.known_client(mac), "alerted": False}
            c["last"] = now
            c["frames"] += 1
            if sig is not None:
                c["sig"] = sig if c.get("sig") is None else int(round(c["sig"] * 0.8 + sig * 0.2))
            if bssid and not is_group(bssid):
                c["bssid"] = bssid
            if ch:
                c["ch"] = ch
            if probe and probe not in c["probes"] and len(c["probes"]) < 12:
                c["probes"].append(probe)
            frames = c["frames"]
        self.watch_check(mac, now, sig)
        if c.get("known") or c.get("random") or c.get("alerted"):
            return
        if self.learning():
            with self.lock:
                self.baseline["clients"][mac] = 1
                self.dirty = True
            c["known"] = True
            return
        if self.baseline is not None and frames >= cfgi("CLIENT_MIN_FRAMES", 3) and cfgb("NEW_CLIENT") and (c.get("sig") is None or c["sig"] >= cfgi("MIN_SIGNAL", -85)):
            c["alerted"] = True
            ap = S["aps"].get(c.get("bssid") or "", {})
            raise_alert("new_client", "info", "New WiFi device %s" % (devices().get(mac, {}).get("name") or idm(mac)),
                        "%s%s, %s. Not in this site's baseline." % (
                            "connected to %s" % (ids(ap.get("ssid")) or idm(c["bssid"])) if c.get("bssid") else "not connected",
                            (", looking for " + ", ".join(ids(p) for p in c["probes"][:3])) if c.get("probes") else "",
                            sig_txt(c.get("sig"))), key="newcl:" + mac)
            self.publish()

    # ---- watched devices (Networks tab: Watch)
    def watch_check(self, mac, now, sig):
        d = devices().get(mac)
        if not d or not d.get("watch"):
            return
        last = self.seen_watch.get(mac, 0)
        self.seen_watch[mac] = now
        gap = now - last
        if last and gap < cfgi("MISSING_AFTER", 1800):
            return
        with SL:
            S["net"].setdefault("missing", {}).pop(mac, None)
        raise_alert("watch", "warning", "Watched device here: %s" % (d.get("name") or idm(mac)),
                    "%s heard on channel %s, %s%s" % (idm(mac), S["clients"].get(mac, S["aps"].get(mac, {})).get("ch") or "?",
                                                      sig_txt(sig), (" (back after %s)" % dur(gap)) if last else ""),
                    key="watch:%s:%d" % (mac, int(now)), marker=True)

    def missing_check(self, now):
        after = cfgi("MISSING_AFTER", 1800)
        for mac, d in devices().items():
            if not d.get("watch"):
                continue
            last = self.seen_watch.get(mac)
            if last and now - last > after:
                with SL:
                    ms = S["net"].setdefault("missing", {})
                    if ms.get(mac):
                        continue
                    ms[mac] = now
                raise_alert("watch", "info", "Watched device gone: %s" % (d.get("name") or idm(mac)),
                            "Not heard for %s" % dur(now - last), marker=False, key="gone:%s:%d" % (mac, int(last)))

    # ---- deauthentication / disassociation floods
    def deauth_frame(self, bssid, dst, src, reason, sub, now):
        with SL:
            S["radio"]["deauths"] = S["radio"].get("deauths", 0) + 1
        d = self.deauth.get(bssid)
        if d is None or now - d[0] > 10:
            d = self.deauth[bssid] = [now, 0, set(), set(), False]
        d[1] += 1
        d[2].add(dst)
        d[3].add(reason)
        if d[1] >= cfgi("DEAUTH_FLOOD", 30) and not d[4]:
            d[4] = True
            ap = S["aps"].get(bssid, {})
            name = devices().get(bssid, {}).get("name") or ids(ap.get("ssid")) or idm(bssid)
            mine = ap.get("ssid") in self.own_ssids() or bssid in self.own_bssids()
            raise_alert("deauth", "critical" if mine or ap.get("known") else "warning", "Deauth attack on %s" % name,
                        "%d %s frames in %ds on channel %s against %s (reason %s). Devices are being kicked off this network." % (
                            d[1], "deauth" if sub == 12 else "disassociation", max(1, int(now - d[0])), ap.get("ch", "?"),
                            "everyone (broadcast)" if BCAST in d[2] else ndev(len(d[2])),
                            ", ".join(DEAUTH_REASONS.get(r, str(r)) for r in sorted(d[3])[:3])),
                        key="deauth:%s:%d" % (bssid, int(now // 600)))

    # ---- drone Remote ID (WiFi beacon and NAN)
    def drone(self, mac, data, sig, how, now):
        if not cfgb("WATCH_REMOTEID"):
            return
        tmp = {}
        if not odid_payload(data, tmp):
            return
        with SL:
            key = tmp.get("uas_id") or next((k for k, r in S["drones"].items() if r.get("mac") == mac), mac)
            r = S["drones"].setdefault(key, {"first": now, "mac": mac})
            new = "last" not in r
            r.update(tmp)
            r.update({"last": now, "mac": mac, "sig": sig, "how": how})
        if new:
            p = S["pos"]
            where = ""
            if r.get("lat") is not None and p["lat"] is not None:
                dd, bb = dist_brg(p["lat"], p["lon"], r["lat"], r["lon"])
                where = ", %s at %d deg from %s" % (("%d m" % dd) if dd < 1000 else ("%.1f km" % (dd / 1000.0)), bb, cfg("CALLSIGN"))
            raise_alert("drone", "warning", "Drone Remote ID: %s" % key,
                        "%s%s%s, heard by %s" % (UA_NAMES.get(r.get("ua_type"), "UAS"), where,
                                                 (", operator ID " + r["operator_id"]) if r.get("operator_id") else "", how),
                        marker=False, key="drone:%s:%d" % (key, int(now // 3600)))
        if r.get("lat") is not None and now - self.drone_sent.get(key, 0) >= 3:
            self.drone_sent[key] = now
            self.drone_cot(key, r)

    def drone_cot(self, key, r):
        uid = "%s.rid.%s" % (my_uid(), re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:60])
        t = r.get("ua_type")
        ctype = "a-u-A-M-H-Q" if t in (2, 3, 4) else ("a-u-A-M-F-Q" if t in (1, 6) else "a-u-A")
        rem = ["Remote ID drone heard by %s (%s)" % (cfg("CALLSIGN"), r.get("how")), "UAS ID: %s" % key,
               "Type: %s" % UA_NAMES.get(t, "Unknown")]
        if r.get("alt") is not None or r.get("height") is not None:
            rem.append("Alt: %s m geo, %s m above takeoff" % (r.get("alt", "-"), r.get("height", "-")))
        if r.get("speed") is not None:
            rem.append("Speed: %s m/s, course %s" % (r["speed"], r.get("course", "-")))
        if r.get("operator_id"):
            rem.append("Operator ID: %s" % r["operator_id"])
        if r.get("desc"):
            rem.append(r["desc"])
        ev = (ev_open(uid, ctype, 60, "m-g") + point_xml(r["lat"], r["lon"], 30, r.get("alt") or 0) + "<detail>"
              + '<contact callsign="%s"/>' % x("RID %s" % key[:24])
              + '<track course="%s" speed="%s"/>' % (r.get("course", 0), r.get("speed", 0))
              + '<link uid="%s" type="%s" relation="p-p"/>' % (x(my_uid()), x(cfg("COT_TYPE")))
              + "<remarks>%s</remarks></detail></event>" % x("\n".join(rem)))
        TAK.send(ev)
        if r.get("op_lat") is not None:
            TAK.send(ev_open(uid + "-OPR", "a-u-G-E-S-E", 60, "m-g") + point_xml(r["op_lat"], r["op_lon"], 30) + "<detail>"
                     + '<contact callsign="%s"/>' % x("RID %s operator" % key[:24])
                     + '<link uid="%s" type="%s" relation="p-p"/>' % (x(uid), ctype)
                     + "<remarks>%s</remarks></detail></event>" % x("Operator / home point of %s" % key))

    # ---- once a second: channel rates, busy / quiet / interference
    def tick(self):
        now = time.time()
        with SL:
            chans = S["channels"]
            for ch, c in chans.items():
                c["aps"] = sum(1 for a in S["aps"].values() if a.get("ch") == ch and now - a["last"] < 300)
        for ch, m in list(self.ch_min.items()):
            if now - m[0] < 10:
                continue
            per_min = m[1] * 60.0 / (now - m[0])
            bad = m[2]
            total = m[1]
            self.ch_min[ch] = [now, 0, 0]
            with SL:
                c = chans.get(ch)
                if c is None:
                    continue
                c["rate"] = int(per_min)
                c["bad_pct"] = int(100 * bad / total) if total else 0
                normal = c.get("normal")
                learn = self.learning() or normal is None
                if learn:
                    c["normal"] = per_min if normal is None else normal * 0.95 + per_min * 0.05
                    continue
            if not cfgb("CHANNEL_WATCH") or not 1 <= ch <= 14:
                continue
            if per_min > max(600, normal * cfgf("CHANNEL_BUSY", 5)):
                raise_alert("channel", "warning", "Channel %d suddenly busy" % ch,
                            "%d frames a minute, normally about %d. A flood, a new loud device, or an attack tool." % (per_min, normal),
                            marker=False, key="busy:%d:%d" % (ch, int(now // 1800)))
            elif total >= 50 and bad * 100 >= total * cfgi("CHANNEL_BAD_PCT", 60):
                raise_alert("channel", "warning", "Interference on channel %d" % ch,
                            "%d%% of %d frames in the last 10 seconds were damaged. Possible jamming or a strong noise source." % (
                                100 * bad // total, total), marker=False, key="bad:%d:%d" % (ch, int(now // 1800)))
            else:
                with SL:
                    c = chans.get(ch, {})
                    c["normal"] = c.get("normal", per_min) * 0.995 + per_min * 0.005
        # a channel that always had traffic hears nothing while the others still do: radio fault or jamming
        if cfgb("CHANNEL_WATCH") and S["radio"].get("state") == "listening":
            quiet = cfgi("CHANNEL_QUIET", 300)
            with SL:
                busy = [ch for ch, c in chans.items() if now - c["last"] < 30]
                silent = [ch for ch, c in chans.items() if 1 <= ch <= 14 and (c.get("normal") or 0) >= 20 and now - c["last"] > quiet]
            if len(busy) >= 3:
                for ch in silent:
                    raise_alert("channel", "warning", "Channel %d went quiet" % ch,
                                "Nothing heard for %s while other channels are busy. A radio of the Coconut stopped, or the channel is jammed." % dur(quiet),
                                marker=False, key="quiet:%d:%d" % (ch, int(now // 3600)))
        with SL:
            S["radio"]["rate"] = sum(c.get("rate", 0) for c in chans.values()) // 60
            for k in [k for k, r in S["drones"].items() if now - r["last"] > 1800]:
                del S["drones"][k]
            for d in [d for d, v in self.deauth.items() if now - v[0] > 60]:
                del self.deauth[d]

    def run(self):
        self.load_baseline()
        last_save = last_pub = time.time()
        was_learning = self.learning()
        while True:
            time.sleep(1)
            try:
                if self.site_key() != self.key:
                    self.load_baseline()
                self.tick()
                REC.tick()
                now = time.time()
                if now - last_pub > 5:
                    last_pub = now
                    self.missing_check(now)
                    self.publish()
                    lrn = self.learning()
                    if was_learning and not lrn:
                        b = self.baseline or {}
                        log("baseline learned: %d access points, %d devices" % (len(b.get("aps", {})), len(b.get("clients", {}))))
                        raise_alert("new_ap", "info", "WiFi baseline learned",
                                    "%d access points and %d devices are now known here. New ones raise alerts from now on." % (
                                        len(b.get("aps", {})), len(b.get("clients", {}))), marker=False)
                        self.dirty = True
                    was_learning = lrn
                if now - last_save > 60:
                    last_save = now
                    self.save_baseline()
                    self.prune(now)
            except Exception as e:
                log("wifi watch: %s" % e, "warning")
                traceback.print_exc()

    def prune(self, now):
        """Forget random-MAC devices after an hour, others after a day, so memory stays small."""
        with SL:
            for m in [m for m, c in S["clients"].items() if now - c["last"] > (3600 if c.get("random") else 86400)]:
                del S["clients"][m]
            for b in [b for b, a in S["aps"].items() if now - a["last"] > 7 * 86400]:
                del S["aps"][b]


def sig_txt(s):
    return "signal %d dBm" % s if s is not None else "signal ?"


def ndev(n):
    return "%d device%s" % (n, "" if n == 1 else "s")


WIFI = Wifi()

# ----------------------------------------------------------------------------------------------
# location: this computer's GPS first (Windows location, Android location, gpsd, or a serial NMEA GPS), then the shared list
# ----------------------------------------------------------------------------------------------
LOC_ORDER = ["gps", "atak", "site", "manual", "ip"]

WIN_LOCATION_PS = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Device
$w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::High)
$w.Start()
$inv = [System.Globalization.CultureInfo]::InvariantCulture
while ($true) {
  $c = $w.Position.Location
  if ($c -and -not $c.IsUnknown) {
    $alt = if ([double]::IsNaN($c.Altitude)) { 0 } else { $c.Altitude }
    [Console]::WriteLine('FIX ' + $c.Latitude.ToString($inv) + ' ' + $c.Longitude.ToString($inv) + ' ' + $c.HorizontalAccuracy.ToString($inv) + ' ' + ([double]$alt).ToString($inv))
  } else {
    [Console]::WriteLine('NOFIX ' + $w.Status + ' ' + $w.Permission)
  }
  [Console]::Out.Flush()
  Start-Sleep -Seconds 5
}
"""


class WinSerial:
    """A COM port with a read timeout, through kernel32 (no pyserial)."""
    def __init__(self, port, baud):
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = ctypes.c_void_p
        k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                  ctypes.c_uint32, ctypes.c_void_p]
        for f in ("BuildCommDCBW", "SetCommState", "SetCommTimeouts", "ReadFile", "CloseHandle"):
            getattr(k, f).restype = ctypes.c_int
        k.BuildCommDCBW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
        k.SetCommState.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k.SetCommTimeouts.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        self.k = k
        h = k.CreateFileW("\\\\.\\" + port, 0x80000000, 0, None, 3, 0, None)
        if h is None or h == ctypes.c_void_p(-1).value:
            raise RuntimeError("cannot open %s (error %d - in use by another program?)" % (port, ctypes.get_last_error()))
        self.h = h
        dcb = ctypes.create_string_buffer(28)
        struct.pack_into("<I", dcb, 0, 28)
        if k.BuildCommDCBW("baud=%d parity=N data=8 stop=1" % baud, dcb):
            k.SetCommState(h, dcb)
        k.SetCommTimeouts(h, struct.pack("<5I", 50, 0, 1000, 0, 0))

    def read(self):
        buf = ctypes.create_string_buffer(4096)
        n = ctypes.c_uint32(0)
        if not self.k.ReadFile(self.h, buf, 4096, ctypes.byref(n), None):
            raise RuntimeError("read failed (error %d)" % ctypes.get_last_error())
        return buf.raw[:n.value]

    def close(self):
        self.k.CloseHandle(self.h)


class PosixSerial:
    def __init__(self, dev, baud):
        if have("stty"):
            run(["stty", "-f" if IS_MAC else "-F", dev, str(baud), "raw", "-echo"], 5)
        self.fd = os.open(dev, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)

    def read(self):
        r, _, _ = select.select([self.fd], [], [], 1)
        return os.read(self.fd, 4096) if r else b""

    def close(self):
        os.close(self.fd)


def android_elapsed(t):
    """'+1d2h3m4s567ms' (dumpsys elapsed realtime) -> seconds."""
    sec = 0.0
    for v, u in re.findall(r"(\d+)(ms|d|h|m|s)", t):
        sec += int(v) * {"ms": 0.001, "d": 86400, "h": 3600, "m": 60, "s": 1}[u]
    return sec


def android_location(max_age=None):
    """The freshest location in 'dumpsys location' -> (lat, lon, ce, hae) or None."""
    max_age = max_age or max(10, cfgi("GPS_MAX_AGE", 30))
    out = run(["dumpsys", "location"], 15)
    try:
        up = float(open("/proc/uptime").read().split()[0])
    except Exception:
        up = None
    best = None
    for m in re.finditer(r"Location\[(\w+) (-?\d+\.\d+),\s*(-?\d+\.\d+)([^\]]*)\]", out):
        rest = m.group(4)
        et = re.search(r"et=(\+[0-9dhms]+)", rest)
        age = (up - android_elapsed(et.group(1))) if (et and up) else None
        if age is None or age < 0 or age > max_age:
            continue
        acc = re.search(r"(?:hAcc|acc)=([\d.]+)", rest)
        alt = re.search(r"alt=(-?[\d.]+)", rest)
        cand = (age, float(m.group(2)), float(m.group(3)), max(3, round(float(acc.group(1)))) if acc else 10,
                float(alt.group(1)) if alt else 0.0)
        if best is None or cand[0] < best[0]:
            best = cand
    return best[1:] if best else None


def serial_ports():
    if IS_WIN:
        rc, out = ps("[System.IO.Ports.SerialPort]::GetPortNames() -join ' '", 15)
        return sorted(set(re.findall(r"COM\d+", out)), key=lambda p: int(p[3:]))
    pats = ("cu.usbmodem", "cu.usbserial", "tty.usbmodem") if IS_MAC else ("ttyACM", "ttyUSB")
    return sorted("/dev/" + n for n in (os.listdir("/dev") if os.path.isdir("/dev") else []) if n.startswith(pats))


class Gps:
    def set(self, **kw):
        with SL:
            S["gps"].update(kw)

    def run(self):
        while True:
            src = cfg("GPS_SOURCE", "auto").lower()
            if src == "off":
                self.set(source="off", fix=False, error="")
                time.sleep(15)
                continue
            order = [src] if src != "auto" else (["windows", "serial"] if IS_WIN else (["android", "gpsd", "serial"] if IS_ANDROID else ["gpsd", "serial"]))
            for s in order:
                try:
                    getattr(self, "run_" + s)()
                except Exception as e:
                    self.set(error="%s: %s" % (s, e), fix=False)
                    log("GPS %s: %s" % (s, e), "debug")
            time.sleep(15)

    # Windows location (a laptop's built-in GPS feeds it; needs Location on in Windows Settings)
    def run_windows(self):
        if not IS_WIN:
            raise RuntimeError("only on Windows")
        p = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WIN_LOCATION_PS],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **SUB)
        self.set(source="windows", device="Windows location")
        nofix_since = time.time()
        try:
            for line in iter(p.stdout.readline, b""):
                f = line.decode("utf-8", "replace").split()
                if f and f[0] == "FIX" and len(f) >= 5:
                    acc = float(f[3])
                    self.set(lat=float(f[1]), lon=float(f[2]), ce=max(3, round(acc)) if acc > 0 else 10, hae=float(f[4]),
                             fix=True, time=time.time(), error="")
                    nofix_since = time.time()
                elif f and f[0] == "NOFIX":
                    self.set(fix=False, error="Windows location: %s" % " ".join(f[1:]))
                    if "Denied" in line.decode("utf-8", "replace") or time.time() - nofix_since > 120:
                        break                       # try a serial GPS instead
                elif f:
                    self.set(error="Windows location: %s" % line.decode("utf-8", "replace").strip()[:160])
        finally:
            p.kill()

    # Android (rooted phone): the phone's last location from "dumpsys location" - fresh while ATAK or a map app uses the GPS
    def run_android(self):
        if not IS_ANDROID:
            raise RuntimeError("only on Android")
        self.set(source="android", device="Android location")
        fails = 0
        while cfg("GPS_SOURCE", "auto").lower() in ("auto", "android"):
            fix = android_location()
            if fix:
                fails = 0
                self.set(lat=fix[0], lon=fix[1], ce=fix[2], hae=fix[3], fix=True, time=time.time(), error="")
            else:
                fails += 1
                self.set(fix=False, error="Android location: no fresh fix (open ATAK or a map app so the phone uses its GPS)")
                if fails >= 12:
                    return                          # about 2 minutes without a fix: try gpsd / serial
            time.sleep(10)

    # gpsd on Linux / macOS / Raspberry Pi
    def run_gpsd(self):
        s = socket.create_connection(("127.0.0.1", 2947), timeout=5)
        self.set(source="gpsd", device="gpsd 127.0.0.1:2947")
        try:
            s.sendall(b'?WATCH={"enable":true,"json":true}\n')
            s.settimeout(30)
            buf = b""
            while True:
                chunk = s.recv(8192)
                if not chunk:
                    raise RuntimeError("gpsd closed")
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if d.get("class") == "TPV":
                        if d.get("mode", 0) >= 2 and "lat" in d:
                            self.set(lat=d["lat"], lon=d["lon"], hae=d.get("altHAE", d.get("alt", 0)) or 0,
                                     ce=max(3, round(d.get("eph") or ((d.get("epx", 5) + d.get("epy", 5)) / 2))), fix=True,
                                     time=time.time(), error="")
                        else:
                            self.set(fix=False)
                    elif d.get("class") == "SKY":
                        self.set(sats=len([v for v in d.get("satellites", []) if v.get("used")]))
        finally:
            s.close()

    # serial NMEA GPS (u-blox / VK-162 style, or a laptop's built-in GPS COM port)
    def run_serial(self):
        dev = cfg("GPS_DEVICE", "auto")
        cands = serial_ports() if dev in ("", "auto") else [dev]
        if not cands:
            raise RuntimeError("no serial GPS found")
        for d in cands:
            try:
                port = WinSerial(d, cfgi("GPS_BAUD", 9600)) if IS_WIN else PosixSerial(d, cfgi("GPS_BAUD", 9600))
            except Exception as e:
                self.set(error="%s: %s" % (d, e))
                continue
            self.set(source="serial", device=d)
            buf, last, good = b"", time.time(), False
            try:
                while time.time() - last < 20:
                    chunk = port.read()
                    if not chunk:
                        continue
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if self.nmea(line.decode("ascii", "replace").strip()):
                            last, good = time.time(), True
                    buf = buf[-2048:]
                    if not good and time.time() - last > 8:
                        break                         # not a GPS: try the next port
            except Exception as e:
                self.set(error="%s: %s" % (d, e))
            finally:
                port.close()
        raise RuntimeError("no NMEA data on %s" % ", ".join(cands))

    @staticmethod
    def dm(v, h):
        if not v:
            return None
        d = float(v)
        deg = int(d / 100)
        val = deg + (d - deg * 100) / 60
        return -val if h in ("S", "W") else val

    def nmea(self, line):
        """-> True for a valid NMEA sentence."""
        if not line.startswith("$") or "*" not in line:
            return False
        body, _, cks = line[1:].partition("*")
        c = 0
        for ch in body:
            c ^= ord(ch)
        if cks[:2].upper() != "%02X" % c:
            return False
        f = body.split(",")
        t = f[0][2:]
        with SL:
            g = S["gps"]
            if t == "GGA" and len(f) > 9:
                q = int(f[6] or 0)
                g["sats"] = int(f[7] or 0)
                if q > 0 and f[2]:
                    hdop = float(f[8] or 2)
                    g.update({"lat": self.dm(f[2], f[3]), "lon": self.dm(f[4], f[5]), "hae": float(f[9] or 0),
                              "ce": max(3, round(hdop * 5)), "fix": True, "time": time.time(), "error": ""})
                else:
                    g["fix"] = False
            elif t == "RMC" and len(f) > 6:
                if f[2] == "A" and f[3]:
                    g.update({"lat": self.dm(f[3], f[4]), "lon": self.dm(f[5], f[6]), "fix": True, "time": time.time(), "error": ""})
                    g.setdefault("ce", 10)
                else:
                    g["fix"] = False
        return True


def locate():
    mode = cfg("LOC_MODE", "auto").lower()
    order = LOC_ORDER if mode not in LOC_ORDER else [mode] + [m for m in LOC_ORDER if m != mode]
    for m in order:
        r = None
        if m == "gps":
            g = S["gps"]
            if g["fix"] and g.get("lat") is not None and time.time() - g["time"] < max(5, cfgi("GPS_MAX_AGE", 30)):
                r = (g["lat"], g["lon"], g.get("ce", 10), g.get("hae", 0))
        elif m == "atak" and cfg("MY_ATAK"):
            with SL:
                for c in S["contacts"].values():
                    if c["callsign"] == cfg("MY_ATAK") and time.time() - c["time"] < cfgi("ANCHOR_MAX_AGE", 1800):
                        r = (c["lat"], c["lon"], max(10, c["ce"] if c["ce"] < 9999999 else 10), 0)
        elif m == "site" and cfg("SITE"):
            for s in sites():
                if s["name"] == cfg("SITE"):
                    r = (s["lat"], s["lon"], 10, 0)
        elif m == "manual" and cfg("MANUAL_LAT") and cfg("MANUAL_LON"):
            try:
                r = (float(cfg("MANUAL_LAT")), float(cfg("MANUAL_LON")), 10, 0)
            except ValueError:
                pass
        elif m == "ip" and cfgb("IPGEO"):
            g = ipgeo()
            if g["lat"] is not None:
                r = (g["lat"], g["lon"], 25000, 0)
        if r:
            with SL:
                changed = S["pos"]["src"] != m
                S["pos"] = {"lat": r[0], "lon": r[1], "ce": r[2], "hae": r[3], "src": m, "time": time.time()}
            if changed:
                log("location from %s: %s" % (m, fmt_ll(r[0], r[1])))
                save_state()
            return
    if cfgb("IPGEO"):
        ipgeo()     # still fill in the public IP for the status


# ----------------------------------------------------------------------------------------------
# status
# ----------------------------------------------------------------------------------------------
def status_collect():
    st = {"os": OS_NAME, "host": socket.gethostname(), "python": sys.version.split()[0], "admin": is_admin(),
          "public_ip": S["status"].get("public_ip", ""), "isp": S["status"].get("isp", ""),
          "dns": DNS_CACHE.get(cfg("TAK_HOST"), ""), "tool": find_tool(),
          "tools": {t: have(t) for t in ("kismet", "gpsd", "openssl")}}
    with SL:
        S["status"] = st
    return st


def status_text():
    r, n, p = S["radio"], S["net"], S["pos"]
    now = time.time()
    parts = ["%s %s on %s" % (PRODUCT, VERSION, OS_NAME)]
    if r.get("state") == "listening":
        heard = sum(1 for c, v in S["channels"].items() if 1 <= c <= 14 and now - v["last"] < 120)
        parts.append("Coconut: listening (%s), %d of 14 channels heard, %d frames/s" % (r.get("source"), heard, r.get("rate", 0)))
    else:
        parts.append("Coconut: %s" % (r.get("error") or r.get("state")))
    aps = [a for a in S["aps"].values() if now - a["last"] < 600]
    cl = [c for c in S["clients"].values() if now - c["last"] < 600 and not c.get("random")]
    parts.append("Access points: %d (%d new)" % (len(aps), sum(1 for a in aps if not a.get("known"))))
    parts.append("Devices: %d (%d new)%s" % (len(cl), sum(1 for c in cl if not c.get("known")), ", learning baseline" if n.get("learning") else ""))
    own = [s for s in cfg("OWN_SSIDS").split(",") if s.strip()]
    if own:
        parts.append("Guarding: %s" % ", ".join(ids(s.strip()) for s in own))
    dr = [k for k, d in S["drones"].items() if now - d["last"] < 120]
    if dr:
        parts.append("Drones (Remote ID): %d" % len(dr))
    parts.append("Location: %s, +/- %s m" % (p["src"], int(p["ce"]) if p["ce"] < 9999999 else "?"))
    return "\n".join(parts)


def sa_loop():
    while True:
        try:
            status_collect()
            locate()
            if TAK.connected():
                TAK.send(sa_event())
        except Exception as e:
            log("SA: %s" % e, "warning")
            traceback.print_exc()
        time.sleep(max(10, cfgi("SA_INTERVAL", 30)))


def housekeeping():
    last_cert = 0
    while True:
        time.sleep(15)
        scan_certs()
        if time.time() - last_cert > 3600:
            last_cert = time.time()
            cert_check()
        now = time.time()
        with SL:
            for k in [k for k, c in S["contacts"].items() if (c.get("stale") or c["time"] + 900) < now - 3600]:
                del S["contacts"][k]

def survey_build():
    now = time.time()
    sid = uuid.uuid4().hex[:8]
    muid = "%s.survey.%s" % (my_uid(), sid)
    name = "%s-wifi-survey-%s" % (re.sub(r"[^A-Za-z0-9_-]", "_", cfg("CALLSIGN")), time.strftime("%Y%m%d-%H%M", time.localtime(now)))
    DEVS = devices()
    with SL:
        n = dict(S["net"])
        aps = sorted(S["aps"].values(), key=lambda a: (a.get("ch") or 0, -(a.get("sig") or -127)))
        cls = sorted(((m, dict(c)) for m, c in S["clients"].items() if not c.get("random")), key=lambda kv: -kv[1]["last"])
        nrand = sum(1 for c in S["clients"].values() if c.get("random"))
        chans = {k: dict(v) for k, v in S["channels"].items()}
        alerts = list(S["alerts"][-50:])
        drones = [dict(d, key=k) for k, d in S["drones"].items()]
        p = dict(S["pos"])
    summary = ["%s WiFi site survey - %s" % (cfg("CALLSIGN"), time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(now))), "",
               status_text(), "",
               "Access points: %d heard, %d new (not in the baseline), baseline %d" % (len(aps), sum(1 for a in aps if not a.get("known")), n.get("baseline_aps", 0)),
               "Devices: %d with fixed MACs (%d new), %d phones with random MACs" % (len(cls), sum(1 for m, c in cls if not c.get("known")), nrand),
               "", "Channel  frames/min  damaged  access points"]
    for c in range(1, 15):
        v = chans.get(c, {})
        summary.append("%7d  %10s  %6s%%  %d" % (c, v.get("rate", 0), v.get("bad_pct", 0), v.get("aps", 0)))
    summary += ["", "%-4s %-17s %-12s %-6s %s" % ("Ch", "BSSID", "Security", "dBm", "Network")]
    summary += ["%-4s %-17s %-12s %-6s %s%s" % (a.get("ch"), idm(a["bssid"]), a.get("enc"), a.get("sig") if a.get("sig") is not None else "?",
                                                 ids(a.get("ssid")) or "(hidden)", "" if a.get("known") else "  NEW") for a in aps]
    cl = lambda v: str(v if v is not None else "").replace(",", " ")
    csv = ["bssid,ssid,channel,security,signal_dbm,status,label,watched,first_seen,last_seen"]
    for a in aps:
        csv.append(",".join([idm(a["bssid"]), cl(ids(a.get("ssid"))), cl(a.get("ch")), cl(a.get("enc")), cl(a.get("sig")),
                             "known" if a.get("known") else "new", cl(DEVS.get(a["bssid"], {}).get("name")),
                             "yes" if DEVS.get(a["bssid"], {}).get("watch") else "", iso(a["first"]), iso(a["last"])]))
    csv2 = ["mac,connected_to,looking_for,signal_dbm,status,label,watched,frames,first_seen,last_seen"]
    for m, c in cls:
        csv2.append(",".join([idm(m), cl(ids(S["aps"].get(c.get("bssid") or "", {}).get("ssid")) or idm(c.get("bssid") or "")),
                              cl(" ".join(ids(x) for x in c.get("probes", []))), cl(c.get("sig")), "known" if c.get("known") else "new",
                              cl(DEVS.get(m, {}).get("name")), "yes" if DEVS.get(m, {}).get("watch") else "", str(c["frames"]),
                              iso(c["first"]), iso(c["last"])]))
    altxt = ["%s [%s] %s - %s" % (time.strftime("%Y-%m-%d %H:%M", time.localtime(a["time"])), a["level"], a["title"], a["detail"]) for a in alerts]
    rem = "WiFi site survey by %s\n%d access points, %d devices\nSee the attached data package for the lists." % (cfg("CALLSIGN"), len(aps), len(cls))
    marker = marker_event(muid, "b-m-p-s-m", "%s survey %s" % (cfg("CALLSIGN"), time.strftime("%m-%d %H:%M", time.localtime(now))),
                          rem, p["lat"], p["lon"], p["ce"], 7 * 86400)
    files = {"survey/summary.txt": "\n".join(summary) + "\n", "survey/access-points.csv": "\n".join(csv) + "\n",
             "survey/devices.csv": "\n".join(csv2) + "\n", "survey/alerts.txt": "\n".join(altxt) + "\n",
             "survey/survey.cot": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + marker}
    if drones:
        files["survey/drones.txt"] = "\n".join("%s %s %s %s" % (d["key"], d.get("lat"), d.get("lon"), d.get("operator_id", "")) for d in drones) + "\n"
    if WIFI.baseline and cfg("ID_MAC", "show").lower() == "show" and cfg("ID_SSID", "show").lower() == "show":
        files["survey/baseline.json"] = json.dumps(WIFI.baseline, indent=1)
    manifest = ['<MissionPackageManifest version="2">', " <Configuration>",
                '  <Parameter name="uid" value="%s"/>' % uuid.uuid4(), '  <Parameter name="name" value="%s"/>' % x(name),
                '  <Parameter name="onReceiveDelete" value="false"/>', " </Configuration>", " <Contents>"]
    for f in sorted(files):
        manifest.append('  <Content ignore="false" zipEntry="%s"><Parameter name="uid" value="%s"/></Content>' % (f, muid))
    manifest += [" </Contents>", "</MissionPackageManifest>"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("MANIFEST/manifest.xml", "\n".join(manifest) + "\n")
        for f, t in sorted(files.items()):
            z.writestr(f, t)
    data = buf.getvalue()
    os.makedirs(LOOT, exist_ok=True)
    with open(os.path.join(LOOT, name + ".zip"), "wb") as fh:
        fh.write(data)
    return name + ".zip", data, marker


def marti_upload(name, data):
    """Upload a data package to the TAK Server (Marti API) -> download URL."""
    tls = cfg("TAK_PROTO") == "tls"
    base = "%s://%s:%s" % ("https" if tls else "http", cfg("TAK_HOST"), cfg("API_PORT", "8443" if tls else "8080"))
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_cert_chain(os.path.join(CERTS, "client.pem"))
        ca = os.path.join(CERTS, "ca.pem")
        ctx.check_hostname = False
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
    h = hashlib.sha256(data).hexdigest()
    bnd = "----CoconutTAK" + uuid.uuid4().hex
    body = ("--%s\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"%s\"\r\n"
            "Content-Type: application/x-zip-compressed\r\n\r\n" % (bnd, name)).encode() + data + ("\r\n--%s--\r\n" % bnd).encode()
    q = urllib.parse.urlencode({"hash": h, "filename": name, "creatorUid": my_uid()})
    req = urllib.request.Request("%s/Marti/sync/missionupload?%s" % (base, q), data=body,
                                 headers={"Content-Type": "multipart/form-data; boundary=" + bnd})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
            url = r.read().decode("utf-8", "replace").strip()
    except urllib.error.HTTPError as e:
        raise RuntimeError("TAK Server refused the upload: HTTP %d" % e.code)
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError("cannot reach the TAK Server API (%s): %s" % (base, getattr(e, "reason", e)))
    if not url.startswith("http"):
        url = "%s/Marti/sync/content?hash=%s" % (base, h)
    try:   # list it in the server's Data Packages
        urllib.request.urlopen(urllib.request.Request("%s/Marti/api/sync/metadata/%s/tool" % (base, h), data=b"public",
                                                      method="PUT", headers={"Content-Type": "text/plain"}), context=ctx, timeout=30).read()
    except Exception:
        pass
    return url, h


def survey_send(to):
    """to: '' = everyone, 'upload' = server only, or a callsign."""
    if to and to != "upload":
        with SL:
            if not any(c["callsign"] == to for c in S["contacts"].values()):
                raise RuntimeError("no TAK contact called %s" % to)
    name, data, marker = survey_build()
    url, h = marti_upload(name, data)
    TAK.send(marker, queue=True)
    if to == "upload":
        log("survey %s uploaded to the TAK Server" % name)
        return "%s uploaded to the TAK Server's data packages" % name
    dest, dest_uid = "", None
    if to:
        with SL:
            dest_uid = next((u for u, c in S["contacts"].items() if c["callsign"] == to), None)
        if not dest_uid:
            raise RuntimeError("no TAK contact called %s" % to)
        dest = '<marti><dest callsign="%s"/></marti>' % x(to)
    p = S["pos"]
    ev = (ev_open(str(uuid.uuid4()), "b-f-t-r", 600) + point_xml(p["lat"], p["lon"], p["ce"]) + "<detail>"
          + '<fileshare filename="%s" senderUrl="%s" sizeInBytes="%d" sha256="%s" senderUid="%s" senderCallsign="%s" name="%s"/>'
          % (x(name), x(url), len(data), h, x(my_uid()), x(cfg("CALLSIGN")), x(name[:-4]))
          + '<ackrequest uid="%s" ackrequested="true" tag="%s"/>%s</detail></event>' % (uuid.uuid4(), x(name[:-4]), dest))
    TAK.send(ev, queue=True)
    log("survey %s sent to %s" % (name, to or "everyone"))
    return "%s sent to %s" % (name, to or "everyone")
TILE_SOURCES = {
    "usgs_topo": ("USGS Topo", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSTopo/MapServer/tile/{z}/{y}/{x}", 16, True),
    "usgs_imagery": ("USGS Imagery", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryOnly/MapServer/tile/{z}/{y}/{x}", 16, True),
    "usgs_hybrid": ("USGS Imagery + Topo", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryTopo/MapServer/tile/{z}/{y}/{x}", 16, True),
    "osm": ("OpenStreetMap (live only)", "https://tile.openstreetmap.org/{z}/{x}/{y}.png", 19, False),
}


class Tiles:
    def __init__(self):
        self.job = None
        self.lock = threading.Lock()
        self.size = None

    def root(self):
        return os.path.join(BASE, "tiles")

    def path(self, src, z, x_, y):
        return os.path.join(self.root(), src, str(z), str(x_), "%d.tile" % y)

    def fetch(self, src, z, x_, y):
        name, url, maxz, _ = TILE_SOURCES[src]
        req = urllib.request.Request(url.format(z=z, x=x_, y=y), headers={"User-Agent": "CoconutTAK/%s" % VERSION})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = r.read()
        if len(data) < 64:
            raise ValueError("empty tile")
        fp = self.path(src, z, x_, y)
        if self.size is None or self.size < cfgi("TILE_CACHE_MB", 500) * 1048576:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            tmp = "%s.%d.tmp" % (fp, threading.get_ident())
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, fp)
            if self.size is not None:
                self.size += len(data)
        return data

    def get(self, src, z, x_, y):
        if src not in TILE_SOURCES or z > TILE_SOURCES[src][2]:
            return None
        fp = self.path(src, z, x_, y)
        if os.path.exists(fp):
            return open(fp, "rb").read()
        try:
            return self.fetch(src, z, x_, y)
        except Exception:
            return None

    def measure(self):
        total = n = 0
        for d, _, fs in os.walk(self.root()):
            for f in fs:
                total += os.path.getsize(os.path.join(d, f))
                n += 1
        self.size = total
        self.count = n
        return total

    @staticmethod
    def tile_range(s_, w, n, e, z):
        def xy(lat, lon):
            lat = max(-85.05, min(85.05, lat))
            k = 2 ** z
            xt = int((lon + 180) / 360 * k)
            yt = int((1 - math.log(math.tan(math.radians(lat)) + 1 / math.cos(math.radians(lat))) / math.pi) / 2 * k)
            return min(k - 1, max(0, xt)), min(k - 1, max(0, yt))
        x0, y0 = xy(n, w)
        x1, y1 = xy(s_, e)
        return x0, x1, y0, y1

    def plan(self, b, zmin, zmax):
        total = 0
        for z in range(zmin, zmax + 1):
            x0, x1, y0, y1 = self.tile_range(b["s"], b["w"], b["n"], b["e"], z)
            total += (x1 - x0 + 1) * (y1 - y0 + 1)
        return total

    def download(self, src, b, zmin, zmax):
        if src not in TILE_SOURCES or not TILE_SOURCES[src][3]:
            raise RuntimeError("%s can't be saved for offline use - pick a USGS map" % TILE_SOURCES.get(src, ("that map",))[0])
        zmax = min(zmax, TILE_SOURCES[src][2])
        n = self.plan(b, zmin, zmax)
        if n > cfgi("TILE_MAX_DOWNLOAD", 20000):
            raise RuntimeError("that is %d tiles - zoom in, or lower the top zoom (limit TILE_MAX_DOWNLOAD %s)" % (n, cfg("TILE_MAX_DOWNLOAD")))
        with self.lock:
            if self.job and self.job.get("running"):
                raise RuntimeError("a map download is already running")
            self.job = {"running": True, "total": n, "done": 0, "saved": 0, "failed": 0, "src": src, "started": time.time()}
        self.measure()
        threading.Thread(target=self._run, args=(src, b, zmin, zmax), daemon=True).start()
        return "saving %d tiles of %s for offline use" % (n, TILE_SOURCES[src][0])

    def _run(self, src, b, zmin, zmax):
        j = self.job
        try:
            for z in range(zmin, zmax + 1):
                x0, x1, y0, y1 = self.tile_range(b["s"], b["w"], b["n"], b["e"], z)
                for x_ in range(x0, x1 + 1):
                    for y in range(y0, y1 + 1):
                        if not j.get("running"):
                            return
                        if not os.path.exists(self.path(src, z, x_, y)):
                            if self.size is not None and self.size >= cfgi("TILE_CACHE_MB", 500) * 1048576:
                                j["error"] = "tile cache is full (TILE_CACHE_MB)"
                                return
                            try:
                                self.fetch(src, z, x_, y)
                                j["saved"] += 1
                            except Exception:
                                j["failed"] += 1
                            time.sleep(0.05)
                        j["done"] += 1
        finally:
            j["running"] = False
            j["finished"] = time.time()
            log("map download: %d saved, %d failed, %d already there" % (j["saved"], j["failed"], j["done"] - j["saved"] - j["failed"]))

    def clear(self):
        shutil.rmtree(self.root(), ignore_errors=True)
        self.size = 0
        return "tile cache cleared"

    def status(self):
        if self.size is None:
            threading.Thread(target=self.measure, daemon=True).start()
            self.size = 0
        return {"root": self.root(), "mb": round((self.size or 0) / 1048576.0, 1), "limit_mb": cfgi("TILE_CACHE_MB", 500),
                "job": self.job, "sources": {k: v[0] for k, v in TILE_SOURCES.items()}, "source": cfg("MAP_SOURCE", "usgs_topo"),
                "offline_ok": {k: v[3] for k, v in TILE_SOURCES.items()}}


TILES = Tiles()
SESSIONS = {}


def hash_pw(pw, salt=None):
    salt = salt or binascii.hexlify(os.urandom(8)).decode()
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 60000)
    return "pbkdf2$%s$%s" % (salt, binascii.hexlify(h).decode())


def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hash_pw(pw, salt), stored)
    except ValueError:
        return False



COT_TYPE_RE = re.compile(r"^a-[fhunpsajkox]-[A-Z](-[A-Za-z0-9]+)*$")
TEAM_COLORS = ["White", "Yellow", "Orange", "Magenta", "Red", "Maroon", "Purple", "Dark Blue", "Blue", "Cyan",
               "Teal", "Green", "Dark Green", "Brown"]


def team_name(v):
    """ATAK's spelling of a team color, whatever the case or hyphens: "dark-blue" -> "Dark Blue"."""
    v = (v or "").strip()
    key = re.sub(r"[\s_-]+", "", v).lower()
    for n in TEAM_COLORS:
        if n.replace(" ", "").lower() == key:
            return n
    return v



def queue_len():
    try:
        return sum(1 for _ in open(QUEUE))
    except OSError:
        return 0


def dist_brg(a1, o1, a2, o2):
    r = 6371000.0
    p1, p2 = math.radians(a1), math.radians(a2)
    dp, dl = p2 - p1, math.radians(o2 - o1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    d = 2 * r * math.asin(min(1, math.sqrt(a)))
    b = math.degrees(math.atan2(math.sin(dl) * math.cos(p2), math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)))
    return round(d), round((b + 360) % 360)

def state_json():
    DEVS = devices()
    with SL:
        now = time.time()
        p = S["pos"]
        contacts = []
        for u, c in S["contacts"].items():
            d = dict(c, uid=u, age=int(now - c["time"]))
            if p["lat"] is not None:
                d["dist"], d["brg"] = dist_brg(p["lat"], p["lon"], c["lat"], c["lon"])
            contacts.append(d)
        contacts.sort(key=lambda c: c.get("dist", 0))
        own = set(s.strip() for s in cfg("OWN_SSIDS").split(",") if s.strip())
        ownb = WIFI.own_bssids()
        aps = sorted((dict(a, label=DEVS.get(b, {}).get("name", ""), watch=DEVS.get(b, {}).get("watch", False), mine=a.get("ssid") in own,
                           twin=bool(a.get("ssid") in own and ownb and b not in ownb))
                      for b, a in S["aps"].items()), key=lambda a: (-(a.get("sig") or -127)))
        clients = sorted((dict(c, mac=m, label=DEVS.get(m, {}).get("name", ""), watch=DEVS.get(m, {}).get("watch", False),
                               ap=S["aps"].get(c.get("bssid") or "", {}).get("ssid", ""), missing=bool(S["net"].get("missing", {}).get(m)))
                          for m, c in S["clients"].items() if not c.get("random") or now - c["last"] < 300 or DEVS.get(m)),
                         key=lambda c: (c.get("random", False), -c["last"]))
        chans = {str(k): v for k, v in S["channels"].items()}
        drones = [dict(d, key=k, age=int(now - d["last"])) for k, d in S["drones"].items()]
        out = {"version": VERSION, "os": OS_NAME, "callsign": cfg("CALLSIGN"), "uid": my_uid(), "now": now,
               "uptime": now - S["started"], "tak": dict(S["tak"], host=cfg("TAK_HOST"), port=cfg("TAK_PORT"),
                                                         proto=cfg("TAK_PROTO"), queued=queue_len()),
               "pos": p, "gps": S["gps"], "status": S["status"], "contacts": contacts[:500],
               "chat": S["chat"][-150:], "unread": S["unread"], "dm_targets": sorted(dm_targets(), key=lambda n: n.lower()),
               "team_colors": TEAM_COLORS, "alerts": S["alerts"][-100:][::-1],
               "radio": dict(S["radio"]), "channels": chans, "net": dict(S["net"]), "capture": S["capture"],
               "aps": aps[:1500], "clients": clients[:1500], "clients_total": len(S["clients"]), "drones": drones,
               "own_ssids": sorted(own), "devices": DEVS, "cert": S.get("cert", {}), "alert_kinds": ALERT_KINDS, "quiet": in_quiet_hours(),
               "tiles": TILES.status(), "sites": sites(), "status_text": status_text(),
               "certs": {f: os.path.exists(os.path.join(CERTS, f)) for f in ("client.pem", "ca.pem")}}
    return json.dumps(out, default=str).encode()


SECRET_KEYS = {"WEB_PASS_HASH", "CLIENT_PASSWORD", "CA_PASSWORD", "KISMET_PASSWORD", "KISMET_APIKEY"}


def action(a, d):
    if a == "chat":
        text = (d.get("text") or "").strip()[:1000]
        if not text:
            raise RuntimeError("empty message")
        ok = chat_send(text, d.get("to") or None)
        return "sent" if ok else "queued (TAK offline)"
    if a == "chat_read":
        with SL:
            S["unread"] = 0
        return "ok"
    if a == "chat_delete":
        return chat_delete(str(d.get("id") or "") or None, d.get("time"))
    if a == "chat_clear":
        with SL:
            S["chat"] = []
            S["unread"] = 0
        save_state()
        return "chat cleared"
    if a == "accept":
        return WIFI.accept_all()
    if a == "relearn":
        return WIFI.relearn()
    if a == "own_ssid":
        ssid = str(d.get("ssid") or "").strip()
        if not ssid or "," in ssid:
            raise RuntimeError("a network name without commas")
        own = [s.strip() for s in cfg("OWN_SSIDS").split(",") if s.strip()]
        if d.get("on") and ssid not in own:
            own.append(ssid)
        elif not d.get("on") and ssid in own:
            own.remove(ssid)
        cfg_set({"OWN_SSIDS": ",".join(own)})
        return "guarding %s" % (", ".join(own) or "no networks")
    if a == "restart_radio":
        RADIO.restart()
        return "restarting the Coconut source"
    if a == "list_coconuts":
        ok, out = list_coconuts()
        return out
    if a == "clear_alerts":
        with SL:
            S["alerts"] = []
        save_state()
        return "cleared"
    if a == "test_alert":
        raise_alert("test", "warning", "Test alert", "This is a CoconutTAK test alert.", key=None)
        return "sent"
    if a == "reconnect":
        TAK.reconnect()
        return "reconnecting"
    if a == "send_sa":
        locate()
        return "sent" if TAK.send(sa_event()) else "TAK offline"
    if a == "set_pos":
        lat, lon = float(d["lat"]), float(d["lon"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise RuntimeError("bad coordinates")
        ch = {"MANUAL_LAT": "%.7f" % lat, "MANUAL_LON": "%.7f" % lon}
        if d.get("site"):
            save_site(d["site"].strip()[:40], lat, lon)
            ch = {"SITE": d["site"].strip()[:40], "LOC_MODE": "site"}
        elif cfg("LOC_MODE") not in ("manual", "auto"):
            ch["LOC_MODE"] = "manual"
        cfg_set(ch)
        locate()
        TAK.send(sa_event())
        return "location set"
    if a == "enroll":
        enroll(d.get("user", ""), d.get("password", ""))
        return "enrolled"
    if a == "set_password":
        pw = d.get("password", "")
        if len(pw) < 8:
            raise RuntimeError("use at least 8 characters")
        cfg_set({"WEB_PASS_HASH": hash_pw(pw)})
        return "password changed"
    if a == "set_device":
        e = set_device(d.get("mac", ""), d.get("name"), d.get("watch"))
        return "saved %s" % (e.get("name") or d.get("mac"))
    if a == "capture":
        return REC.start(d.get("seconds"), "web console")
    if a == "capture_stop":
        return REC.stop()
    if a == "capture_delete":
        return REC.delete(d.get("name", ""))
    if a == "send_survey":
        return survey_send((d.get("to") or "").strip())
    if a == "tiles_download":
        b = {k: float(d["bounds"][k]) for k in ("s", "w", "n", "e")}
        return TILES.download(d.get("src") or cfg("MAP_SOURCE"), b, int(d.get("zmin", 1)), int(d.get("zmax", 15)))
    if a == "tiles_plan":
        b = {k: float(d["bounds"][k]) for k in ("s", "w", "n", "e")}
        src = d.get("src") or cfg("MAP_SOURCE")
        return "%d tiles" % TILES.plan(b, int(d.get("zmin", 1)), min(int(d.get("zmax", 15)), TILE_SOURCES.get(src, ("", "", 16))[2]))
    if a == "tiles_stop":
        if TILES.job:
            TILES.job["running"] = False
        return "stopping"
    if a == "tiles_clear":
        return TILES.clear()
    if a == "restore_certs":
        return restore_certs()
    if a == "diagnose":
        return "\n".join(diagnose())
    raise RuntimeError("unknown action")

def diagnose():
    """Step-by-step TAK connection check for the Setup page."""
    host, port, proto = cfg("TAK_HOST"), cfgi("TAK_PORT", 8089), cfg("TAK_PROTO", "tls").lower()
    out = ["Server: %s:%d (%s)" % (host, port, proto)]
    out.append("DNS servers: %s" % (", ".join(re.findall(r"^nameserver\s+(\S+)", rd("/etc/resolv.conf"), re.M)) or "none in /etc/resolv.conf"))
    try:
        socket.inet_aton(host)
        ips = [host]
        out.append("1. DNS: %s is an IP address - no lookup needed" % host)
    except OSError:
        detail = []
        for fam, name in ((socket.AF_UNSPEC, "any"), (socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
            try:
                r = _getaddrinfo(host, port, fam, socket.SOCK_STREAM)
                detail.append("%s ok (%s)" % (name, r[0][4][0]))
            except socket.gaierror as e:
                detail.append("%s failed (%s)" % (name, e.strerror or e))
        ns = _nslookup(host)
        detail.append("nslookup %s" % (ns[0] if ns else "failed"))
        try:
            ips = [ai[4][0] for ai in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)]
            out.append("1. DNS: OK -> %s  [%s]" % (ips[0], "; ".join(detail)))
        except socket.gaierror as e:
            out.append("1. DNS: FAILED - %s  [%s]. Check the server name's spelling first, then try the server's IP address, or check this computer's DNS settings." % (e, "; ".join(detail)))
            return out
    if proto == "udp":
        out.append("2. UDP: send-only, nothing to test")
        return out
    try:
        t0 = time.time()
        raw = socket.create_connection((host, port), timeout=10)
        out.append("2. TCP %d: OK (%d ms, from %s)" % (port, (time.time() - t0) * 1000, raw.getsockname()[0]))
    except OSError as e:
        out.append("2. TCP %d: FAILED - %s. Check the port, a firewall, or the route (VPN?)." % (port, e))
        return out
    if proto != "tls":
        raw.close()
        out.append("3. TLS: not used (tcp)")
        return out
    client, ca = os.path.join(CERTS, "client.pem"), os.path.join(CERTS, "ca.pem")
    if not os.path.exists(client):
        raw.close()
        out.append("3. TLS: no client certificate loaded")
        return out
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            ctx.load_cert_chain(client)
            out.append("3a. Client certificate file: OK (%s)" % pem_summary(client))
        except (ssl.SSLError, OSError) as e:
            out.append("3a. Client certificate file: BROKEN - %s (%s). Re-import it, or Restore previous certificates." % (e, pem_summary(client)))
            raw.close()
            return out
        if os.path.exists(ca):
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(ca)
                out.append("3b. Truststore file: OK (%s)" % pem_summary(ca))
            except (ssl.SSLError, OSError) as e:
                out.append("3b. Truststore file: BROKEN - %s (%s). Re-import it, or Restore previous certificates." % (e, pem_summary(ca)))
                raw.close()
                return out
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.check_hostname = cfgb("TAK_VERIFY_HOST")
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        peer = s.getpeercert(binary_form=False) or {}
        subj = ", ".join("%s=%s" % kv for rdn in peer.get("subject", ()) for kv in rdn)
        out.append("3. TLS: OK (%s, server cert %s%s)" % (s.version(), subj or "not checked", "" if os.path.exists(ca) else ", truststore not loaded"))
        s.settimeout(3)
        try:
            data = s.recv(4096)
            out.append("4. Server accepted the client certificate%s" % (" and sent data" if data else ""))
        except socket.timeout:
            out.append("4. Server accepted the client certificate (connection held open)")
        except (ssl.SSLError, OSError) as e:
            out.append("4. Server REJECTED the client certificate: %s (wrong CA / revoked / not enrolled?)" % e)
        s.close()
    except ssl.SSLCertVerificationError as e:
        out.append("3. TLS: server certificate NOT trusted by the truststore - %s (wrong truststore, or turn TAK_VERIFY_HOST off)" % e.verify_message)
    except (ssl.SSLError, OSError) as e:
        out.append("3. TLS: FAILED - %s" % e)
    return out
class Web(BaseHTTPRequestHandler):
    server_version = "CoconutTAK"
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/json", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if not any(k == "Cache-Control" for k, _ in extra):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def session(self):
        m = re.search(r"pt_session=([0-9a-f]{32})", self.headers.get("Cookie", ""))
        s = m and SESSIONS.get(m.group(1))
        return bool(s and s > time.time())

    def body(self, limit=64 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise RuntimeError("too large")
        return self.rfile.read(n)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self.send(200, open(os.path.join(APP, "index.html"), "rb").read(), "text/html; charset=utf-8")
        if path == "/api/state":
            if not self.session():
                return self.send(401, b'{"login":true}')
            return self.send(200, state_json())
        if path == "/api/cfg":
            if not self.session():
                return self.send(401, b'{"login":true}')
            with CFG_LOCK:
                c = [{"key": k, "value": ("" if k in SECRET_KEYS and CFG.get(k) else CFG.get(k, v)) if v is not None else None,
                      "set": bool(CFG.get(k)), "secret": k in SECRET_KEYS, "section": v is None} for k, v in DEFAULTS]
            return self.send(200, json.dumps(c).encode())
        if path.startswith("/static/") and re.match(r"^/static/[a-z0-9_.-]+$", path):
            fp = os.path.join(APP, "static", path[8:])
            if os.path.exists(fp):
                ctype = "text/css" if fp.endswith(".css") else "application/javascript"
                return self.send(200, open(fp, "rb").read(), ctype, extra=[("Cache-Control", "max-age=86400")])
            return self.send(404, b"")
        m = re.match(r"^/tiles/([a-z_]+)/(\d+)/(\d+)/(\d+)$", path)
        if m:
            if not self.session():
                return self.send(401, b"")
            data = TILES.get(m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)))
            if data is None:
                return self.send(404, b"")
            ctype = "image/png" if data[:4] == b"\x89PNG" else "image/jpeg"
            return self.send(200, data, ctype)
        if path == "/api/survey":
            if not self.session():
                return self.send(401, b'{"login":true}')
            fname, body, _ = survey_build()
            return self.send(200, body, "application/octet-stream",
                             extra=[("Content-Disposition", 'attachment; filename="%s"' % fname)])
        m = re.match(r"^/api/capture/(coconut-\d{8}-\d{6}\.pcap)$", path)
        if m:
            if not self.session():
                return self.send(401, b'{"login":true}')
            fp = os.path.join(CAPTURES, m.group(1))
            if not os.path.exists(fp):
                return self.send(404, b'{"error":"not found"}')
            with open(fp, "rb") as fh:
                return self.send(200, fh.read(), "application/vnd.tcpdump.pcap",
                                 extra=[("Content-Disposition", 'attachment; filename="%s"' % m.group(1))])
        if path == "/api/log":
            if not self.session():
                return self.send(401, b'{"login":true}')
            with LOG_LOCK:
                return self.send(200, "\n".join(LOGQ[-250:]).encode(), "text/plain; charset=utf-8")
        self.send(404, b'{"error":"not found"}')

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            if path == "/api/login":
                d = json.loads(self.body() or b"{}")
                time.sleep(0.5)
                if check_pw(d.get("password", ""), cfg("WEB_PASS_HASH")):
                    sid = binascii.hexlify(os.urandom(16)).decode()
                    SESSIONS[sid] = time.time() + 12 * 3600
                    return self.send(200, b'{"ok":true}', extra=[("Set-Cookie", "pt_session=%s; HttpOnly; SameSite=Strict; Path=/" % sid)])
                log("web login failed from %s" % self.client_address[0], "warning")
                return self.send(403, b'{"error":"wrong password"}')
            if not self.session():
                return self.send(401, b'{"login":true}')
            if self.headers.get("X-CT") != "1":
                return self.send(403, b'{"error":"missing header"}')
            if path == "/api/logout":
                m = re.search(r"pt_session=([0-9a-f]{32})", self.headers.get("Cookie", ""))
                if m:
                    SESSIONS.pop(m.group(1), None)
                return self.send(200, b'{"ok":true}')
            if path == "/api/action":
                d = json.loads(self.body() or b"{}")
                return self.send(200, json.dumps({"ok": True, "msg": action(d.get("action"), d)}).encode())
            if path == "/api/cfg":
                d = json.loads(self.body() or b"{}")
                known = {k for k, v in DEFAULTS if v is not None} - {"WEB_PASS_HASH", "UID"}
                ch = {k: v for k, v in d.items() if k in known and not (k in SECRET_KEYS and v == "")}
                # the Settings form sends every value: keep only the ones that really changed
                ch = {k: v for k, v in ch.items() if str(v).strip() != str(cfg(k, "")).strip()}
                if "COT_TYPE" in ch:
                    ch["COT_TYPE"] = (ch["COT_TYPE"] or "").strip() or "a-f-G-E-S"
                    # only check a value that changed, so an older saved value never blocks other settings
                    if ch["COT_TYPE"] != cfg("COT_TYPE") and not COT_TYPE_RE.match(ch["COT_TYPE"]):
                        raise RuntimeError("marker type: a CoT type like a-f-G-E-S (a-, affiliation, -G or another dimension, then the rest)")
                if "TEAM" in ch:
                    ch["TEAM"] = team_name(ch["TEAM"])
                    if ch["TEAM"] != team_name(cfg("TEAM")) and ch["TEAM"] not in TEAM_COLORS:
                        raise RuntimeError("team color: one of " + ", ".join(TEAM_COLORS))
                cfg_set(ch)
                if set(ch) & {"TAK_HOST", "TAK_PORT", "TAK_PROTO", "TAK_VERIFY_HOST"}:
                    TAK.reconnect()
                if set(ch) & {"SOURCE", "COCONUT_TOOL", "COCONUT_DEVICE", "COCONUT_PARTIAL", "COCONUT_LEDS", "COCONUT_STREAM", "KISMET_URL",
                              "KISMET_USER", "KISMET_PASSWORD", "KISMET_APIKEY"}:
                    RADIO.restart()
                if set(ch) & {"COT_TYPE", "TEAM", "ROLE", "CALLSIGN"}:
                    threading.Thread(target=lambda: TAK.send(sa_event()), daemon=True).start()
                if ch:
                    log("settings changed in the web console: %s" % ", ".join(sorted(ch)))
                return self.send(200, json.dumps({"ok": True, "msg": "saved %d setting(s)" % len(ch)}).encode())
            if path == "/api/upload":
                name = os.path.basename(self.headers.get("X-Filename", "upload.bin"))
                name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80]
                if not name.lower().endswith((".zip", ".p12", ".pfx", ".pem", ".key")):
                    raise RuntimeError("upload a .zip connection package, .p12, .pem or .key")
                data = self.body(limit=8 * 1024 * 1024)
                dest = os.path.join(CERTS, name)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                msg = "saved %s" % os.path.basename(dest)
                def hdr(k):
                    v = self.headers.get(k) or ""
                    return urllib.request.unquote(v) if v else None
                pw = hdr("X-Cert-Password")
                kind = (self.headers.get("X-Cert-Kind") or "").lower()
                if name.lower().endswith(".zip"):
                    import_package(dest, hdr("X-Client-Password"), hdr("X-CA-Password"))
                    TAK.reconnect()
                    msg = "connection package imported"
                elif name.lower().endswith((".p12", ".pfx")):
                    kind = kind if kind in ("client", "ca") else cert_kind(name)
                    setting = "CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"
                    try:
                        used = p12_to_pem(dest, os.path.join(CERTS, kind + ".pem"), [pw, cfg(setting), "atakatak"],
                                          nokeys=(kind == "ca"))
                    except Exception:
                        os.unlink(dest)
                        raise
                    os.makedirs(os.path.join(CERTS, "imported"), exist_ok=True)
                    os.replace(dest, os.path.join(CERTS, "imported", name))
                    cfg_set({setting: used})
                    TAK.reconnect()
                    msg = "%s imported" % ("client certificate" if kind == "client" else "truststore")
                elif name.lower().endswith((".pem", ".key")):
                    if kind in ("client", "ca") and name.lower().endswith(".pem"):
                        text = open(dest).read()
                        os.unlink(dest)
                        save_cert_files(**{kind: text}, why=name)
                        msg = "saved as %s.pem" % kind
                    TAK.reconnect()
                return self.send(200, json.dumps({"ok": True, "msg": msg}).encode())
            self.send(404, b'{"error":"not found"}')
        except Exception as e:
            log("web %s: %s" % (path, e), "warning")
            self.send(400, json.dumps({"ok": False, "error": str(e)}).encode())


class WebServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def web_run():
    if not cfgb("WEB"):
        return
    port = cfgi("WEB_PORT", 8484)
    try:
        srv = WebServer((cfg("WEB_BIND", "0.0.0.0"), port), Web)
    except OSError as e:
        log("web console could not use port %d: %s" % (port, e), "error")
        notify("error", "Web console port %d busy: %s" % (port, e))
        return
    scheme = "http"
    if cfgb("WEB_TLS") and have("openssl"):
        crt, key = os.path.join(BASE, "web.crt"), os.path.join(BASE, "web.key")
        if not os.path.exists(crt):
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=CoconutTAK",
                 "-keyout", key, "-out", crt], 120)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    WEB_URL["url"] = "%s://%s:%d" % (scheme, socket.gethostname(), port)
    log("web console on %s://localhost:%d and %s (all interfaces: %s)" % (scheme, port, WEB_URL["url"], cfg("WEB_BIND")))
    srv.serve_forever()
def first_run_password():
    if cfg("WEB_PASS_HASH"):
        return
    pw = "".join(random.SystemRandom().choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(10))
    cfg_set({"WEB_PASS_HASH": hash_pw(pw)})
    with open(os.path.join(BASE, "web-password.txt"), "w") as fh:
        fh.write("CoconutTAK web console first password: %s\nChange it in Setup > Web password, then delete this file.\n" % pw)
    os.chmod(os.path.join(BASE, "web-password.txt"), 0o600)
    notify("info", "Web console on port %s - first password: %s (change it in Setup)" % (cfg("WEB_PORT"), pw))
    log("web console first password written to %s/web-password.txt" % BASE)

WEB_URL = {"url": ""}


# ----------------------------------------------------------------------------------------------
def banner():
    print("=" * 66)
    print("  CoconutTAK %s - Hak5 WiFi Coconut on TAK (%s, Python %s)" % (VERSION, OS_NAME, sys.version.split()[0]))
    print("  Data folder: %s" % BASE)
    print("  Stop with Ctrl+C. Listen only: CoconutTAK never transmits.")
    print("=" * 66, flush=True)


def cli(argv):
    """coconuttak.py --list | --version | --help. -> exit code, or None to run normally."""
    if not argv:
        return None
    a = argv[0].lower().lstrip("-")
    if a in ("version", "v"):
        print("CoconutTAK %s" % VERSION)
        return 0
    if a in ("help", "h", "?"):
        print("CoconutTAK %s\n  (no option)  run CoconutTAK (web console on port %s)\n  --list       find Hak5's wifi_coconut tool and list the Coconuts plugged in"
              "\n  --version" % (VERSION, cfg("WEB_PORT")))
        return 0
    if a in ("list", "find"):
        tool = find_tool()
        print("wifi_coconut tool: %s" % (tool or "NOT FOUND (put it next to coconuttak.py or set COCONUT_TOOL)"))
        if not tool:
            return 2
        if not IS_WIN and not is_admin():
            print("Run with sudo: the Coconut needs root for USB access.")
            return 3
        ok, out = list_coconuts()
        print(out)
        return 0 if ok else 1
    print("Unknown option %s - try --help" % argv[0])
    return 1


def main():
    for d in (BASE, CERTS, LOGS, BASELINES, LOOT):
        os.makedirs(d, exist_ok=True)
    try:
        os.chmod(CERTS, 0o700)
    except OSError:
        pass
    cfg_load()
    rc = cli(sys.argv[1:])
    if rc is not None:
        sys.exit(rc)
    banner()
    load_state()
    log("%s %s starting on %s %s (python %s)" % (PRODUCT, VERSION, OS_NAME, socket.gethostname(), sys.version.split()[0]))
    first_run_password()
    status_collect()
    scan_certs()
    locate()
    REC.cleanup()
    WIFI.load_baseline()
    WIFI.resume_lost()
    for target in (web_run, TAK.run, TAK.watchdog, sa_loop, housekeeping, Gps().run, RADIO.run, WIFI.run):
        threading.Thread(target=target, daemon=True, name=target.__name__).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log("stopping (Ctrl+C)")
    finally:
        RADIO.stopping = True
        save_state()
        WIFI.save_baseline()
        REC.stop("CoconutTAK stopped")
        RADIO.close()


if __name__ == "__main__":
    main()
