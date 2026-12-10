"""SANS Internet Storm Center (ISC) / DShield: what the Internet is attacking right now.

API: https://isc.sans.edu/api/ . Terms (read 2026-12-10): no authentication, no strict rate limit;
on HTTP 429 stop for 5 minutes (honour Retry-After); a custom User-Agent is required ("default"
agents are blocked; ISC asks for contact details in it); do not resell the data; data licence
CC BY-NC-SA 4.0 (attribution, non-commercial, share alike). Red Pill is free and non-commercial
and shows the data with attribution and the same licence.

DShield data changes once a day, so the daily datasets are cached in data/isc_cache.json (on the
data branch with the victim history) and fetched again only on a new UTC day: about 15 requests a
day plus the threat level once per run. ISC says its source lists are unfiltered sensor reports and
must not be used as a blocklist: Red Pill shows them as context, never adds them to the IoC list or
the exports. Python standard library only.
"""
import json, os, re, sys, time, datetime as dt, urllib.error
from .core import get, source, NOW, UA

BASE = "https://isc.sans.edu/api/"
HOME = "https://isc.sans.edu"
LICENSE = "CC BY-NC-SA 4.0"
CACHE = "data/isc_cache.json"
# ISC asks for contact details in the User-Agent. A fork can set ISC_CONTACT (an email or URL);
# without it a generic project agent is sent.
_CONTACT = os.environ.get("ISC_CONTACT", "").strip()
_UA = f"{UA} SANS-ISC-client" + (f" ({_CONTACT})" if _CONTACT else "")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Common services by port, so the table reads without a lookup per port.
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP alt", 110: "POP3",
            111: "RPC", 123: "NTP", 135: "MS RPC", 137: "NetBIOS", 139: "NetBIOS/SMB", 143: "IMAP", 161: "SNMP",
            389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 502: "Modbus", 587: "SMTP submission",
            631: "IPP", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MS SQL", 1521: "Oracle DB",
            1723: "PPTP", 1883: "MQTT", 1900: "SSDP/UPnP", 2222: "SSH alt", 2323: "Telnet alt", 2375: "Docker API",
            3128: "HTTP proxy", 3306: "MySQL", 3389: "RDP", 4444: "Metasploit default", 5060: "SIP", 5432: "PostgreSQL",
            5555: "Android ADB", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 6881: "BitTorrent", 7547: "TR-069 (CWMP)",
            8000: "HTTP alt", 8080: "HTTP proxy/alt", 8081: "HTTP alt", 8088: "HTTP alt", 8443: "HTTPS alt",
            8728: "MikroTik API", 8888: "HTTP alt", 9000: "HTTP alt / PHP-FPM", 9100: "Printer (JetDirect)",
            9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached", 27017: "MongoDB", 37215: "Huawei HG532 UPnP",
            49152: "UPnP", 52869: "Realtek UPnP", 60001: "IoT web"}

# ISC threat-feed names that mark an IP as a known Internet research scanner (not an attacker).
RESEARCH = re.compile(r"shodan|censys|shadowserver|binaryedge|recyber|onyphe|rapid7|sonar|stretchoid|internetcensus|"
                      r"alphastrike|arbor|blindferret|criminalip|leakix|driftnet|bitsight|modat|academy|research", re.I)

class RateLimited(Exception):
    pass

def _get(path):
    """One API call (JSON). A 429 stops every ISC call for the rest of this run, as ISC asks."""
    try:
        return json.loads(get(BASE + path + ("&" if "?" in path else "?") + "json", timeout=60,
                              headers={"User-Agent": _UA, "Accept": "application/json"}))
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RateLimited(f"HTTP 429, retry after {e.headers.get('Retry-After') or '300'} s")
        raise

def _rows(js):
    """ISC returns lists, or dicts keyed "0", "1"... with metadata next to them."""
    if isinstance(js, list):
        return [r for r in js if isinstance(r, dict)]
    if isinstance(js, dict):
        return [v for k, v in sorted(js.items(), key=lambda kv: int(kv[0]) if str(kv[0]).isdigit() else 1e9)
                if str(k).isdigit() and isinstance(v, dict)]
    return []

def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0

def _load_cache():
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}

def _save_cache(c):
    try:
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(c, f, separators=(",", ":"))
    except OSError as e:
        print(f"[warn] SANS ISC cache: {e}", file=sys.stderr)

@source("SANS ISC Infocon", kind="intel", url=f"{HOME}/infocon.html", license=LICENSE, reliability="B")
def infocon():
    st = str((_get("infocon") or {}).get("status") or "").lower()
    return [{"status": st}] if st in ("green", "yellow", "orange", "red") else []

@source("SANS ISC Top ports", kind="intel", url=f"{HOME}/data/port.html", license=LICENSE, reliability="B")
def top_ports(day, week_ago, n=20):
    """Most-attacked ports on `day` (a full UTC day), with the same port a week earlier."""
    cur = _rows(_get(f"topports/records/{n}/{day}"))
    prev = {_int(r.get("targetport")): r for r in _rows(_get(f"topports/records/100/{week_ago}"))}
    prev_rank = {p: _int(r.get("rank")) for p, r in prev.items()}
    out = []
    for r in cur:
        p = _int(r.get("targetport"))
        if not p:
            continue
        w = prev.get(p) or {}
        out.append({"port": p, "service": SERVICES.get(p, ""), "rank": _int(r.get("rank")),
                    "reports": _int(r.get("records")), "sources": _int(r.get("sources")), "targets": _int(r.get("targets")),
                    "reports_prev": _int(w.get("records")) if w else None, "rank_prev": prev_rank.get(p),
                    "url": f"{HOME}/data/port/{p}"})
    return out

@source("SANS ISC Daily summary", kind="intel", url=f"{HOME}/data/", license=LICENSE, reliability="B")
def daily_summary(start, end):
    return [{"date": r.get("date"), "reports": _int(r.get("records") or r.get("reports")),
             "sources": _int(r.get("sources")), "targets": _int(r.get("targets"))}
            for r in _rows(_get(f"dailysummary/{start}/{end}")) if r.get("date")]

@source("SANS ISC Top IPs", kind="intel", url=f"{HOME}/sources.html", license=LICENSE, reliability="B")
def top_ips(n=10):
    """Source IPs that DShield sensors reported most today, with AS, country and ISC threat feeds."""
    out = []
    for r in _rows(_get(f"topips/records/{n}")):
        ip = str(r.get("source") or "").strip()
        if not _IP_RE.match(ip):
            continue
        row = {"ip": ip, "rank": _int(r.get("rank")), "reports": _int(r.get("reports")), "targets": _int(r.get("targets")),
               "as": None, "asname": "", "country": "", "network": "", "feeds": [], "url": f"{HOME}/ipinfo/{ip}"}
        try:
            d = (_get(f"ip/{ip}") or {}).get("ip") or {}
            row.update({"as": d.get("as"), "asname": (d.get("asname") or "")[:80], "country": (d.get("ascountry") or "").upper()[:2],
                        "network": d.get("network") or "", "feeds": sorted((d.get("threatfeeds") or {}).keys())[:12]})
        except RateLimited:
            raise
        except Exception as e:  # the details are an extra: keep the row
            print(f"[warn] SANS ISC ip {ip}: {e}", file=sys.stderr)
        out.append(row)
        time.sleep(1)  # be gentle: one detail request per second
    return out

def isc_data():
    """Everything Red Pill shows from SANS ISC. Daily data is cached for the UTC day."""
    today = NOW.date()
    yday = today - dt.timedelta(days=1)
    cache = _load_cache()
    level = infocon()
    if cache.get("day") != today.isoformat() or not cache.get("ports"):
        try:
            ports = top_ports(yday.isoformat(), (yday - dt.timedelta(days=7)).isoformat())
            daily = daily_summary((today - dt.timedelta(days=15)).isoformat(), yday.isoformat())
            ips = top_ips()
        except RateLimited:
            ports = daily = ips = []
        if ports or daily or ips:
            cache = {"day": today.isoformat(), "ports_day": yday.isoformat(), "ports": ports or cache.get("ports") or [],
                     "daily": daily or cache.get("daily") or [], "ips": ips or cache.get("ips") or [],
                     "fetched": NOW.isoformat().replace("+00:00", "Z")}
            _save_cache(cache)
    if not (level or cache.get("ports") or cache.get("ips")):
        return {}
    return {"infocon": level[0]["status"] if level else "",
            "ports_day": cache.get("ports_day"), "ports": cache.get("ports") or [], "daily": cache.get("daily") or [],
            "ips": cache.get("ips") or [], "fetched": cache.get("fetched"),
            "source": "SANS Internet Storm Center / DShield", "url": HOME, "license": LICENSE,
            "license_url": "https://creativecommons.org/licenses/by-nc-sa/4.0/"}

def research_scanner(feeds):
    """Name of the research-scanner feed an IP is listed in, or ''."""
    return next((f for f in feeds or [] if RESEARCH.search(f)), "")
