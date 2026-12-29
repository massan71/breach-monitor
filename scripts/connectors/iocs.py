"""Indicators of compromise and blocklists (abuse.ch, C2 trackers, phishing, Spamhaus, Tor)."""
import ipaddress, json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.error, urllib.parse
import xml.etree.ElementTree as ET
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

# ---------- C2 infrastructure and blocklists ----------
@source("abuse.ch SSLBL", kind="iocs", url="https://sslbl.abuse.ch")
def sslbl():
    """Malicious SSL certificates (SHA1) used by botnet C2 servers."""
    out = []
    for line in get("https://sslbl.abuse.ch/blacklist/sslblacklist.csv").decode().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        p = line.split(",", 2)
        if len(p) == 3 and iso(p[0]) and iso(p[0]) >= (NOW - dt.timedelta(days=90)).isoformat()[:10]:
            out.append({"type": "sha1 (TLS cert)", "ioc": p[1], "malware": p[2].replace(" C&C", "").strip(), "date": iso(p[0]),
                        "country": "", "status": "C2 certificate", "source": "abuse.ch SSLBL", "url": f"https://sslbl.abuse.ch/ssl-certificates/sha1/{p[1]}/"})
    return out[:300]

@source("Spamhaus DROP", kind="iocs", url="https://www.spamhaus.org/blocklists/do-not-route-or-peer/", reliability="A")
def spamhaus_drop():
    out = []
    for line in get("https://www.spamhaus.org/drop/drop_v4.json").decode().splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("cidr"):
            out.append({"type": "cidr", "ioc": r["cidr"], "malware": "hijacked / criminal netblock", "date": None, "country": "",
                        "status": "do not route", "source": "Spamhaus DROP", "url": f"https://check.spamhaus.org/results/?query={r['cidr'].split('/')[0]}"})
    return out

@source("C2IntelFeeds", kind="iocs", url="https://github.com/drb-ra/C2IntelFeeds", reliability="C")
def c2_intel():
    """Active C2 servers (Cobalt Strike, Sliver, Metasploit…) seen in the last 30 days, from drb-ra/C2IntelFeeds."""
    out = []
    raw = get("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv").decode("utf-8", "replace")
    for line in raw.splitlines():
        if line.startswith("#") or "," not in line:
            continue
        ip, desc = line.split(",", 1)
        tool = re.sub(r"^Possible\s+|\s+C2 IP$|\s+IP$", "", desc.strip())
        out.append({"type": "ip", "ioc": ip.strip(), "malware": tool or "C2", "date": None, "country": "", "status": "C2 server",
                    "source": "C2IntelFeeds", "url": "https://github.com/drb-ra/C2IntelFeeds"})
    return out[:1500]

TRAP_URL = "https://raw.githubusercontent.com/massan71/redpill-trap/main/trap.json"
TRAP_SAW = {"ai-agent": "AI attack agent", "exploit": "exploit attempts", "password-guessing": "password guessing"}

@source("Red Pill trap", kind="iocs", url="https://github.com/massan71/redpill-trap", reliability="C")
def trap():
    """Addresses that attacked an EzyOpn honeypot in the last 30 days. The file comes from a home network: everything is
    checked again here, and nothing but an address, a day and words chosen by Red Pill gets through."""
    try:
        raw = get(TRAP_URL, max_bytes=5_000_000)
    except urllib.error.HTTPError as e:
        if e.code == 404:  # the list is optional and may not exist yet
            return []
        raise
    out, edge = {}, (NOW - dt.timedelta(days=30)).isoformat()[:10]
    for r in json.loads(raw).get("entries") or []:
        try:
            ip = ipaddress.ip_address(str(r["ip"]))
            day = dt.date.fromisoformat(str(r["last"])).isoformat()
        except (ValueError, KeyError, TypeError):
            continue
        saw = [TRAP_SAW[k] for k in TRAP_SAW if k in (r.get("seen") or [])]
        if not ip.is_global or ip.is_multicast or not saw or not edge <= day <= NOW.isoformat()[:10]:
            continue
        cves = [c for c in r.get("cve") or [] if isinstance(c, str) and CVE_RE.fullmatch(c)][:5]
        out[str(ip)] = {"type": "ip", "ioc": str(ip), "malware": ", ".join(saw) + (f" ({', '.join(cves)})" if cves else ""), "date": day,
                        "country": "", "status": "attacked a honeypot", "source": "Red Pill trap", "url": "https://github.com/massan71/redpill-trap"}
    return list(out.values())[:5000]

@source("Tor exit nodes", kind="iocs", url="https://check.torproject.org/torbulkexitlist", reliability="A")
def tor_exits():
    return {l.strip() for l in get("https://check.torproject.org/torbulkexitlist").decode().splitlines() if l.strip()}


# ---------- IoC (abuse.ch) ----------
ABUSE_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()

@source("Feodo Tracker", kind="iocs", url="https://feodotracker.abuse.ch")
def feodo():
    hdr = {"Auth-Key": ABUSE_KEY} if ABUSE_KEY else {}
    out = []
    for r in json.loads(get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", headers=hdr)):
        out.append({"type": "ip:port", "ioc": f"{r.get('ip_address')}:{r.get('port')}", "malware": r.get("malware") or "",
                    "date": iso(r.get("last_online") or r.get("first_seen")), "country": r.get("country") or "",
                    "status": r.get("status") or "", "source": "Feodo Tracker",
                    "url": f"https://feodotracker.abuse.ch/browse/host/{r.get('ip_address')}/"})
    return out

@source("ThreatFox", kind="iocs", url="https://threatfox.abuse.ch", key_env="ABUSECH_AUTH_KEY")
def threatfox():
    if not ABUSE_KEY:
        return []
    body = json.dumps({"query": "get_iocs", "days": 1}).encode()
    d = json.loads(get("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": ABUSE_KEY, "Content-Type": "application/json"}, data=body))
    out = []
    for r in (d.get("data") or [])[:500]:
        out.append({"type": r.get("ioc_type") or "", "ioc": r.get("ioc") or "", "malware": r.get("malware_printable") or "",
                    "date": iso(r.get("first_seen")), "country": "", "status": r.get("threat_type") or "",
                    "source": "ThreatFox", "url": f"https://threatfox.abuse.ch/ioc/{r.get('id')}/",
                    "tags": ", ".join(t for t in (r.get("tags") or []) if isinstance(t, str))[:200]})
    return out

# Platforms where anyone can open a page: a single malicious name on them is fine, the platform itself is not.
SHARED_HOSTS = {"blogspot.com", "cloudfront.net", "discord.com", "discord.gg", "discordapp.com", "duckdns.org", "firebaseapp.com", "github.io", "gitlab.com", "gitlab.io",
                "bitbucket.org", "herokuapp.com", "netlify.app", "ngrok.io", "ngrok-free.app", "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "pages.dev", "workers.dev", "r2.dev",
                "trycloudflare.com", "vercel.app", "web.app", "weebly.com", "wixsite.com", "wordpress.com", "azurewebsites.net", "windows.net", "amazonaws.com", "googleapis.com",
                "pastebin.com", "telegram.org", "t.me", "steamcommunity.com", "mediafire.com", "mega.nz", "transfer.sh", "webhook.site", "onrender.com", "glitch.me", "replit.app",
                "archive.org", "youtu.be", "bit.ly", "tinyurl.com", "x.com", "twitter.com", "instagram.com", "linkedin.com", "reddit.com", "whatsapp.com", "slack.com", "notion.site"}
DOMAIN = re.compile(r"(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")

def threatfox_domains(min_confidence=75):
    """{domain: malware} seen by ThreatFox in the last 7 days, for the domain blocklist. Not a list of IoCs for the
    dashboard: only names, only with a high confidence, never a shared platform or a well-known site."""
    if not ABUSE_KEY:
        return {}
    d = json.loads(get("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": ABUSE_KEY, "Content-Type": "application/json"},
                       data=json.dumps({"query": "get_iocs", "days": 7}).encode()))
    out = {}
    for r in d.get("data") or []:
        if not isinstance(r, dict) or r.get("ioc_type") != "domain" or r.get("is_compromised") in (True, 1, "1", "true"):
            continue  # a hacked legitimate site is not a malicious domain
        v = str(r.get("ioc") or "").strip().lower().rstrip(".")
        try:
            sure = int(r.get("confidence_level") or 0) >= min_confidence
        except (TypeError, ValueError):
            sure = False
        if sure and DOMAIN.fullmatch(v) and v.removeprefix("www.") not in SHARED_HOSTS:
            out[v] = str(r.get("malware_printable") or "")
    return out

@source("URLhaus", kind="iocs", url="https://urlhaus.abuse.ch", key_env="ABUSECH_AUTH_KEY")
def urlhaus():
    if not ABUSE_KEY:
        return []
    d = json.loads(get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/300/", headers={"Auth-Key": ABUSE_KEY}))
    out = []
    for r in d.get("urls") or []:
        out.append({"type": "url", "ioc": r.get("url") or "", "malware": ", ".join(r.get("tags") or []),
                    "date": iso(r.get("date_added")), "country": "", "status": r.get("url_status") or "",
                    "source": "URLhaus", "url": r.get("urlhaus_reference") or ""})
    return out

@source("MalwareBazaar", kind="iocs", url="https://bazaar.abuse.ch", key_env="ABUSECH_AUTH_KEY")
def malwarebazaar():
    if not ABUSE_KEY:
        return []
    d = json.loads(get("https://mb-api.abuse.ch/api/v1/", headers={"Auth-Key": ABUSE_KEY},
                       data=urllib.parse.urlencode({"query": "get_recent", "selector": "100"}).encode()))
    out = []
    for r in d.get("data") or []:
        out.append({"type": "sha256", "ioc": r.get("sha256_hash") or "", "malware": r.get("signature") or ", ".join(r.get("tags") or []),
                    "date": iso(r.get("first_seen")), "country": "", "status": r.get("file_type") or "",
                    "source": "MalwareBazaar", "url": f"https://bazaar.abuse.ch/sample/{r.get('sha256_hash')}/"})
    return out

@source("OpenPhish", kind="phishing", url="https://openphish.com")
def openphish():
    now = NOW.isoformat().replace("+00:00", "Z")
    out = []
    for u in get("https://openphish.com/feed.txt").decode(errors="ignore").split():
        if u.startswith("http"):
            out.append({"type": "url", "ioc": u, "malware": "phishing", "date": now, "country": "", "status": "online",
                        "source": "OpenPhish", "url": ""})
    return out[:500]

@source("PhishTank", kind="phishing", url="https://phishtank.org", key_env="PHISHTANK_APP_KEY")
def phishtank():
    key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if not key:
        return []  # PhishTank needs an app key
    url = f"https://data.phishtank.com/data/{key}/online-valid.json"
    out = []
    for r in json.loads(get(url, timeout=120))[:500]:
        out.append({"type": "url", "ioc": r.get("url") or "", "malware": "phishing" + (f' ({r["target"]})' if r.get("target") and r["target"] != "Other" else ""),
                    "date": iso(r.get("submission_time")), "country": "", "status": "verified",
                    "source": "PhishTank", "url": r.get("phish_detail_url") or ""})
    return out
