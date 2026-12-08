#!/usr/bin/env python3
"""Red Pill: collector (runs every 6 hours) for ransomware victims, CVEs, advisories, IoCs and security news.
Writes site/data.json for the dashboard. Python standard library only."""
import json, os, re, sys, time, gzip, io, csv, smtplib, datetime as dt, urllib.request, urllib.parse
from email.message import EmailMessage
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

UA = "red-pill/1.0 (+https://github.com)"
NOW = dt.datetime.now(dt.timezone.utc)
DAYS = 7  # window shown on the dashboard
errors = []

def get(url, timeout=60, headers=None, data=None):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def get_json(url):
    return json.loads(get(url))

def iso(s):
    """Normalise a date to ISO 8601 UTC, or None."""
    if not s:
        return None
    s = str(s).strip()
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            d = None
    if d is None:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
                    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = dt.datetime.strptime(s.replace("Z", "").split("+")[0], fmt); break
            except ValueError:
                pass
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")

def pick(d, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None

def source(name):
    def wrap(fn):
        def run():
            try:
                out = fn()
                print(f"[ok] {name}: {len(out)}", file=sys.stderr)
                return out
            except Exception as e:
                errors.append(f"{name}: {e}")
                print(f"[error] {name}: {e}", file=sys.stderr)
                return []
        return run
    return wrap

# ---------- Ransomware ----------
@source("ransomware.live")
def ransomware_live():
    out = []
    for v in get_json("https://api.ransomware.live/v2/recentvictims"):
        out.append({
            "victim": v.get("victim"), "group": v.get("group"),
            "country": v.get("country") or "", "sector": v.get("activity") or "",
            "date": iso(v.get("discovered") or v.get("attackdate")),
            "domain": v.get("domain") or "", "description": (v.get("description") or "")[:400],
            "url": v.get("url") or "", "source": "ransomware.live",
            "attack_date": iso(v.get("attackdate")), "data_size": v.get("data_size") or "",
            "ransom": v.get("ransom") or "", "screenshot": v.get("screenshot") or "",
            "press": [p if isinstance(p, str) else (p.get("url") or p.get("link") or "") for p in (v.get("press") or [])
                      if p][:5] if isinstance(v.get("press"), list) else [],
        })
    return out

@source("Ransomfeed")
def ransomfeed():
    data = get_json("https://api.ransomfeed.it/")
    if isinstance(data, dict):
        data = pick(data, "data", "results", "items", "victims") or []
    out = []
    for v in data:
        out.append({
            "victim": pick(v, "victim", "victim_name", "name", "title"),
            "group": pick(v, "gang", "group", "gang_name") or "",
            "country": pick(v, "country") or "", "sector": pick(v, "work_sector", "sector") or "",
            "date": iso(pick(v, "date", "discovered", "published", "created_at")),
            "domain": pick(v, "website", "domain") or "",
            "description": (pick(v, "description") or "")[:400],
            "url": pick(v, "permalink", "link", "url") or (f"https://ransomfeed.it/index.php?page=post_details&id_post={v['id']}" if v.get("id") else "https://ransomfeed.it"),
            "source": "Ransomfeed",
            "city": pick(v, "city") or "", "region": pick(v, "region") or "",
            "published": str(pick(v, "dataset_pub") or "").lower() in ("1", "true", "yes", "si"),
        })
    return out

@source("RansomLook")
def ransomlook():
    out = []
    d = get_json("https://www.ransomlook.io/api/posts?days=7")
    posts = d.get("posts", []) if isinstance(d, dict) else d
    for v in posts:
        if not isinstance(v, dict):
            continue
        g = v.get("group_name") or ""
        out.append({"victim": v.get("post_title"), "group": g, "country": "", "sector": "",
                    "date": iso(v.get("discovered")), "domain": "", "description": (v.get("description") or "")[:400],
                    "url": f"https://www.ransomlook.io/group/{urllib.parse.quote(g)}", "source": "RansomLook"})
    return out

ECRIME_KEY = os.environ.get("ECRIME_API_KEY", "")

@source("eCrime.ch")
def ecrime():
    """Optional: leak-site events from eCrime.ch (free key on request; secret ECRIME_API_KEY)."""
    if not ECRIME_KEY:
        return []
    frm = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    d = json.loads(get(f"https://ecrime.ch/api/v1/events/list/from/{frm}/to/{NOW.strftime('%Y-%m-%d')}/",
                       headers={"X-API-Key": ECRIME_KEY, "Accept": "application/json"}))
    rows = d.get("data") if isinstance(d, dict) else d
    out = []
    for v in rows or []:
        if not isinstance(v, dict):
            continue
        site = v.get("website") or ""
        dom = re.sub(r"^https?://(www\.)?", "", site).split("/")[0] if site else ""
        out.append({"victim": v.get("name") or v.get("leak_title"), "group": v.get("leak_site") or "",
                    "country": v.get("country") or "", "sector": v.get("sector") or "", "domain": dom,
                    "date": iso(v.get("first_seen")), "description": "",
                    "url": f"https://ecrime.ch/app/event/{v.get('id')}" if v.get("id") else "https://ecrime.ch", "source": "eCrime.ch"})
    return out

# ---------- offensive.agency: exposed offensive AI agent consoles (data by ONYPHE, CC BY 4.0) ----------
@source("offensive.agency")
def offensive_agency():
    rows = get_json("https://www.offensive.agency/api/hosts.json")
    rows = rows if isinstance(rows, list) else rows.get("hosts", [])
    since = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    return [r for r in rows if isinstance(r, dict) and r.get("ip") and str(r.get("last_seen") or "") >= since]

def offensive_iocs(hosts):
    out = []
    for h in hosts:
        tools = h.get("tools") or {}
        fams = sorted(tools) or sorted(h.get("families") or {})
        if not fams:
            continue
        conf = "confirmed" if "confirmed" in json.dumps(tools) else "probable"
        label = "AI agent console: " + ", ".join(fams[:3]) + f" ({conf})"
        base = {"malware": label, "date": iso(h.get("last_seen")), "country": h.get("country") or "", "status": conf,
                "source": "offensive.agency", "url": "https://www.offensive.agency/", "ai_sig": fams[0]}
        out.append(dict(base, type="ip", ioc=h["ip"]))
        for d in (h.get("domains") or [])[:5]:
            if isinstance(d, str) and "." in d:
                out.append(dict(base, type="domain", ioc=d.lower()))
    out.sort(key=lambda x: (x["status"] != "confirmed", x["date"] or ""))
    return out[:3000]

def _fwkey(x):
    return re.sub(r"[^a-z0-9]", "", (x or "").lower())

# ---------- CVE ----------
KEV_ALL = {}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

@source("CISA KEV")
def cisa_kev():
    d = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    out = []
    for v in d.get("vulnerabilities", []):
        out.append({
            "id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
            "title": v.get("vulnerabilityName"), "description": v.get("shortDescription"),
            "date": iso(v.get("dateAdded")), "due": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
        })
    out.sort(key=lambda x: x["date"] or "", reverse=True)
    KEV_ALL.update({k["id"]: k for k in out})
    return out[:200]

VC_TOKEN = os.environ.get("VULNCHECK_API_TOKEN", "").strip()
GH_TOKEN = os.environ.get("GH_TOKEN", "").strip()

@source("VulnCheck KEV")
def vulncheck_kev():
    if not VC_TOKEN:
        return []
    d = json.loads(get("https://api.vulncheck.com/v3/index/vulncheck-kev?limit=100&sort=date_added&order=desc",
                       headers={"Authorization": f"Bearer {VC_TOKEN}", "Accept": "application/json"}))
    out = []
    for v in d.get("data") or []:
        for cve in v.get("cve") or []:
            out.append({"id": cve, "vendor": v.get("vendorProject"), "product": v.get("product"),
                        "title": v.get("vulnerabilityName"), "description": v.get("shortDescription"),
                        "date": iso(v.get("date_added")), "due": (v.get("dueDate") or "")[:10],
                        "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                        "url": f"https://vulncheck.com/kev/{cve}" if False else f"https://nvd.nist.gov/vuln/detail/{cve}",
                        "kev_sources": ["VulnCheck"]})
    return out

def gh_headers():
    h = {"Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        h["Authorization"] = f"Bearer {GH_TOKEN}"
    return h

@source("GitHub Advisories")
def ghsa():
    out = []
    for a in json.loads(get("https://api.github.com/advisories?per_page=100&type=reviewed&sort=published&direction=desc", headers=gh_headers())):
        pk = ", ".join(sorted({(v.get("package") or {}).get("name", "") for v in a.get("vulnerabilities") or []} - {""}))[:120]
        out.append({"title": f'{a.get("cve_id") or a.get("ghsa_id")} · {a.get("summary")}' + (f" ({pk})" if pk else ""),
                    "url": a.get("html_url"), "date": iso(a.get("published_at")), "source": "GitHub Advisories",
                    "severity": (a.get("severity") or "").upper()})
    return out

@source("GitHub PoC")
def github_pocs():
    since = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    q = urllib.parse.quote(f"CVE- in:name created:>={since}")
    d = json.loads(get(f"https://api.github.com/search/repositories?q={q}&sort=updated&order=desc&per_page=100", headers=gh_headers()))
    out = []
    for r in d.get("items") or []:
        m = re.search(r"CVE-\d{4}-\d{4,7}", r.get("full_name") or "", re.I)
        if not m:
            continue
        out.append({"cve": m.group(0).upper(), "title": r.get("full_name"), "description": (r.get("description") or "")[:300],
                    "date": iso(r.get("created_at")), "url": r.get("html_url"), "stars": r.get("stargazers_count", 0),
                    "source": "GitHub PoC"})
    return out

@source("Exploit-DB")
def exploitdb():
    out = []
    for it in parse_feed("Exploit-DB", get("https://www.exploit-db.com/rss.xml")):
        m = re.search(r"CVE-\d{4}-\d{4,7}", it["title"], re.I)
        it.update({"cve": m.group(0).upper() if m else "", "description": "", "stars": None})
        out.append(it)
    return out

@source("NVD")
def nvd():
    start = (NOW - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = NOW.strftime("%Y-%m-%dT%H:%M:%S.000")
    out, idx = [], 0
    while True:
        q = urllib.parse.urlencode({"pubStartDate": start, "pubEndDate": end,
                                    "resultsPerPage": 2000, "startIndex": idx})
        d = get_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{q}")
        for item in d.get("vulnerabilities", []):
            c = item["cve"]
            desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            score, sev = None, None
            m = c.get("metrics", {})
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if m.get(k):
                    cd = m[k][0]["cvssData"]
                    score = cd.get("baseScore"); sev = cd.get("baseSeverity") or m[k][0].get("baseSeverity")
                    break
            out.append({"id": c["id"], "date": iso(c.get("published")), "score": score,
                        "severity": (sev or "N/D").upper(), "description": desc[:500],
                        "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}"})
        idx += d.get("resultsPerPage", 0)
        if idx >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            break
        time.sleep(6)  # NVD rate limit without an API key
    out.sort(key=lambda x: (x["score"] or 0), reverse=True)
    return out

# ---------- News ----------
FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "SANS ISC": ["https://isc.sans.edu/rssfeed_full.xml", "https://isc.sans.edu/rssfeed.xml"],
    "Schneier on Security": ["https://www.schneier.com/feed/atom/", "https://www.schneier.com/feed/"],
    "The Record": "https://therecord.media/feed",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "Cybersecurity360": "https://www.cybersecurity360.it/feed/",
}

def regex_feed(name, txt):
    """Last resort for broken XML: pull title, link and date out of each item or entry."""
    import html as H
    out = []
    for blk in re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", txt, re.S):
        t = re.search(r"<title[^>]*>(.*?)</title>", blk, re.S)
        l = re.search(r"<link[^>]*href=\"([^\"]+)\"", blk) or re.search(r"<link>(.*?)</link>", blk, re.S)
        d = re.search(r"<(?:updated|published|pubDate|dc:date)>(.*?)</", blk, re.S)
        if t:
            title = H.unescape(re.sub(r"<!\[CDATA\[|\]\]>", "", t.group(1))).strip()
            out.append({"title": title, "url": H.unescape(l.group(1).strip()) if l else "",
                        "date": iso(d.group(1).strip()) if d else None, "source": name})
    if not out:
        raise ValueError("unreadable feed")
    return out

def parse_feed(name, raw):
    raw = raw.lstrip()  # some WordPress sites emit whitespace before <?xml
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        # feeds with unescaped "&" or control characters
        txt = raw.decode("utf-8", "replace")
        txt = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", txt)
        txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", txt)
        try:
            root = ET.fromstring(txt.encode("utf-8"))
        except ET.ParseError:
            return regex_feed(name, txt)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = root.findall(".//item") or root.findall(".//{http://purl.org/rss/1.0/}item")
    if items and items[0].tag.startswith("{http://purl.org/rss/1.0/}"):
        R, DC = "{http://purl.org/rss/1.0/}", "{http://purl.org/dc/elements/1.1/}"
        return [{"title": (it.findtext(R + "title") or "").strip(), "url": (it.findtext(R + "link") or "").strip(),
                 "date": iso(it.findtext(DC + "date")), "source": name} for it in items]
    out = []
    if items:
        for it in items:
            out.append({"title": (it.findtext("title") or "").strip(), "url": (it.findtext("link") or "").strip(),
                        "date": iso(it.findtext("pubDate")), "source": name})
    else:
        for it in root.findall(".//a:entry", ns):
            link = it.find("a:link", ns)
            out.append({"title": (it.findtext("a:title", namespaces=ns) or "").strip(),
                        "url": link.get("href") if link is not None else "",
                        "date": iso(it.findtext("a:updated", namespaces=ns) or it.findtext("a:published", namespaces=ns)),
                        "source": name})
    return out

PHISHING = {
    "CERT-AGID": "https://cert-agid.gov.it/feed/",
    "Cofense": "https://cofense.com/feed/",
}

BREACH_NEWS = {
    "DataBreaches.net": "https://databreaches.net/feed/",
}

INTEL = {
    "Shadowserver": ["https://www.shadowserver.org/news-insights/feed/", "https://www.shadowserver.org/topics/shadowserver/feed/",
                     "https://www.shadowserver.org/news/rss/"],
    "GreyNoise Labs": "https://www.greynoise.io/blog/rss.xml",
    "Cisco Talos": "https://blog.talosintelligence.com/rss/",
    "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "Check Point Research": "https://research.checkpoint.com/feed/",
    "SentinelLabs": "https://www.sentinelone.com/labs/feed/",
    "Microsoft Security": "https://www.microsoft.com/en-us/security/blog/feed/",
    "Google Threat Intelligence": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    "Securelist (Kaspersky)": "https://securelist.com/feed/",
    "ESET WeLiveSecurity": "https://www.welivesecurity.com/en/rss/feed/",
    "The DFIR Report": "https://thedfirreport.com/feed/",
    "Sophos X-Ops": "https://news.sophos.com/en-us/category/threat-research/feed/",
    "Huntress": ["https://www.huntress.com/blog/rss.xml", "https://www.huntress.com/blog/feed"],
    "Red Canary": ["https://redcanary.com/feed/", "https://redcanary.com/blog/feed/"],
    "CrowdStrike": ["https://www.crowdstrike.com/en-us/blog/feed", "https://www.crowdstrike.com/blog/feed/"],
    "Proofpoint": ["https://www.proofpoint.com/us/threat-insight-blog.xml", "https://www.proofpoint.com/us/rss.xml"],
    "Kaspersky ICS-CERT": "https://ics-cert.kaspersky.com/feed/",
    "Rapid7": ["https://www.rapid7.com/blog/rss/", "https://blog.rapid7.com/rss/"],
    "Volexity": ["https://www.volexity.com/blog/feed/", "https://www.volexity.com/feed/"],
    "Sekoia": "https://blog.sekoia.io/feed/",
    "Google Project Zero": ["https://googleprojectzero.blogspot.com/feeds/posts/default", "https://projectzero.google/feed.xml"],
}

def fetch_feed(name, urls):
    last = None
    for u in ([urls] if isinstance(urls, str) else urls):
        try:
            return parse_feed(name, get(u, timeout=90))
        except Exception as e:
            last = e
    raise last

def news(feeds=FEEDS):
    out = []
    for name, urls in feeds.items():
        out += source(name)(lambda n=name, u=urls: fetch_feed(n, u))()
    return out

@source("Hacker News (security)")
def hn_security():
    """Security stories on Hacker News with at least 100 points (Algolia API)."""
    since = int((NOW - dt.timedelta(days=7)).timestamp())
    q = "https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=50&numericFilters=points%3E100,created_at_i%3E" + str(since)
    out, seen = [], set()
    for term in ("security", "vulnerability", "ransomware", "exploit", "breach", "malware", "hacked"):
        for h in get_json(q + "&query=" + term).get("hits", []):
            if h["objectID"] in seen:
                continue
            seen.add(h["objectID"])
            out.append({"title": h.get("title") or "", "date": iso(h.get("created_at")), "source": "Hacker News",
                        "url": h.get("url") or f"https://news.ycombinator.com/item?id={h['objectID']}"})
    return out


# ---------- C2 infrastructure and blocklists ----------
@source("abuse.ch SSLBL")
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

@source("Spamhaus DROP")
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

@source("C2IntelFeeds")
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

@source("Tor exit nodes")
def tor_exits():
    return {l.strip() for l in get("https://check.torproject.org/torbulkexitlist").decode().splitlines() if l.strip()}

# ---------- Vulnerability sightings and open-source advisories ----------
@source("CIRCL sightings")
def circl_sightings():
    items = parse_feed("CIRCL Vulnerability-Lookup", get("https://vulnerability.circl.lu/sightings/feed.rss?per_page=50"))
    for i in items:
        m = CVE_RE.search(i["title"] or "")
        i["cve"] = m.group(0).upper() if m else ""
        i["description"] = "Sighting reported on Vulnerability-Lookup (exploitation, PoC or mention)"
    return items

@source("OSV")
def osv_recent():
    raw = get("https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv", headers={"Range": "bytes=0-12000"}).decode("utf-8", "replace")
    out = []
    for line in raw.splitlines()[:-1][:120]:
        p = line.split(",")
        if len(p) == 2 and "/" in p[1]:
            eco, vid = p[1].rsplit("/", 1)
            out.append({"title": f"{vid} ({eco})", "url": f"https://osv.dev/vulnerability/{vid}", "date": iso(p[0]),
                        "source": "OSV (open source)", "category": "Vendor"})
    return out

# ---------- EPSS ----------
@source("EPSS")
def epss_scores():
    raw = gzip.decompress(get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", timeout=120))
    lines = [l for l in raw.decode().splitlines() if not l.startswith("#")]
    out = {}
    for row in csv.DictReader(lines):
        out[row["cve"]] = (round(float(row["epss"]), 4), round(float(row["percentile"]), 4))
    return out

# ---------- Advisories (national agencies and vendors) ----------
AGENCIES = {
    "CSIRT Italia (ACN)": "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192",
    "CISA ICS": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
    "CISA (US)": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "NCSC (UK)": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "CERT-FR (ANSSI)": ["https://www.cert.ssi.gouv.fr/feed/", "https://www.cert.ssi.gouv.fr/alerte/feed/"],
    "CERT-Bund (BSI)": ["https://wid.cert-bund.de/content/public/securityAdvisory/rss",
                        "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_WID.xml"],
    "CERT-EU": ["https://cert.europa.eu/publications/security-advisories-rss", "https://cert.europa.eu/publications/threat-intelligence-rss"],
    "NCSC (NL)": "https://advisories.ncsc.nl/rss/advisories",
    "ACSC (Australia)": ["https://www.cyber.gov.au/acsc/view-all-content/advisories/rss", "https://www.cyber.gov.au/acsc/view-all-content/alerts/rss"],
    "CCCS (Canada)": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
    "JPCERT/CC (Japan)": "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf",
    "FBI IC3 (industry alerts, FLASH/PIN)": ["https://www.ic3.gov/CSA/RSS", "https://www.ic3.gov/rss.xml"],
    "FBI IC3 (public alerts)": ["https://www.ic3.gov/PSA/RSS", "https://www.ic3.gov/rss/news.xml"],
    "CERT Polska": ["https://cert.pl/en/rss.xml", "https://cert.pl/rss.xml"],
    "NCSC-FI (Finland)": ["https://www.kyberturvallisuuskeskus.fi/en/feed/rss", "https://www.kyberturvallisuuskeskus.fi/feed/rss/en"],
    "NCSC (New Zealand)": ["https://www.ncsc.govt.nz/rss/news", "https://www.ncsc.govt.nz/news/rss", "https://www.ncsc.govt.nz/rss.xml"],
    "KrCERT/KISA (Korea)": ["https://www.boho.or.kr/kr/rss.do?bbsId=B0000133", "https://knvd.krcert.or.kr/rss/securityNotice.do"],
    "HKCERT (Hong Kong)": ["https://www.hkcert.org/getrss/security-bulletin", "https://www.hkcert.org/getrss/security-alert"],
    "Europol": ["https://www.europol.europa.eu/rss/news", "https://www.europol.europa.eu/rss.xml"],
}
# Only keep items about cybercrime from broad newsrooms
TITLE_FILTER = {"Europol": re.compile(r"cyber|ransom|hack|malware|botnet|phish|dark ?web|takedown|DDoS|crypto|fraud|stealer|exploit|server", re.I)}

ADVISORIES = {
    "Microsoft MSRC": "https://api.msrc.microsoft.com/update-guide/rss",
    "ZDI published": "https://www.zerodayinitiative.com/rss/published/",
    "ZDI upcoming": "https://www.zerodayinitiative.com/rss/upcoming/",
    "Fortinet PSIRT": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "Cisco PSIRT": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "Palo Alto Networks": "https://security.paloaltonetworks.com/rss.xml",
    "Ivanti": "https://www.ivanti.com/blog/topics/security-advisory/rss",
    "Oracle": ["https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", "https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Oracle"],
    "SonicWall": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=SonicWall"],
    "Citrix": ["https://support.citrix.com/feed/products/all/securitybulletins.rss", "https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Citrix"],
    "VMware / Broadcom": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=VMware", "https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Broadcom"],
    "Atlassian": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Atlassian"],
    "SAP": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=SAP_SE", "https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=SAP"],
    "Apple": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Apple"],
    "Adobe": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Adobe"],
}

def advisories(per_source=100):
    """Last 30 days, at most 100 per source (MSRC publishes one item per CVE)."""
    out, seen = [], set()
    for cat, feeds in (("Agency", AGENCIES), ("Vendor", ADVISORIES)):
        for name, url in feeds.items():
            items = sorted(recent(source(name)(lambda n=name, u=url: fetch_feed(n, u))(), 30),
                           key=lambda x: x.get("date") or "", reverse=True)
            items = [i for i in items if not (i.get("url") and i["url"] in seen)]
            if name in TITLE_FILTER:
                items = [i for i in items if TITLE_FILTER[name].search(i.get("title") or "")]
            seen |= {i.get("url") for i in items}
            for i in items[:per_source]:
                i["category"] = cat
            out += items[:per_source]
    return sorted(out, key=lambda x: x.get("date") or "", reverse=True)

# ---------- IoC (abuse.ch) ----------
ABUSE_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()

@source("Feodo Tracker")
def feodo():
    hdr = {"Auth-Key": ABUSE_KEY} if ABUSE_KEY else {}
    out = []
    for r in json.loads(get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", headers=hdr)):
        out.append({"type": "ip:port", "ioc": f"{r.get('ip_address')}:{r.get('port')}", "malware": r.get("malware") or "",
                    "date": iso(r.get("last_online") or r.get("first_seen")), "country": r.get("country") or "",
                    "status": r.get("status") or "", "source": "Feodo Tracker",
                    "url": f"https://feodotracker.abuse.ch/browse/host/{r.get('ip_address')}/"})
    return out

@source("ThreatFox")
def threatfox():
    if not ABUSE_KEY:
        return []
    body = json.dumps({"query": "get_iocs", "days": 1}).encode()
    d = json.loads(get("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": ABUSE_KEY, "Content-Type": "application/json"}, data=body))
    out = []
    for r in (d.get("data") or [])[:500]:
        out.append({"type": r.get("ioc_type") or "", "ioc": r.get("ioc") or "", "malware": r.get("malware_printable") or "",
                    "date": iso(r.get("first_seen")), "country": "", "status": r.get("threat_type") or "",
                    "source": "ThreatFox", "url": f"https://threatfox.abuse.ch/ioc/{r.get('id')}/"})
    return out

@source("URLhaus")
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

@source("MalwareBazaar")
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

@source("OpenPhish")
def openphish():
    now = NOW.isoformat().replace("+00:00", "Z")
    out = []
    for u in get("https://openphish.com/feed.txt").decode(errors="ignore").split():
        if u.startswith("http"):
            out.append({"type": "url", "ioc": u, "malware": "phishing", "date": now, "country": "", "status": "online",
                        "source": "OpenPhish", "url": ""})
    return out[:500]

@source("PhishTank")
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

# ---------- Threat intel with an API key (OTX) ----------
@source("AlienVault OTX")
def otx():
    key = os.environ.get("OTX_API_KEY", "").strip()
    if not key:
        return []
    d = json.loads(get("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=" +
                       (NOW - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%S"), headers={"X-OTX-API-KEY": key}))
    return [{"title": f'{p.get("name")} ({len(p.get("indicators") or [])} IoC)', "url": f'https://otx.alienvault.com/pulse/{p.get("id")}',
             "date": iso(p.get("modified") or p.get("created")), "source": "AlienVault OTX"} for p in d.get("results") or []]

# ---------- Certificates (crt.sh) ----------
def load_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    except FileNotFoundError:
        return []

def certificates(domains):
    out = []
    cutoff = (NOW - dt.timedelta(days=7)).isoformat().replace("+00:00", "Z")
    for dom in domains:
        def run(dom=dom):
            rows = json.loads(get(f"https://crt.sh/?q={urllib.parse.quote('%.' + dom)}&output=json&exclude=expired", timeout=120) or b"[]")
            res, seen = [], set()
            for r in rows:
                d = iso(r.get("entry_timestamp") or r.get("not_before"))
                if not d or d < cutoff or r.get("id") in seen:
                    continue
                seen.add(r.get("id"))
                res.append({"domain": dom, "name": (r.get("name_value") or "").replace("\n", ", ")[:300],
                            "issuer": (r.get("issuer_name") or "").split("O=")[-1].split(",")[0][:80],
                            "date": d, "url": f"https://crt.sh/?id={r.get('id')}", "title": r.get("common_name") or ""})
            return res
        out += source(f"crt.sh {dom}")(run)()
        time.sleep(2)
    return sorted(out, key=lambda x: x["date"], reverse=True)[:500]

@source("Breachsense")
def breachsense():
    html = get("https://www.breachsense.com/breaches/").decode("utf-8", errors="ignore")
    out, seen = [], set()
    for m in re.finditer(r"""href=["'](?:https?://(?:www\.)?breachsense\.com)?(/breaches/([a-z0-9-]+?)-data-breach/?)["']""", html, re.I):
        url, slug = "https://www.breachsense.com" + m.group(1), m.group(2)
        if url in seen:
            continue
        seen.add(url)
        chunk = html[m.end():m.end() + 3000]
        t = re.search(r">\s*([^<>]{2,150}?) Data Breach Report\s*<", chunk)
        dm = re.search(r"([A-Z][a-z]{2} \d{2}, \d{4})", chunk)
        actor = re.search(r"Threat Actor\s*(?:<[^>]+>\s*)*([^<>]{2,60})<", chunk)
        date = None
        if dm:
            try:
                date = dt.datetime.strptime(dm.group(1), "%b %d, %Y").replace(tzinfo=dt.timezone.utc).isoformat().replace("+00:00", "Z")
            except ValueError:
                pass
        name = (t.group(1).strip() if t else slug.replace("-", " ").title())
        out.append({"title": name + (f" ({actor.group(1).strip()})" if actor else ""), "url": url, "date": date, "source": "Breachsense"})
    return out

# ---------- Data breach (Have I Been Pwned) ----------
@source("Have I Been Pwned")
def hibp():
    out = []
    for b in get_json("https://haveibeenpwned.com/api/v3/breaches"):
        out.append({"name": b.get("Title") or b.get("Name"), "domain": b.get("Domain") or "",
                    "date": iso(b.get("AddedDate")), "breach_date": b.get("BreachDate") or "",
                    "count": b.get("PwnCount") or 0, "data": b.get("DataClasses") or [],
                    "verified": bool(b.get("IsVerified")),
                    "url": f"https://haveibeenpwned.com/Breach/{b.get('Name')}", "source": "Have I Been Pwned"})
    out.sort(key=lambda x: x["date"] or "", reverse=True)
    return out

# ---------- Victim enrichment ----------
TLD_COUNTRY = {"it": "Italy", "de": "Germany", "fr": "France", "es": "Spain", "uk": "United Kingdom", "nl": "Netherlands",
               "be": "Belgium", "ch": "Switzerland", "at": "Austria", "pt": "Portugal", "pl": "Poland", "se": "Sweden",
               "no": "Norway", "dk": "Denmark", "fi": "Finland", "ie": "Ireland", "gr": "Greece", "ro": "Romania",
               "cz": "Czechia", "hu": "Hungary", "br": "Brazil", "ar": "Argentina", "cl": "Chile", "co": "Colombia",
               "mx": "Mexico", "ca": "Canada", "au": "Australia", "nz": "New Zealand", "jp": "Japan", "kr": "South Korea",
               "in": "India", "sg": "Singapore", "my": "Malaysia", "id": "Indonesia", "th": "Thailand", "za": "South Africa",
               "tr": "Turkey", "il": "Israel", "sa": "Saudi Arabia", "ae": "UAE", "pk": "Pakistan", "tw": "Taiwan", "cn": "China",
               "ng": "Nigeria", "ke": "Kenya", "eg": "Egypt", "ma": "Morocco", "qa": "Qatar", "kw": "Kuwait", "bh": "Bahrain",
               "om": "Oman", "jo": "Jordan", "lb": "Lebanon", "pe": "Peru", "ec": "Ecuador", "ve": "Venezuela", "uy": "Uruguay",
               "py": "Paraguay", "bo": "Bolivia", "cr": "Costa Rica", "pa": "Panama", "do": "Dominican Republic", "gt": "Guatemala",
               "vn": "Vietnam", "ph": "Philippines", "hk": "Hong Kong", "bd": "Bangladesh", "lk": "Sri Lanka", "np": "Nepal",
               "ua": "Ukraine", "ru": "Russia", "by": "Belarus", "kz": "Kazakhstan", "rs": "Serbia", "hr": "Croatia", "si": "Slovenia",
               "sk": "Slovakia", "bg": "Bulgaria", "lt": "Lithuania", "lv": "Latvia", "ee": "Estonia", "is": "Iceland", "lu": "Luxembourg",
               "mt": "Malta", "cy": "Cyprus", "ir": "Iran", "iq": "Iraq", "dz": "Algeria", "tn": "Tunisia", "gh": "Ghana",
               "tz": "Tanzania", "ug": "Uganda", "zw": "Zimbabwe", "zm": "Zambia", "na": "Namibia", "bw": "Botswana", "mu": "Mauritius",
               "pr": "Puerto Rico", "jm": "Jamaica", "tt": "Trinidad and Tobago", "ba": "Bosnia and Herzegovina", "mk": "North Macedonia",
               "al": "Albania", "md": "Moldova", "ge": "Georgia", "am": "Armenia", "az": "Azerbaijan", "uz": "Uzbekistan", "mn": "Mongolia",
               "kh": "Cambodia", "mm": "Myanmar", "la": "Laos", "sn": "Senegal", "ci": "Côte d'Ivoire", "cm": "Cameroon", "ao": "Angola"}
# second-level domains such as .com.sa, .co.uk, .com.br
TLD_COUNTRY_RE = re.compile(r"\.(?:com|co|org|net|gov|edu|ac|gob|gouv)\.([a-z]{2})$")
COUNTRY_WORDS = sorted(set(TLD_COUNTRY.values()) | {"United States", "USA", "U.S.", "Dubai", "Abu Dhabi", "Riyadh", "Jeddah", "Lagos", "Abuja"},
                       key=len, reverse=True)
CITY_COUNTRY = {"Dubai": "UAE", "Abu Dhabi": "UAE", "Riyadh": "Saudi Arabia", "Jeddah": "Saudi Arabia", "Lagos": "Nigeria",
                "Abuja": "Nigeria", "USA": "United States", "U.S.": "United States"}
COUNTRY_TEXT_RE = re.compile(r"(?<![\w])(" + "|".join(re.escape(c) for c in COUNTRY_WORDS) + r")(?![\w])")

def _nkey(n):
    return re.sub(r"[^a-z0-9]", "", (n or "").lower().replace("www.", ""))

@source("ransomware.live monthly victims")
def rl_month_index():
    """All victims of this and last month (ransomware.live API v2), indexed by name and domain."""
    idx = {}
    first = NOW.replace(day=1)
    for d in (NOW, first - dt.timedelta(days=1)):
        rows = get_json(f"https://api.ransomware.live/v2/victims/{d.year}/{d.month:02d}")
        for v in rows if isinstance(rows, list) else []:
            info = {"country": norm_country(v.get("country") or ""), "sector": v.get("activity") or "", "domain": v.get("domain") or "",
                    "group": norm_group(v.get("group") or ""), "date": iso(v.get("discovered") or v.get("attackdate"))}
            for k in (_nkey(v.get("victim") or v.get("post_title")), _nkey(v.get("domain"))):
                if k and len(k) > 3 and (k not in idx or (info["date"] or "9") < (idx[k]["date"] or "9")):
                    idx[k] = info
    return idx

RL_INDEX = {}
EPSS_CACHE = {}
WATCH_RE = None

def geo_enrich(victims):
    """Fill in missing countries: domain-like names, country TLDs, ransomware.live lookups, then text mentions."""
    for v in victims:
        name = (v.get("victim") or "").strip().lower()
        if not v.get("domain") and re.fullmatch(r"(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", name):
            v["domain"] = name.replace("www.", "")
    def tld(v):
        d = (v.get("domain") or "").lower()
        m = TLD_COUNTRY_RE.search(d)
        return TLD_COUNTRY.get(m.group(1) if m else d.rsplit(".", 1)[-1])
    for v in victims:
        if not v.get("country") and tld(v):
            v["country"], v["country_src"] = tld(v), "domain"
    idx = rl_month_index() if any(not v.get("country") for v in victims) else {}
    idx = idx if isinstance(idx, dict) else {}
    RL_INDEX.clear(); RL_INDEX.update(idx)
    for v in victims:
        if v.get("country"):
            continue
        info = idx.get(_nkey(v.get("victim"))) or idx.get(_nkey(v.get("domain")))
        if info and info["country"]:
            v["country"], v["country_src"] = norm_country(info["country"]), "ransomware.live"
            v["sector"] = v.get("sector") or info["sector"]
            v["domain"] = v.get("domain") or info["domain"]
    for v in victims:
        if v.get("country"):
            continue
        found = {CITY_COUNTRY.get(m, m) for m in COUNTRY_TEXT_RE.findall(v.get("victim") or "")}
        if not found:
            found = {CITY_COUNTRY.get(m, m) for m in COUNTRY_TEXT_RE.findall(v.get("description") or "")}
        if len(found) == 1:
            v["country"], v["country_src"] = found.pop(), "text"
    n = sum(1 for v in victims if v.get("country"))
    print(f"[ok] Countries known for {n}/{len(victims)} victims", file=sys.stderr)
    return victims

def extract_facts(text):
    """Extract revenue, employees, data size and deadline from the leak description."""
    t = text or ""
    f = {}
    money = r"([$€£]\s?\d[\d.,]*\s?(?:million|billion|mln|bn|[kmb])?\+?|\d[\d.,]*\s?(?:million|billion|mln|bn)\+?)"
    m = re.search(r"revenue[^$€£\d]{0,20}" + money, t, re.I) or re.search(money + r"\s*(?:in\s+)?revenue", t, re.I)
    if m: f["revenue"] = m.group(1).strip()
    m = re.search(r"(\d[\d.,]*)\+?\s*employees|employees[:\s]+(\d[\d.,]*)", t, re.I)
    if m: f["employees"] = (m.group(1) or m.group(2)).strip().rstrip(".,")
    m = re.search(r"(\d[\d.,]*)\s?(TB|GB|MB)\b", t, re.I)
    if m: f["data"] = m.group(1) + " " + m.group(2).upper()
    m = re.search(r"(?:deadline|leak date|publication(?: date| deadline)?|full publication)[:\s]+(\d{4}-\d{2}-\d{2})", t, re.I)
    if m: f["deadline"] = m.group(1)
    return f

def hudsonrock(domain):
    d = json.loads(get("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=" + urllib.parse.quote(domain), timeout=30))
    out = {k: d[k] for k in ("employees", "users", "third_parties", "total") if isinstance(d.get(k), int)}
    return out

def enrich(victims, max_lookups=40):
    looked = 0
    for v in victims:
        if not v.get("country") and v.get("domain"):
            tld = v["domain"].rsplit(".", 1)[-1]
            if tld in TLD_COUNTRY:
                v["country"] = TLD_COUNTRY[tld]
        if "facts" not in v:
            v["facts"] = extract_facts(v.get("description", ""))
        if v.get("domain") and "infostealer" not in v and looked < max_lookups and "." in v["domain"]:
            looked += 1
            try:
                v["infostealer"] = hudsonrock(v["domain"])
            except Exception as e:
                v["infostealer"] = {}
                if looked == 1:
                    errors.append(f"Hudson Rock: {e}")
            time.sleep(1)
    print(f"[ok] Hudson Rock: {looked} lookup", file=sys.stderr)
    return victims

# ---------- RansomLook group profiles ----------
def ransomlook_groups(groups, limit=30):
    out, n = {}, 0
    for g in groups[:limit]:
        try:
            d = get_json("https://www.ransomlook.io/api/group/" + urllib.parse.quote(g))
        except Exception:
            continue
        d = d[0] if isinstance(d, list) and d else d
        if not isinstance(d, dict) or not (d.get("locations") or d.get("meta")):
            continue
        locs = d.get("locations") or []
        out[g] = {"meta": re.sub(r"\s+", " ", d.get("meta") or "")[:600],
                  "sites": len(locs), "sites_up": sum(1 for l in locs if l.get("available")),
                  "last_seen": max((l.get("lastscrape") or "" for l in locs), default="")[:16],
                  "raas": d.get("raas"), "url": "https://www.ransomlook.io/group/" + urllib.parse.quote(g)}
        n += 1
        time.sleep(0.5)
    print(f"[ok] RansomLook groups: {n}", file=sys.stderr)
    return out

# ---------- Group ↔ CVE links ----------
def group_cves(data, epss):
    links = {}
    def add(g, cve, src, url):
        cve = cve.upper()
        d = links.setdefault(g, {})
        if cve not in d:
            k = KEV_ALL.get(cve)
            d[cve] = {"cve": cve, "sources": [], "kev": bool(k), "kev_ransomware": bool(k and k.get("ransomware")),
                      "product": f'{k["vendor"]} {k["product"]}' if k else "", "epss": (epss.get(cve) or (None,))[0]}
        if not any(x["name"] == src for x in d[cve]["sources"]):
            d[cve]["sources"].append({"name": src, "url": url})
    for p in data["mitre"]["profiles"]:
        for c in p.get("cves", []):
            add(p["group"], c, "MITRE ATT&CK", p["url"])
    for g, m in data["malpedia"].items():
        for c in CVE_RE.findall(m.get("description") or ""):
            add(g, c, "Malpedia", m["url"])
    for g, r in data["rl_groups"].items():
        for c in CVE_RE.findall(r.get("meta") or ""):
            add(g, c, "RansomLook", r["url"])
    groups = {g for g in (v.get("group") for v in data["ransomware"]) if g and len(g) >= 4}
    pats = {g: re.compile(r"(?<![\w])" + re.escape(g) + r"(?![\w])", re.I) for g in groups}
    for kind in ("news", "intel", "advisories", "phishing"):
        for n in data.get(kind, []):
            cs = CVE_RE.findall(n.get("title") or "")
            if not cs:
                continue
            for g, pt in pats.items():
                if pt.search(n["title"]):
                    for c in cs:
                        add(g, c, n.get("source") or kind, n.get("url") or "")
    out = {}
    for g, d in links.items():
        out[g] = sorted(d.values(), key=lambda x: (not x["kev"], -(x["epss"] or 0), x["cve"]))[:25]
    print(f"[ok] Groups linked to CVEs: {len(out)}", file=sys.stderr)
    return out

# ---------- AI-enabled threats (published evidence only) ----------
AI_TITLE = re.compile(r"(?<![\w-])(AI|GenAI|LLMs?|ChatGPT|GPT-?\d?|Copilot|deepfakes?|artificial intelligence|"
                      r"large language models?|generative|agentic|AI[- ](?:generated|powered|assisted|driven|enabled|agents?)|vibe[- ]?cod\w*|prompt injection)(?!\w)")
AI_STRICT = re.compile(r"(artificial intelligence|large language model|LLM|ChatGPT|generative AI|GenAI|"
                       r"AI[- ](?:generated|powered|assisted|driven|enabled|agents?)|deepfake)", re.I)

def ai_threats(data, aliases):
    items = []
    for kind in ("news", "intel", "phishing", "advisories", "exploits", "breaches"):
        for n in data.get(kind, []):
            t = n.get("title") or n.get("name") or ""
            if AI_TITLE.search(t):
                n["ai"] = True
                items.append({"title": t, "url": n.get("url"), "date": n.get("date"), "source": n.get("source") or kind, "kind": kind})
    items.sort(key=lambda x: x["date"] or "", reverse=True)
    for i in items[:20]:
        print(f"    AI: {i['source']} | {i['title'][:100]}", file=sys.stderr)
    groups = {}
    for g, names in aliases.items():
        pats = [re.compile(r"(?<![\w])" + re.escape(x) + r"(?![\w])", re.I) for x in names if x and len(x) >= 4]
        ev = [i for i in items if any(p.search(i["title"]) for p in pats)]
        for src, txt, url in data.get("_profile_texts", {}).get(g, []):
            m = AI_STRICT.search(txt or "")
            if m:
                ev.append({"title": f"{src} profile mentions “{m.group(0)}”", "url": url, "date": None, "source": src, "kind": "profile"})
        if ev:
            groups[g] = ev[:10]
    print(f"[ok] AI: {len(items)} items, {len(groups)} groups with reported AI use", file=sys.stderr)
    return items[:300], groups

# ---------- Agentic AI attack framework signatures (ARTEX, CAIRN, ...) ----------
AGENTIC_REPO = "https://github.com/ThreatDefence/agentic-attack-detections"
AGENTIC_CSV = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/sentinel-watchlist.csv"
MATCHABLE = {"ipv4", "ipv6", "domain", "url", "sha256", "md5"}

@source("Agentic attack signatures")
def agentic_signatures():
    import csv, io
    return list(csv.DictReader(io.StringIO(get(AGENTIC_CSV).decode("utf-8", "replace"))))

def _ioc_keys(v):
    v = (v or "").strip().lower()
    keys = {v}
    m = re.match(r"^(?:[a-z]+://)?([^/:?#]+)", v)
    if m:
        keys.add(m.group(1))
    return keys

def agentic_analysis(rows, data, aliases):
    """Summarise frameworks and look for exact matches with IoCs, victims and groups."""
    from collections import Counter
    fws, index = {}, {}
    for r in rows:
        names = (r.get("framework") or "").split()
        actor = (r.get("actor") or "").strip()
        for f in names:
            d = fws.setdefault(f, {"id": f, "name": f.upper() if len(f) <= 5 else f.replace("-", " ").title(), "iocs": 0, "types": Counter(), "reports": {}, "actors": set(), "last": ""})
            d["iocs"] += 1
            d["types"][r.get("type") or "?"] += 1
            own = actor.endswith(" operators") and f.replace("-", "") in re.sub(r"[\s-]", "", actor[:-10].lower())
            if own and len(names) == 1:
                d["name"] = actor[:-10]
            elif actor and not own:
                d["actors"].add(actor)
            src, url = r.get("source") or "", r.get("source_url") or ""
            if url and not src.startswith("ThreatDefence"):
                d["reports"][url] = {"source": src, "url": url, "date": r.get("reported") or ""}
            d["last"] = max(d["last"], r.get("reported") or "")
        if (r.get("type") or "") in MATCHABLE and r.get("value"):
            index[r["value"].strip().lower()] = r
    matches = []
    def hit(where, value, url, extra=None):
        for k in _ioc_keys(value):
            r = index.get(k)
            if r:
                m = {"where": where, "value": value, "url": url, "framework": r["framework"], "type": r["type"],
                     "context": r.get("context") or "", "report": r.get("source_url") or "", "reported": r.get("reported") or ""}
                m.update(extra or {})
                matches.append(m)
                return r
    for i in data.get("iocs", []):
        val = i.get("ioc") or ""
        if i.get("type") == "ip:port":
            val = val.rsplit(":", 1)[0]
        if hit(f"IoC ({i.get('source')})", val, i.get("url")):
            i["ai_sig"] = True
    for v in data.get("ransomware", []):
        r = v.get("domain") and hit("Ransomware victim domain", v["domain"], None, {"victim": v.get("victim"), "group": v.get("group")})
        if r:
            v["ai_sig"] = r["framework"]
    for c in data.get("certs", []):
        for n in (c.get("name") or "").split(", "):
            if hit("Certificate (crt.sh)", n, c.get("url")):
                break
    # ransomware groups named as operators of a framework
    for g, names in aliases.items():
        pats = [re.compile(r"(?<!\w)" + re.escape(x) + r"(?!\w)", re.I) for x in names if x and len(x) >= 4]
        for f in fws.values():
            hits = [a for a in f["actors"] if any(p.search(a) for p in pats)]
            if hits:
                data["ai_groups"].setdefault(g, []).insert(0, {"title": f"Signatures: {f['name']} attributed to {hits[0]}", "kind": "signature",
                                                                 "url": f"{AGENTIC_REPO}/tree/main/frameworks/{f['id']}", "date": None, "source": "agentic-attack-detections"})
    # news naming a framework seen in real attacks
    wild = [f for f in fws.values() if f["reports"] and len(f["name"]) >= 5]
    for n in data.get("ai", []):
        fs = [f["name"] for f in wild if re.search(r"(?<!\w)" + re.escape(f["name"]) + r"(?!\w)", n["title"], re.I)]
        if fs:
            n["frameworks"] = fs
    out = []
    for f in fws.values():
        out.append({"id": f["id"], "name": f["name"], "iocs": f["iocs"], "types": dict(f["types"].most_common(6)),
                    "actors": sorted(f["actors"])[:6], "reports": sorted(f["reports"].values(), key=lambda x: x["date"], reverse=True)[:5],
                    "last": f["last"], "url": f"{AGENTIC_REPO}/tree/main/frameworks/{f['id']}",
                    "hits": sum(1 for m in matches if f["id"] in m["framework"].split())})
    out.sort(key=lambda x: (-x["hits"], -len(x["reports"]), -x["iocs"]))
    print(f"[ok] Agentic: {len(out)} framework, {len(index)} matchable IoCs, {len(matches)} matches", file=sys.stderr)
    return {"frameworks": out, "matches": matches[:200], "repo": AGENTIC_REPO, "indicators": len(index)}

# ---------- Reliability ----------
CERT_SRC = re.compile(r"CERT|CSIRT|ACN|CISA|NCSC|BSI|ANSSI|CCCS|ACSC|IC3|FBI|Europol|JPCERT|KrCERT|HKCERT|INCIBE|CCB|Agency", re.I)

def confirm_victims(data):
    """Match victims to independent reports already collected: national CERT/agency advisories and news.
    A match needs the full victim name (or its domain) in the report title. Leak-site aggregators don't count here."""
    reports = []
    for kind in ("advisories", "news", "breaches", "intel"):
        for n in data.get(kind, []):
            t = n.get("title") or n.get("name") or ""
            if not t or not n.get("url"):
                continue
            cert = kind == "advisories" and (n.get("category") == "Agency" or bool(CERT_SRC.search(n.get("source") or "")))
            if kind == "advisories" and not cert:
                continue  # vendor advisories don't confirm victims
            reports.append((t.lower(), {"title": t, "url": n["url"], "source": n.get("source") or kind, "date": n.get("date"),
                                        "kind": "cert" if cert else "news"}))
    hits = 0
    for v in data["ransomware"]:
        name = LEGAL.sub("", (v.get("victim") or "").lower())
        name = re.sub(r"\s+", " ", re.sub(r"[^\w&' .-]", " ", name)).strip(" .-")
        pats = []
        if len(re.sub(r"[^a-z0-9]", "", name)) >= 6 and "*" not in (v.get("victim") or "") and not re.fullmatch(r"[\w-]+\.[a-z.]{2,6}", name):
            pats.append(re.compile(r"(?<![\w])" + re.escape(name) + r"(?![\w])"))
        if v.get("domain") and "." in v["domain"]:
            pats.append(re.compile(r"(?<![\w.])" + re.escape(v["domain"].lower()) + r"(?![\w])"))
            base = v["domain"].lower().split(".")[0]
            if len(base) >= 6:
                pats.append(re.compile(r"(?<![\w])" + re.escape(base) + r"(?![\w])"))
        if not pats:
            continue
        found = [r for t, r in reports if any(p.search(t) for p in pats)]
        seen, conf = set(), []
        for r in found:
            if r["url"] not in seen:
                seen.add(r["url"]); conf.append(r)
        conf += [{"title": "Press coverage", "url": u, "source": "ransomware.live press", "date": None, "kind": "news"}
                 for u in (v.get("press") or []) if u not in seen]
        if conf:
            v["confirmations"] = conf[:6]
            v["verified"] = "cert" if any(c["kind"] == "cert" for c in conf) else "news"
            hits += 1
    print(f"[ok] Victims confirmed by CERT advisories or news: {hits}", file=sys.stderr)

def _clamp(x):
    return max(0.0, min(1.0, x))

# Fuzzy reliability: each rule fires with a strength 0..1 and pulls the score toward its output value.
# Score = weighted average of rule outputs. Flag: green >= 75 (verified), yellow 50-74 (partial), red < 50 (low).
FUZZY_OUT = {"verified": 95, "strong": 74, "partial": 60, "weak": 45, "low": 25, "bad": 15}

def confidence(v, profiled, gcount=None):
    """Fuzzy-logic reliability of a ransomware claim. Returns (score 0-100, list of fired rules)."""
    n = len({s["name"] for s in v.get("sources") or []})
    kinds = {c["kind"] for c in v.get("confirmations") or []}
    # memberships
    corr_low, corr_med, corr_high = _clamp(2 - n), _clamp(1 - abs(n - 2)), _clamp(n - 2)
    cert, news = (1.0 if "cert" in kinds else 0.0), (0.8 if "news" in kinds else 0.0)
    detail = _clamp((0.4 if v.get("domain") else 0) + (0.3 if v.get("facts") or len(v.get("description") or "") > 80 else 0)
                    + (0.3 if v.get("published") else 0) + (0.2 if (v.get("infostealer") or {}).get("employees") else 0))
    g = v.get("group") or ""
    track = 1.0 if g in profiled else _clamp((gcount or {}).get(g, 0) / 15)
    try:
        age = (NOW - dt.datetime.fromisoformat(v["date"].replace("Z", "+00:00"))).days
    except Exception:
        age = 0
    stale = 0.0 if kinds else _clamp((age - 7) / 23)   # still unconfirmed after a week or more
    repost = 1.0 if v.get("repost") else 0.0
    unnamed = 1.0 if re.search(r"^unknown|\.\.\.|redacted|\*|^\W*$", (v.get("victim") or "").strip(), re.I) else 0.0
    rules = [  # (label, strength, output, weight)
        ("confirmed by a CERT/agency advisory", cert, "verified", 3),
        ("confirmed by news reports", news, "verified", 3),
        (f"{n} independent trackers", min(corr_high, 1), "strong", 1),
        (f"{n} independent trackers", corr_med, "partial", 1),
        ("only 1 tracker", corr_low, "weak", 1),
        ("details in the claim (domain, data, facts)", detail, "partial", 1),
        ("established group", track * 0.5, "partial", 1),
        ("little-known group", (1 - track), "low", 1),
        ("possible re-post of an old claim", repost, "low", 1.5),
        ("victim not named", unnamed, "bad", 1.5),
        ("unconfirmed for over a week", stale * 0.6, "low", 1),
    ]
    num = den = 0.0
    why = []
    for label, w, out, k in rules:
        if w <= 0:
            continue
        num += w * k * FUZZY_OUT[out]; den += w * k
        why.append(f"{label} → {out} ({w * k:.1f})")
    score = round(num / den) if den else 30
    return max(5, min(98, score)), why

# ---------- Malpedia ----------
def malpedia_profiles(groups):
    try:
        fams = json.loads(get("https://malpedia.caad.fkie.fraunhofer.de/api/get/families", timeout=180))
    except Exception as e:
        errors.append(f"Malpedia: {e}")
        return {}
    idx = {}
    for fid, f in fams.items():
        names = [f.get("common_name") or ""] + (f.get("alt_names") or []) + [fid.split(".", 1)[-1]]
        for n in names:
            k = _norm(n)
            if len(k) >= 3:
                idx.setdefault(k, []).append(fid)
    out = {}
    for g in groups:
        ids = idx.get(_norm(g))
        if not ids:
            continue
        fid = sorted(ids, key=lambda x: (not x.startswith("win."), x))[0]
        f = fams[fid]
        urls = f.get("urls") or []
        out[g] = {"family": fid, "name": f.get("common_name") or fid, "url": f"https://malpedia.caad.fkie.fraunhofer.de/details/{fid}",
                  "alt_names": (f.get("alt_names") or [])[:8], "description": (f.get("description") or "")[:500],
                  "refs": urls[-5:][::-1], "ref_count": len(urls),
                  "actors": [a.get("value") if isinstance(a, dict) else a for a in (f.get("attribution") or [])][:5],
                  "platforms": sorted({i.split(".")[0] for i in ids})}
    print(f"[ok] Malpedia: {len(out)} groups", file=sys.stderr)
    return out

# ---------- MITRE ATT&CK ----------
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",  # fallback only
                "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact"]

def _norm(n):
    n = (n or "").lower()
    for suf in (" ransomware", " team", " group", " locker"):
        n = n.replace(suf, "")
    return re.sub(r"[^a-z0-9]", "", n)

def mitre_profiles(victims):
    """ATT&CK profiles of ransomware groups active in the last 30 days."""
    from collections import Counter
    active = Counter(v["group"] for v in victims if v.get("group"))
    try:
        bundle = json.loads(get("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", timeout=180))
    except Exception as e:
        errors.append(f"MITRE ATT&CK: {e}")
        return {"profiles": [], "unmatched": [[g, n] for g, n in active.most_common(40)]}
    objs = {o["id"]: o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    def ext(o):
        r = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        return r.get("external_id"), r.get("url")
    # tactic order from the matrix itself (ATT&CK v18 split defense-evasion into stealth and defense-impairment)
    matrix = next((o for o in objs.values() if o.get("type") == "x-mitre-matrix"), None)
    tactic_objs = [objs[t] for t in (matrix or {}).get("tactic_refs", []) if t in objs]
    order = [o["x_mitre_shortname"] for o in tactic_objs] or TACTIC_ORDER
    uses, rel_cves = {}, {}
    for o in bundle["objects"]:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and not o.get("revoked"):
            uses.setdefault(o["source_ref"], []).append(o["target_ref"])
            for c in CVE_RE.findall(o.get("description") or ""):
                rel_cves.setdefault(o["source_ref"], set()).add(c.upper())
    index = {}
    for o in objs.values():
        if o.get("type") in ("intrusion-set", "malware", "tool"):
            for n in [o.get("name")] + (o.get("aliases") or []) + (o.get("x_mitre_aliases") or []):
                k = _norm(n)
                if len(k) >= 3:
                    index.setdefault(k, o["id"])
    def technique_list(ids):
        out = {}
        for t in ids:
            o = objs.get(t)
            if not o or o.get("type") != "attack-pattern":
                continue
            tid, url = ext(o)
            tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
            out[tid] = {"id": tid, "name": o["name"], "url": url, "tactics": tactics}
        return sorted(out.values(), key=lambda x: x["id"] or "")
    profiles, unmatched = [], []
    for g, n in active.most_common(60):
        oid = index.get(_norm(g))
        if not oid:
            unmatched.append([g, n])
            continue
        o = objs[oid]
        if o["type"] != "intrusion-set" and not re.search(r"ransom|extort|leak", o.get("description") or "", re.I):
            unmatched.append([g, n])  # same name as unrelated software (e.g. "Aurora" is an alias of Hydraq)
            continue
        mid, url = ext(o)
        targets = uses.get(oid, [])
        techs = technique_list(targets)
        software = [objs[t]["name"] for t in targets if t in objs and objs[t].get("type") in ("malware", "tool")]
        software_refs = {objs[t]["name"]: {"name": objs[t]["name"], "type": objs[t]["type"], "id": ext(objs[t])[0], "url": ext(objs[t])[1]}
                         for t in targets if t in objs and objs[t].get("type") in ("malware", "tool")}
        groups = [objs[r]["name"] for r, ts in uses.items() if oid in ts and r in objs and objs[r].get("type") == "intrusion-set"]
        if o["type"] != "intrusion-set":  # software: only its own techniques, not those of the groups using it
            pass
        by_tactic = {t: [x["id"] for x in techs if t in x["tactics"]] for t in order}
        q = urllib.parse.quote
        cves = set(rel_cves.get(oid, set())) | {c.upper() for c in CVE_RE.findall(o.get("description") or "")}
        for r, ts in uses.items():  # CVEs used by groups that use this software
            if oid in ts:
                cves |= rel_cves.get(r, set())
        profiles.append({
            "cves": sorted(cves),
            "group": g, "victims": n, "name": o["name"], "type": o["type"], "id": mid, "url": url,
            "aliases": sorted(set((o.get("aliases") or []) + (o.get("x_mitre_aliases") or [])) - {o["name"]})[:8],
            "description": re.sub(r"\s*\(Citation:[^)]*\)", "", o.get("description") or "")[:600].strip(),
            "techniques": techs, "by_tactic": {k: v for k, v in by_tactic.items() if v},
            "software": sorted(set(software))[:20], "used_by": sorted(set(groups))[:10],
            "software_refs": [software_refs[n] for n in sorted(software_refs)][:20],
            "sigma": "https://github.com/search?type=code&q=" + q("repo:SigmaHQ/sigma " + o["name"]),
            "yara": "https://github.com/search?type=code&q=" + q("repo:Neo23x0/signature-base " + o["name"]),
            "malpedia": "https://malpedia.caad.fkie.fraunhofer.de/search?q=" + q(o["name"]),
        })
    # full Enterprise matrix for the ATT&CK matrix page and entity pages (written to attack.json, not data.json)
    catalog = {"version": next((o.get("x_mitre_version") for o in objs.values() if o.get("type") == "x-mitre-collection"), None),
               "tactics": [{"id": ext(o)[0], "short": o["x_mitre_shortname"], "name": o["name"], "url": ext(o)[1]} for o in tactic_objs],
               "techniques": {}, "mitigations": {}}
    mitigates = {}
    for o in bundle["objects"]:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates" and not o.get("revoked") \
                and o["source_ref"] in objs and o["target_ref"] in objs:
            mid = ext(objs[o["source_ref"]])[0]
            if mid and mid.startswith("M"):
                mitigates.setdefault(o["target_ref"], set()).add(mid)
                c = objs[o["source_ref"]]
                catalog["mitigations"][mid] = {"name": c["name"], "url": ext(c)[1]}
    for o in objs.values():
        if o.get("type") != "attack-pattern":
            continue
        tid, url = ext(o)
        if not tid:
            continue
        tac = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        catalog["techniques"][tid] = {k: v for k, v in {"name": o["name"], "tactics": tac, "url": url,
                                      "m": sorted(mitigates.get(o["id"], [])) or None}.items() if v}
    return {"profiles": profiles, "unmatched": unmatched, "catalog": catalog}

def write_attack(data, victims30, outdir):
    """attack.json (Enterprise matrix + techniques of each active group) and ATT&CK Navigator layers in api/attack/."""
    cat = data["mitre"].pop("catalog", None)
    if not cat or not cat.get("techniques"):
        return
    from collections import Counter
    vcount = Counter(v.get("group") for v in victims30 if v.get("group"))
    groups = {}
    for p in data["mitre"]["profiles"]:
        groups[p["group"]] = {"name": p["name"], "type": p["type"], "id": p["id"], "url": p["url"], "victims": vcount.get(p["group"], p["victims"]),
                              "techniques": [t["id"] for t in p["techniques"] if t["id"] in cat["techniques"]]}
    out = dict(cat, generated=data["generated"], groups=groups,
               unmatched=[[g, vcount.get(g, n)] for g, n in data["mitre"].get("unmatched", [])])
    os.makedirs(os.path.join(outdir, "api", "attack"), exist_ok=True)
    json.dump(out, open(os.path.join(outdir, "attack.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    base = "https://massan71.github.io/breach-monitor/"
    ver = str(cat.get("version") or "").split(".")[0] or "18"
    def layer(name, desc, scores, link):
        mx = max((v[0] for v in scores.values()), default=1)
        techs = []
        for tid, (sc, cm) in sorted(scores.items()):
            techs.append({"techniqueID": tid, "score": sc, "comment": cm, "enabled": True, "showSubtechniques": "." not in tid})
        return {"name": name, "versions": {"attack": ver, "navigator": "5.1.0", "layer": "4.5"}, "domain": "enterprise-attack",
                "description": desc, "sorting": 3, "hideDisabled": False, "techniques": techs,
                "gradient": {"colors": ["#fde2e2", "#e5484d"], "minValue": 0, "maxValue": mx},
                "legendItems": [], "metadata": [{"name": "generated", "value": data["generated"]}, {"name": "source", "value": "Red Pill (MITRE ATT&CK data)"}],
                "links": [{"label": "Red Pill", "url": link}], "showTacticRowBackground": False, "selectTechniquesAcrossTactics": True}
    layers = {}
    allsc = {}
    for g, G in groups.items():
        sc = {t: (1, f'{G["name"]} ({G["id"]})') for t in G["techniques"]}
        if not sc:
            continue
        slug = _slug(g)
        json.dump(layer(f'{G["name"]} · Red Pill', f'Techniques of {G["name"]} ({G["id"]}) in MITRE ATT&CK, {G["victims"]} ransomware victims claimed in the last 30 days.',
                        sc, base + "entity.html?id=intrusion-set--" + slug),
                  open(os.path.join(outdir, "api", "attack", slug + ".json"), "w"), separators=(",", ":"))
        layers[g] = base + "api/attack/" + slug + ".json"
        for t in G["techniques"]:
            allsc.setdefault(t, []).append(G["name"])
    json.dump(layer("Active ransomware groups · Red Pill", f"Score = number of ransomware groups active in the last 30 days that use the technique ({len(groups)} groups with an ATT&CK profile).",
                    {t: (len(v), ", ".join(sorted(v))) for t, v in allsc.items()}, base + "matrix.html"),
              open(os.path.join(outdir, "api", "attack", "active-groups.json"), "w"), separators=(",", ":"))
    print(f"[ok] ATT&CK matrix: {len(cat['techniques'])} techniques, {len(groups)} groups, {len(layers)} Navigator layers", file=sys.stderr)

# ---------- Statistics ----------
def stats(victims):
    from collections import Counter
    def top(field, n=12):
        return Counter(v[field] or "N/A" for v in victims).most_common(n)
    days = Counter((v["date"] or "")[:10] for v in victims)
    all_countries = Counter(v["country"] for v in victims if v.get("country")).most_common()
    groups = [g for g, _ in top("group", 15) if g != "N/A"]
    gd = Counter((v["group"], (v["date"] or "")[:10]) for v in victims if v["group"] in groups)
    sectors = [x for x, _ in top("sector", 10) if x != "N/A"]
    ctry = [x for x, _ in all_countries[:12]]
    sc = Counter((v["sector"], v["country"]) for v in victims if v.get("sector") in sectors and v.get("country") in ctry)
    return {"days": sorted(days.items()), "groups": top("group"), "countries": top("country"),
            "sectors": top("sector"), "total": len(victims),
            "all_countries": all_countries, "unknown_country": sum(1 for v in victims if not v.get("country")),
            "group_days": {"groups": groups, "days": sorted(d for d in days if d),
                           "counts": [[g, d, n] for (g, d), n in gd.items()]},
            "sector_country": {"sectors": sectors, "countries": ctry,
                               "counts": [[a, b, n] for (a, b), n in sc.items()]}}

# ---------- Watchlist and alerts ----------
def load_watchlist(path="watchlist.txt"):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    except FileNotFoundError:
        return []

def watch_matches(terms, data):
    pats = [(t, re.compile(r"(?<![\w])" + re.escape(t) + r"(?![\w])", re.I)) for t in terms]
    out = []
    def check(kind, item, text, title, key):
        for t, p in pats:
            if p.search(text or ""):
                out.append({"term": t, "kind": kind, "title": title, "date": item.get("date"),
                            "url": item.get("url") or (item.get("sources") or [{}])[0].get("url", ""), "key": key})
                break
    for v in data["ransomware"]:
        check("Ransomware", v, " ".join([v["victim"], v.get("domain", ""), v.get("description", "")]),
              f'{v["victim"]} ({v["group"]})', "r:" + v["victim"] + v["group"])
    for c in data["cves"]:
        check("CVE", c, c["description"], f'{c["id"]} {c["severity"]}', "c:" + c["id"])
    for k in data["kev"]:
        check("KEV", k, " ".join([k["vendor"] or "", k["product"] or "", k["title"] or ""]), f'{k["id"]} {k["vendor"]} {k["product"]}', "k:" + k["id"])
    for kind in ("advisories", "news", "intel", "phishing"):
        for n in data[kind]:
            if kind == "advisories" and n.get("category") == "Vendor":
                continue  # a vendor's advisories always mention that vendor
            check(kind.capitalize(), n, n["title"], n["title"], "n:" + (n.get("url") or n["title"]))
    for e in data["exploits"]:
        check("Exploit", e, e["title"] + " " + (e.get("description") or ""), e["title"], "e:" + e["url"])
    for c in data["certs"]:
        out.append({"term": c["domain"], "kind": "Certificate", "title": c["name"], "date": c["date"], "url": c["url"], "key": "x:" + c["url"]})
    for b in data["breaches"]:
        check("Data breach", b, b["name"] + " " + b["domain"], b["name"], "b:" + b["name"])
    out.sort(key=lambda x: x["date"] or "", reverse=True)
    return out

def send_alerts(matches, path="data/alerted.json"):
    tg_token, tg_chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    smtp_host, mail_to = os.environ.get("SMTP_HOST"), os.environ.get("ALERT_EMAIL_TO")
    if not ((tg_token and tg_chat) or (smtp_host and mail_to)):
        return
    try:
        seen = set(json.load(open(path)))
    except Exception:
        seen = set()
    new = [m for m in matches if m["key"] not in seen]
    if new:
        lines = [f'• [{m["kind"]}] {m["title"]} (watch: {m["term"]})\n  {m["url"]}' for m in new[:40]]
        text = f"Red Pill: {len(new)} new watchlist matches\n\n" + "\n".join(lines)
        if tg_token and tg_chat:
            try:
                get(f"https://api.telegram.org/bot{tg_token}/sendMessage",
                    data=urllib.parse.urlencode({"chat_id": tg_chat, "text": text[:4000], "disable_web_page_preview": "true"}).encode())
            except Exception as e:
                errors.append(f"Telegram: {e}")
        if smtp_host and mail_to:
            try:
                msg = EmailMessage()
                msg["Subject"] = f"Red Pill: {len(new)} new watchlist matches"
                msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER")
                msg["To"] = mail_to
                msg.set_content(text)
                with smtplib.SMTP(smtp_host, int(os.environ.get("SMTP_PORT") or "587"), timeout=60) as s:
                    s.starttls()
                    if os.environ.get("SMTP_USER"):
                        s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
                    s.send_message(msg)
            except Exception as e:
                errors.append(f"Email: {e}")
    with open(path, "w") as f:
        json.dump(sorted(seen | {m["key"] for m in matches}), f)

# ---------- Normalisation ----------
COUNTRIES = {
    "US": "United States", "USA": "United States", "UNITED STATES OF AMERICA": "United States",
    "GB": "United Kingdom", "UK": "United Kingdom", "IT": "Italy", "DE": "Germany", "FR": "France",
    "ES": "Spain", "PT": "Portugal", "NL": "Netherlands", "BE": "Belgium", "CH": "Switzerland",
    "AT": "Austria", "IE": "Ireland", "SE": "Sweden", "NO": "Norway", "DK": "Denmark", "FI": "Finland",
    "PL": "Poland", "CZ": "Czechia", "SK": "Slovakia", "HU": "Hungary", "RO": "Romania", "BG": "Bulgaria",
    "GR": "Greece", "HR": "Croatia", "SI": "Slovenia", "RS": "Serbia", "UA": "Ukraine", "RU": "Russia",
    "TR": "Turkey", "IL": "Israel", "AE": "UAE", "SA": "Saudi Arabia", "QA": "Qatar", "KW": "Kuwait",
    "EG": "Egypt", "MA": "Morocco", "ZA": "South Africa", "NG": "Nigeria", "KE": "Kenya",
    "IN": "India", "PK": "Pakistan", "BD": "Bangladesh", "CN": "China", "HK": "Hong Kong", "TW": "Taiwan",
    "JP": "Japan", "KR": "South Korea", "SG": "Singapore", "MY": "Malaysia", "ID": "Indonesia",
    "TH": "Thailand", "VN": "Vietnam", "PH": "Philippines", "AU": "Australia", "NZ": "New Zealand",
    "CA": "Canada", "MX": "Mexico", "BR": "Brazil", "AR": "Argentina", "CL": "Chile", "CO": "Colombia",
    "PE": "Peru", "EC": "Ecuador", "VE": "Venezuela", "UY": "Uruguay", "PR": "Puerto Rico",
    "IR": "Iran", "IQ": "Iraq", "JO": "Jordan", "LB": "Lebanon", "PS": "Palestine", "LU": "Luxembourg",
    "IO": "British Indian Ocean Territory", "LT": "Lithuania", "LV": "Latvia", "EE": "Estonia",
    "IS": "Iceland", "MT": "Malta", "CY": "Cyprus", "KZ": "Kazakhstan", "LK": "Sri Lanka", "NP": "Nepal",
    "UNITED ARAB EMIRATES": "UAE",
}
JUNK = {"", "none", "null", "n/a", "na", "-", "not found", "unknown", "no description.",
        "no description", "non disponibile", "nd", "n.d."}

def clean(v):
    v = (v or "").strip() if isinstance(v, str) else (str(v) if v is not None else "")
    return "" if v.lower() in JUNK else v

def norm_country(c):
    c = clean(c)
    return COUNTRIES.get(c.upper(), c)

def norm_group(g):
    """One spelling per group across sources: 'Inc Ransom' / 'incransom', 'The Gentlemen' / 'thegentlemen', 'soulgroup' / 'soul'."""
    g = re.sub(r"[\s_\-]+", "", clean(g).lower())
    for suf in ("ransomware", "group", "team"):
        if g.endswith(suf) and len(g) > len(suf) + 2:
            g = g[: -len(suf)]
    return g

def norm_domain(d):
    d = clean(d).lower().split(",")[0].strip()
    d = d.replace("https://", "").replace("http://", "").split("/")[0]
    return d[4:] if d.startswith("www.") else d

def normalize(v):
    v["victim"] = clean(v.get("victim"))
    v["group"] = norm_group(v.get("group"))
    v["country"] = norm_country(v.get("country"))
    v["sector"] = clean(v.get("sector"))
    v["domain"] = norm_domain(v.get("domain"))
    desc = clean(v.get("description"))
    if v["domain"] and desc.lower().startswith(v["domain"]):
        desc = desc[len(v["domain"]):].strip()
    v["description"] = clean(desc)
    return v

LEGAL = re.compile(r"\b(inc|llc|llp|ltd|limited|corp|corporation|company|gmbh|srl|s\.r\.l|spa|s\.p\.a|sas|bv|ag|plc|pty|the)\b\.?")

def core_name(n):
    """Victim name without punctuation, legal suffixes, TLDs or masking, for duplicate detection."""
    n = (n or "").lower()
    n = re.sub(r"https?://|www\.", "", n)
    n = re.sub(r"\.(com|net|org|co|io|[a-z]{2})(\.[a-z]{2})?\b", "", n)
    n = re.sub(r"\*+.*$", "", n)
    n = LEGAL.sub("", n)
    return re.sub(r"[^a-z0-9]", "", n)

def vkeys(v):
    ks = []
    if v.get("domain"):
        ks.append("d:" + v["domain"])
    c = core_name(v.get("victim"))
    if len(c) >= 3:
        ks.append("n:" + c + "@" + (v.get("group") or ""))
    if "*" in (v.get("victim") or ""):  # masked names, e.g. am***s.com vs am*****s.com from different trackers
        ks.append("m:" + re.sub(r"\*+", "*", v["victim"].lower()) + "@" + (v.get("group") or ""))
    return ks or ["r:" + (v.get("victim") or "") + "@" + (v.get("group") or "")]

DUPES = {}

def merge_victims(lists):
    """Merge sources: one row per victim (same domain, or same name and group), earliest date, all sources."""
    rows, index, raw = [], {}, 0
    for v in lists:
        v = normalize(dict(v))
        if not v["victim"] or not v.get("date"):
            continue
        raw += 1
        ks = vkeys(v)
        o = next((index[k] for k in ks if k in index), None)
        if o is None:
            if not v.get("sources"):
                v["sources"] = [{"name": v.pop("source", ""), "url": v.pop("url", "")}]
            rows.append(v)
            for k in ks:
                index[k] = v
            continue
        srcs = v.get("sources") or [{"name": v.get("source"), "url": v.get("url", "")}]
        for sr in srcs:
            cur = next((x for x in o["sources"] if x["name"] == sr["name"]), None)
            if cur is None:
                o["sources"].append(sr)
            elif sr.get("url") and (not cur.get("url") or cur["url"].rstrip("/") == "https://ransomfeed.it"):
                cur["url"] = sr["url"]
        o["date"] = min(o["date"], v["date"])
        for f in ("country", "sector", "description", "domain", "group", "attack_date", "data_size", "ransom",
                  "screenshot", "press", "city", "region", "published", "facts", "infostealer", "country_src"):
            if not o.get(f) and v.get(f):
                o[f] = v[f]
        for k in vkeys(o) + ks:
            index[k] = o
    DUPES["victim rows merged"] = raw - len(rows)
    rows = unmask_victims(rows)
    return sorted(rows, key=lambda x: x["date"], reverse=True)

def unmask_victims(rows):
    """Masked names (e.g. am***s.com) are never guessed. A masked row is merged into another row only when a
    different source lists the full name for the same group within 3 days, the full name fits the mask, and
    exactly one such row exists. Otherwise the name stays masked."""
    def ts(v):
        try:
            return dt.datetime.fromisoformat(v["date"].replace("Z", "+00:00"))
        except Exception:
            return None
    full = [v for v in rows if "*" not in (v.get("victim") or "")]
    drop, n = set(), 0
    for m in rows:
        name = (m.get("victim") or "").strip().lower()
        if "*" not in name:
            continue
        parts = [p for p in re.split(r"\*+", name)]
        if sum(len(p) for p in parts) < 3:
            continue  # too little of the name visible to match safely
        rx = re.compile("".join(re.escape(p) + (".+" if i < len(parts) - 1 else "") for i, p in enumerate(parts)))
        tm = ts(m)
        cands = [v for v in full if v.get("group") == m.get("group") and tm and ts(v) and abs((ts(v) - tm).total_seconds()) <= 3 * 86400
                 and (rx.fullmatch((v.get("victim") or "").strip().lower()) or (v.get("domain") and rx.fullmatch(v["domain"].lower())))
                 and {s["name"] for s in v.get("sources") or []} - {s["name"] for s in m.get("sources") or []}]
        if len(cands) != 1:
            continue
        o = cands[0]
        for sr in m.get("sources") or []:
            if not any(x["name"] == sr["name"] for x in o["sources"]):
                o["sources"].append(sr)
        o["date"] = min(o["date"], m["date"])
        o.setdefault("masked_as", []).append(m["victim"])
        for f in ("country", "sector", "description", "domain"):
            if not o.get(f) and m.get(f):
                o[f] = m[f]
        drop.add(id(m)); n += 1
    print(f"[ok] Masked names resolved by another source's full name: {n}", file=sys.stderr)
    DUPES["masked names resolved"] = n
    return [v for v in rows if id(v) not in drop]

def _ukey(u):
    u = (u or "").strip().lower()
    u = re.sub(r"^https?://(www\.)?", "", u)
    u = re.sub(r"[?&](utm_[^=]+|ref|source|rss)=[^&#]*", "", u)
    return u.split("#")[0].rstrip("/?")

def _tkey(t):
    return re.sub(r"[^a-z0-9]", "", (t or "").lower())[:120]

def dedupe_lists(data):
    """Remove duplicates from every list after download; keep the first item and note the other sources."""
    def run(name, items, keyfns):
        seen, out = {}, []
        for it in items:
            ks = [k for k in (f(it) for f in keyfns) if k]
            hit = next((seen[k] for k in ks if k in seen), None)
            if hit is None:
                out.append(it)
                for k in ks:
                    seen[k] = it
            else:
                src = it.get("source")
                if src and src != hit.get("source") and src not in hit.setdefault("also", []):
                    hit["also"].append(src)
        DUPES[name] = len(items) - len(out)
        return out
    title_url = [lambda x: "u:" + _ukey(x.get("url")) if x.get("url") else None, lambda x: "t:" + _tkey(x.get("title")) if len(_tkey(x.get("title"))) > 15 else None]
    for k in ("news", "intel", "advisories", "phishing", "ai", "takedowns"):
        if k in data:
            data[k] = run(k, data[k], title_url)
    data["exploits"] = run("exploits", data["exploits"], [lambda x: "u:" + _ukey(x.get("url")) if x.get("url") else None])
    data["breaches"] = run("breaches", data["breaches"], [lambda x: "u:" + _ukey(x.get("url")) if x.get("url") else None,
                                                          lambda x: "n:" + _tkey(x.get("name")) if len(_tkey(x.get("name"))) > 3 else None])
    data["cves"] = run("cves", data["cves"], [lambda x: x.get("id")])
    data["kev"] = run("kev", data["kev"], [lambda x: x.get("id")])
    data["iocs"] = run("iocs", data["iocs"], [lambda x: (x.get("type", "").split(":")[0] + "|" + (x.get("ioc") or "").strip().lower())])
    data["certs"] = run("certs", data.get("certs", []), [lambda x: x.get("url")])
    print("[ok] Duplicates removed: " + ", ".join(f"{k} {n}" for k, n in DUPES.items()), file=sys.stderr)
    data["duplicates_removed"] = dict(DUPES)

def load_history(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

# ---------- Main ----------
def recent(items, days=DAYS):
    cutoff = (NOW - dt.timedelta(days=days)).isoformat().replace("+00:00", "Z")
    return [i for i in items if (i.get("date") or "") >= cutoff]

HISTORY = "data/victims.json"  # history kept in the repo: the APIs only return the latest ~100 victims

# ---------- Context: group stats, trends, re-posts, takedowns, patch-first, exposure, third-party risk ----------
LINEAGE = {  # publicly reported rebrands / successors (kept short, with a source to read)
    "royal": ("BlackSuit", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a"),
    "blacksuit": ("Royal (predecessor); Chaos reported as successor", "https://blog.talosintelligence.com/new-chaos-ransomware/"),
    "hive": ("Hunters International (reported successor)", "https://www.bleepingcomputer.com/news/security/hunters-international-ransomware-gang-rebrands-as-world-leaks/"),
    "hunters": ("World Leaks (rebrand, 2025)", "https://www.bleepingcomputer.com/news/security/hunters-international-ransomware-gang-rebrands-as-world-leaks/"),
    "worldleaks": ("Hunters International (predecessor)", "https://www.bleepingcomputer.com/news/security/hunters-international-ransomware-gang-rebrands-as-world-leaks/"),
    "lockbit3": ("LockBit, disrupted by Operation Cronos (Feb 2024)", "https://www.europol.europa.eu/media-press/newsroom/news/law-enforcement-disrupt-worlds-biggest-ransomware-operation"),
    "lockbit5": ("LockBit, disrupted by Operation Cronos (Feb 2024)", "https://www.europol.europa.eu/media-press/newsroom/news/law-enforcement-disrupt-worlds-biggest-ransomware-operation"),
    "alphv": ("ALPHV/BlackCat, exit scam March 2024", "https://www.bleepingcomputer.com/news/security/blackcat-ransomware-shuts-down-in-exit-scam-blames-the-feds/"),
    "conti": ("Conti, split into several groups in 2022 (Black Basta, Royal and others reported)", "https://www.bleepingcomputer.com/news/security/conti-ransomware-finally-shuts-down-data-leak-negotiation-sites/"),
}
TAKEDOWN_RE = re.compile(r"takedown|taken down|seiz|arrest|dismantl|disrupt|sanction|indict|extradit|charged|law enforcement|operation [A-Z]|shut(?:s|ting)? down|decryptor", re.I)

def _week_cmp(victims, field, now):
    from collections import Counter
    w1 = (now - dt.timedelta(days=7)).isoformat()[:19]
    w2 = (now - dt.timedelta(days=14)).isoformat()[:19]
    cur = Counter(v.get(field) for v in victims if v.get(field) and (v.get("date") or "") >= w1)
    prev = Counter(v.get(field) for v in victims if v.get(field) and w2 <= (v.get("date") or "") < w1)
    keys = sorted(set(cur) | set(prev), key=lambda k: -(cur[k] + prev[k]))[:25]
    return [[k, cur[k], prev[k]] for k in keys]

def context_features(data, victims):
    from collections import Counter, defaultdict
    now = NOW
    # Baseline: ransomware.live's full monthly lists when available (our own history only starts when Red Pill started)
    uniq = {id(x): x for x in RL_INDEX.values()}.values()
    since30 = (now - dt.timedelta(days=30)).isoformat()[:19]
    base = [x for x in uniq if (x.get("date") or "") >= since30]
    trend_src = "ransomware.live" if len(base) >= 200 else "Red Pill history"
    if len(base) < 200:
        base = victims
    data["trend_source"] = trend_src
    # group stats over 30 days
    gs = defaultdict(list)
    for v in base:
        if v.get("group"):
            gs[v["group"]].append(v)
    w1 = (now - dt.timedelta(days=7)).isoformat()[:19]
    w2 = (now - dt.timedelta(days=14)).isoformat()[:19]
    stats = {}
    for g, vs in gs.items():
        dates = sorted(v["date"] for v in vs if v.get("date"))
        lin = LINEAGE.get(re.sub(r"[^a-z0-9]", "", g.lower()))
        stats[g] = {"d30": len(vs), "d7": sum(1 for v in vs if (v.get("date") or "") >= w1),
                    "prev7": sum(1 for v in vs if w2 <= (v.get("date") or "") < w1),
                    "countries": Counter(v["country"] for v in vs if v.get("country")).most_common(5),
                    "sectors": Counter(v["sector"] for v in vs if v.get("sector")).most_common(5),
                    "first": dates[0] if dates else None, "last": dates[-1] if dates else None,
                    "lineage": {"text": lin[0], "url": lin[1]} if lin else None}
    data["group_stats"] = stats
    # week over week trends and spikes
    tr = {f: _week_cmp(base, f, now) for f in ("group", "country", "sector")}
    spikes = []
    for f, rows in tr.items():
        for k, c, p in rows:
            if c >= 5 and c >= 2 * max(p, 1):
                spikes.append({"kind": f, "name": k, "cur": c, "prev": p})
    total_cur = sum(1 for v in base if (v.get("date") or "") >= w1)
    total_prev = sum(1 for v in base if w2 <= (v.get("date") or "") < w1)
    data["trends"] = {"groups": tr["group"], "countries": tr["country"], "sectors": tr["sector"],
                      "spikes": sorted(spikes, key=lambda x: -x["cur"])[:20], "total": [total_cur, total_prev]}
    # re-posts: same victim already listed earlier on ransomware.live
    reposts = 0
    for v in data["ransomware"]:
        r = RL_INDEX.get(_nkey(v.get("victim"))) or RL_INDEX.get(_nkey(v.get("domain")))
        if r and r.get("date") and v.get("date") and r["date"] < (iso(v["date"][:10]) or v["date"]) and \
                (dt.datetime.fromisoformat(v["date"].replace("Z", "+00:00")) - dt.datetime.fromisoformat(r["date"].replace("Z", "+00:00"))).days >= 14:
            v["repost"] = {"date": r["date"], "group": r.get("group") or ""}
            reposts += 1
    # takedowns, arrests, disruptions
    groups = {g for g in gs if len(g) >= 4}
    pats = {g: re.compile(r"(?<![\w])" + re.escape(g) + r"(?![\w])", re.I) for g in groups}
    tk = []
    for kind in ("advisories", "news", "intel"):
        for n in data.get(kind, []):
            t = n.get("title") or ""
            if TAKEDOWN_RE.search(t) and (re.search(r"ransom|botnet|malware|cyber|hack|dark ?web|leak|forum|crypt", t, re.I) or n.get("source") == "Europol"):
                tk.append({"title": t, "url": n.get("url"), "date": n.get("date"), "source": n.get("source"),
                           "groups": [g for g, p in pats.items() if p.search(t)]})
    tk.sort(key=lambda x: x["date"] or "", reverse=True)
    data["takedowns"] = tk[:60]
    for x in tk:
        for g in x["groups"]:
            stats[g].setdefault("takedowns", []).append({"title": x["title"], "url": x["url"], "date": x["date"]})
    # patch first: KEV CVEs with known ransomware use, ranked by link to active groups and EPSS
    epss = EPSS_CACHE
    gc = data.get("group_cves", {})
    by_cve = defaultdict(set)
    for g, lst in gc.items():
        for c in lst:
            by_cve[c["cve"]].add(g)
    pf = []
    for cid, k in KEV_ALL.items():
        if not k.get("ransomware") and cid not in by_cve:
            continue
        gl = sorted(by_cve.get(cid, set()))
        e = (epss.get(cid) or (None, None))
        pf.append({"cve": cid, "vendor": k.get("vendor"), "product": k.get("product"), "title": k.get("title"),
                   "kev_ransomware": bool(k.get("ransomware")), "added": k.get("date"), "epss": e[0], "epss_pct": e[1],
                   "groups": gl, "victims30": sum(stats[g]["d30"] for g in gl if g in stats),
                   "watch": bool(WATCH_RE and WATCH_RE.search(f'{k.get("vendor")} {k.get("product")}'))})
    pf.sort(key=lambda x: (-x["victims30"], not x["watch"], -(x["epss"] or 0), x["added"] or ""), reverse=False)
    data["patch_first"] = pf[:150]
    # exposure (aggregate counts) when a Shodan key is configured
    key = os.environ.get("SHODAN_API_KEY", "").strip()
    if key:
        n = 0
        for x in data["patch_first"][:15]:
            try:
                r = get_json(f"https://api.shodan.io/shodan/host/count?key={key}&query=vuln:{x['cve']}")
                x["exposed"] = r.get("total"); n += 1
            except Exception as ex:
                if n == 0:
                    errors.append(f"Shodan: {ex}")
                break
            time.sleep(1)
    # third-party risk: watchlist terms among ransomware victims
    data["third_party"] = [m for m in data.get("watch", []) if m["kind"] == "Ransomware"]
    print(f"[ok] Context: {len(stats)} groups, {len(spikes)} spikes, {reposts} re-posts, {len(tk)} takedown items, "
          f"{len(pf)} patch-first CVEs", file=sys.stderr)

# ---------- Exports: CSV, STIX 2.1, RSS, JSON API ----------
def write_exports(data, outdir):
    import uuid, csv as _csv, io as _io
    from xml.sax.saxutils import escape as X
    os.makedirs(os.path.join(outdir, "api"), exist_ok=True)
    gen = data["generated"]
    # IoCs CSV
    buf = _io.StringIO(); w = _csv.writer(buf)
    w.writerow(["type", "ioc", "malware", "first_seen", "status", "source", "reference"])
    for i in data["iocs"]:
        w.writerow([i.get("type"), i.get("ioc"), i.get("malware"), i.get("date") or "", i.get("status"), i.get("source"), i.get("url")])
    open(os.path.join(outdir, "iocs.csv"), "w", encoding="utf-8").write(buf.getvalue())
    # IoCs STIX 2.1
    NS = uuid.UUID("2b1d1d27-0c1c-4b3a-9a3e-2f5b6f0e7a11")
    def pattern(i):
        t, v = (i.get("type") or "").lower(), (i.get("ioc") or "").replace("'", "\\'")
        if t.startswith("ip:port"):
            ip, port = v.rsplit(":", 1)
            return f"[ipv4-addr:value = '{ip}' AND network-traffic:dst_port = {port}]" if port.isdigit() else f"[ipv4-addr:value = '{ip}']"
        if t in ("ip", "ip_address") or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v):
            return f"[ipv4-addr:value = '{v}']"
        if t == "cidr":
            return f"[ipv4-addr:value ISSUBSET '{v}']"
        if "url" in t or v.startswith("http"):
            return f"[url:value = '{v}']"
        if "domain" in t:
            return f"[domain-name:value = '{v}']"
        if "sha256" in t:
            return f"[file:hashes.'SHA-256' = '{v}']"
        if "md5" in t:
            return f"[file:hashes.MD5 = '{v}']"
        if "sha1" in t:
            return f"[x509-certificate:hashes.'SHA-1' = '{v}']"
        return None
    objs = [{"type": "identity", "spec_version": "2.1", "id": "identity--" + str(uuid.uuid5(NS, "red-pill")),
             "created": gen, "modified": gen, "name": "Red Pill", "identity_class": "system"}]
    for i in data["iocs"]:
        pt = pattern(i)
        if not pt:
            continue
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(NS, pt)),
                     "created": gen, "modified": gen, "valid_from": i.get("date") or gen, "pattern_type": "stix",
                     "pattern": pt, "name": f'{i.get("malware") or "malicious"} ({i.get("source")})',
                     "indicator_types": ["malicious-activity"], "created_by_ref": objs[0]["id"],
                     "external_references": [{"source_name": i.get("source") or "", "url": i.get("url") or ""}]})
    json.dump({"type": "bundle", "id": "bundle--" + str(uuid.uuid5(NS, gen)), "objects": objs},
              open(os.path.join(outdir, "iocs.stix.json"), "w"), separators=(",", ":"))
    # RSS: new ransomware victims, new KEV, spikes, third-party hits
    items = []
    for v in data["ransomware"][:60]:
        items.append((v.get("date"), f'Ransomware: {v["victim"]} ({v["group"]}{", " + v["country"] if v.get("country") else ""})',
                      (v.get("sources") or [{}])[0].get("url") or "", v.get("description") or ""))
    for k in data["kev"][:20]:
        items.append((k.get("date"), f'KEV: {k["id"]} {k.get("vendor")} {k.get("product")}', k.get("url"), k.get("title") or ""))
    for sp in data["trends"]["spikes"]:
        items.append((gen, f'Spike: {sp["kind"]} {sp["name"]} {sp["cur"]} victims this week (was {sp["prev"]})', "", ""))
    items.sort(key=lambda x: x[0] or "", reverse=True)
    base = "https://massan71.github.io/breach-monitor/"
    def rfc(d):
        try:
            return dt.datetime.fromisoformat((d or gen).replace("Z", "+00:00")).strftime("%a, %d %b %Y %H:%M:%S +0000")
        except ValueError:
            return ""
    rss = ['<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Red Pill</title>',
           f"<link>{base}</link><description>Ransomware victims, exploited CVEs and spikes</description>"]
    for d, t, u, desc in items[:100]:
        rss.append(f"<item><title>{X(t)}</title><link>{X(u or base)}</link><guid isPermaLink=\"false\">{X(t)}</guid>"
                   f"<pubDate>{rfc(d)}</pubDate><description>{X(desc[:500])}</description></item>")
    rss.append("</channel></rss>")
    open(os.path.join(outdir, "feed.xml"), "w", encoding="utf-8").write("".join(rss))
    # JSON API
    api = {"victims": data["ransomware"], "cves": data["cves"], "kev": data["kev"], "iocs": data["iocs"],
           "advisories": data["advisories"], "patch-first": data["patch_first"], "trends": data["trends"],
           "groups": data["group_stats"], "takedowns": data["takedowns"]}
    for k, v in api.items():
        json.dump({"generated": gen, "count": len(v), "data": v}, open(os.path.join(outdir, "api", k + ".json"), "w"),
                  ensure_ascii=False, separators=(",", ":"))
    json.dump({"generated": gen, "endpoints": {k: f"{base}api/{k}.json" for k in api},
               "exports": {"iocs_csv": base + "iocs.csv", "iocs_stix": base + "iocs.stix.json", "graph_stix": base + "api/graph.stix.json", "graph": base + "graph.json", "rss": base + "feed.xml",
                           "attack_matrix": base + "attack.json", "attack_navigator_layer": base + "api/attack/active-groups.json"},
               "license": "Code MIT; data belongs to each source (see about.html)"},
              open(os.path.join(outdir, "api", "index.json"), "w"), indent=1)

# ---------- Knowledge graph (STIX 2.1-style) and entity data ----------
# Nodes use STIX 2.1 object types: intrusion-set (ransomware group), malware/tool, vulnerability (CVE),
# identity with identity_class "class" (sector) and location (country). Edges are STIX relationships:
# uses, exploits, targets. Every edge keeps the sources that support it; nothing is inferred beyond them.
def _slug(x):
    return re.sub(r"[^a-z0-9]+", "-", (x or "").lower()).strip("-")

def _vflag(c):
    return "green" if c >= 75 else "yellow" if c >= 50 else "red"

def build_graph(data, victims30):
    from collections import Counter, defaultdict
    nodes, edges = {}, {}
    def node(t, nkey, name, **props):
        nid = f"{t}--{nkey}"
        n = nodes.setdefault(nid, {"id": nid, "type": t, "name": name})
        for k, v in props.items():
            if v not in (None, "", [], {}):
                n[k] = v
        return nid
    def edge(src, rel, dst, source=None, url=None, w=1, first=None, last=None):
        e = edges.setdefault((src, rel, dst), {"source": src, "type": rel, "target": dst, "weight": 0, "sources": []})
        e["weight"] += w
        if source and not any(x["name"] == source for x in e["sources"]):
            e["sources"].append({"name": source, "url": url or ""})
        if first and (not e.get("first") or first < e["first"]):
            e["first"] = first
        if last and (not e.get("last") or last > e["last"]):
            e["last"] = last
    profiles = {p["group"]: p for p in data["mitre"]["profiles"]}
    gstats = data.get("group_stats", {})
    by_group = defaultdict(list)
    for v in victims30:
        if v.get("group"):
            by_group[v["group"]].append(v)
    groups = set(by_group) | set(data.get("group_cves", {}))
    # groups
    for g in groups:
        P, M, R, S = profiles.get(g), data["malpedia"].get(g), data["rl_groups"].get(g), gstats.get(g, {})
        vs = by_group.get(g, [])
        dates = sorted(v["date"] for v in vs if v.get("date"))
        aliases = sorted({a for a in (P or {}).get("aliases", []) + (M or {}).get("alt_names", []) if a and a.lower() != g.lower()})[:10]
        # display name: the ATT&CK group name when the group itself is in ATT&CK, else the tracker's name
        node("intrusion-set", _slug(g), P["name"] if P and P.get("type") == "intrusion-set" else g, key=g, aliases=aliases,
             victims=len(vs), d7=S.get("d7"), prev7=S.get("prev7"), first=dates[0] if dates else None, last=dates[-1] if dates else None,
             mitre=(P or {}).get("id"), mitre_url=(P or {}).get("url"), malpedia=(M or {}).get("url"), ransomlook=(R or {}).get("url"),
             leak_sites=[R["sites_up"], R["sites"]] if R else None, raas=(R or {}).get("raas"),
             lineage=S.get("lineage"), takedowns=len(S.get("takedowns", [])) or None,
             ai=bool(data.get("ai_groups", {}).get(g)) or None)
    gid = lambda g: f"intrusion-set--{_slug(g)}"
    # malware and tools: MITRE ATT&CK software used by the group, Malpedia family of the group
    for g in groups:
        P, M = profiles.get(g), data["malpedia"].get(g)
        if P and P.get("type") in ("malware", "tool"):  # the group name matched ATT&CK software directly
            mid = node(P["type"], _slug(P["name"]), P["name"], mitre=P.get("id"), mitre_url=P.get("url"))
            edge(gid(g), "uses", mid, "MITRE ATT&CK", P.get("url"))
        for sw in (P or {}).get("software_refs", []):
            mid = node(sw["type"], _slug(sw["name"]), sw["name"], mitre=sw.get("id"), mitre_url=sw.get("url"))
            edge(gid(g), "uses", mid, "MITRE ATT&CK", P.get("url"))
        if M:
            mid = node("malware", _slug(M["name"]), M["name"], malpedia=M["url"], family=M["family"], platforms=M.get("platforms"))
            edge(gid(g), "uses", mid, "Malpedia", M["url"])
    # vulnerabilities: group ↔ CVE links with their sources (Malpedia text describes the malware family)
    poc = {e["cve"] for e in data.get("exploits", []) if e.get("cve")}
    def cve_node(c):
        k = KEV_ALL.get(c) or next((x for x in data["kev"] if x["id"] == c), None)
        nv = next((x for x in data["cves"] if x["id"] == c), None)
        e = EPSS_CACHE.get(c) or (None, None)
        return node("vulnerability", c, c, kev=bool(k) or None, kev_ransomware=bool(k and k.get("ransomware")) or None,
                    kev_added=(k or {}).get("date"), product=f'{k["vendor"]} {k["product"]}' if k else None,
                    title=(k or {}).get("title"), cvss=(nv or {}).get("score"), severity=(nv or {}).get("severity"),
                    epss=e[0], epss_pct=e[1], poc=(c in poc) or None)
    for g, lst in data.get("group_cves", {}).items():
        M = data["malpedia"].get(g)
        for c in lst:
            vid = cve_node(c["cve"])
            for s in c["sources"]:
                if s["name"] == "Malpedia" and M:
                    edge(f"malware--{_slug(M['name'])}", "exploits", vid, "Malpedia", s["url"])
                else:
                    edge(gid(g), "exploits", vid, s["name"], s["url"])
    for v in victims30:  # CVEs named in the leak-site claim itself
        for c in sorted({c.upper() for c in CVE_RE.findall(v.get("description") or "")}):
            if v.get("group"):
                edge(gid(v["group"]), "exploits", cve_node(c), "claim text", (v.get("sources") or [{}])[0].get("url"))
    # targets: sectors and countries, weighted by victims in the window
    for g, vs in by_group.items():
        for field, t in (("sector", "identity"), ("country", "location")):
            cnt = Counter(v.get(field) for v in vs if v.get(field) and v.get(field) not in ("Other", "N/A", "Unknown"))
            for k, n in cnt.items():
                ds = sorted(v["date"] for v in vs if v.get(field) == k and v.get("date"))
                tid = node(t, _slug(k), k, **({"identity_class": "class"} if t == "identity" else {}))
                edge(gid(g), "targets", tid, None, None, n, ds[0] if ds else None, ds[-1] if ds else None)
    for t, field in (("identity", "sector"), ("location", "country")):
        cnt = Counter(v.get(field) for v in victims30 if v.get(field))
        for nid, n in nodes.items():
            if n["type"] == t:
                n["victims"] = cnt.get(n["name"], 0)
    # IoC counts for malware nodes (same normalized name in the IoC feeds)
    ioc_cnt = Counter()
    for i in data.get("iocs", []):
        for m in re.split(r"[,;/]", i.get("malware") or ""):
            if _norm(m):
                ioc_cnt[_norm(m)] += 1
    for n in nodes.values():
        if n["type"] in ("malware", "tool", "intrusion-set"):
            c = ioc_cnt.get(_norm(n["name"])) or (ioc_cnt.get(_norm(n.get("key"))) if n.get("key") else 0)
            if c:
                n["iocs"] = c
    # victims in the window (as published: masked names are never resolved here)
    vic = []
    for v in sorted(victims30, key=lambda x: x.get("date") or "", reverse=True):
        c = v.get("confidence")
        vic.append({k: x for k, x in {"victim": v.get("victim"), "domain": v.get("domain"), "group": v.get("group"),
                    "country": v.get("country"), "sector": v.get("sector"), "date": v.get("date"), "attack_date": v.get("attack_date"),
                    "confidence": c, "flag": _vflag(c) if c is not None else None, "verified": v.get("verified"),
                    "sources": v.get("sources"), "cves": sorted({x.upper() for x in CVE_RE.findall(v.get("description") or "")}) or None,
                    "published": v.get("published")}.items() if x not in (None, "", [])})
    out = {"generated": data["generated"], "window_days": 30, "nodes": sorted(nodes.values(), key=lambda n: (n["type"], n["id"])),
           "edges": sorted(edges.values(), key=lambda e: (e["source"], e["type"], e["target"])), "victims": vic}
    print(f"[ok] Graph: {len(nodes)} nodes, {len(edges)} edges, {len(vic)} victims", file=sys.stderr)
    return out

def write_graph(graph, outdir):
    """graph.json for the site, plus api/graph.stix.json: the same graph as a STIX 2.1 bundle."""
    import uuid
    os.makedirs(os.path.join(outdir, "api"), exist_ok=True)
    json.dump(graph, open(os.path.join(outdir, "graph.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    NS = uuid.UUID("2b1d1d27-0c1c-4b3a-9a3e-2f5b6f0e7a11")
    gen = graph["generated"]
    sid = lambda nid: nid.split("--")[0] + "--" + str(uuid.uuid5(NS, nid))
    me = "identity--" + str(uuid.uuid5(NS, "red-pill"))
    objs = [{"type": "identity", "spec_version": "2.1", "id": me, "created": gen, "modified": gen, "name": "Red Pill", "identity_class": "system"}]
    for n in graph["nodes"]:
        o = {"type": n["type"], "spec_version": "2.1", "id": sid(n["id"]), "created": gen, "modified": gen,
             "name": n["name"], "created_by_ref": me}
        refs = []
        if n["type"] == "intrusion-set":
            o["aliases"] = n.get("aliases") or []
            o["primary_motivation"] = "personal-gain"
            if n.get("first"): o["first_seen"] = n["first"]
            if n.get("last"): o["last_seen"] = n["last"]
        elif n["type"] == "malware":
            o["is_family"] = True
            o["malware_types"] = ["ransomware"] if n.get("family") else []
        elif n["type"] == "vulnerability":
            refs.append({"source_name": "cve", "external_id": n["name"], "url": f"https://nvd.nist.gov/vuln/detail/{n['name']}"})
        elif n["type"] == "identity":
            o["identity_class"] = "class"; o["sectors"] = [_slug(n["name"])]
        elif n["type"] == "location":
            code = next((k for k, v in COUNTRIES.items() if v == n["name"] and len(k) == 2), None)
            if code:
                o["country"] = code
            else:
                o["region"] = "unknown"  # STIX needs country, region or coordinates; the name is kept in "name"
        for k, src in (("mitre_url", "mitre-attack"), ("malpedia", "malpedia"), ("ransomlook", "ransomlook")):
            if n.get(k):
                refs.append({"source_name": src, "url": n[k], **({"external_id": n["mitre"]} if src == "mitre-attack" and n.get("mitre") else {})})
        if refs:
            o["external_references"] = refs
        objs.append(o)
    for e in graph["edges"]:
        o = {"type": "relationship", "spec_version": "2.1", "id": "relationship--" + str(uuid.uuid5(NS, f'{e["source"]}|{e["type"]}|{e["target"]}')),
             "created": gen, "modified": gen, "source_ref": sid(e["source"]), "target_ref": sid(e["target"]),
             "created_by_ref": me, "confidence": min(100, 40 + 20 * len(e["sources"])) if e["sources"] else None}
        # STIX 2.1: malware "exploits" a vulnerability; for an intrusion-set the defined relationship is "targets"
        o["relationship_type"] = "targets" if e["type"] == "exploits" and e["source"].startswith("intrusion-set--") else e["type"]
        if e["type"] == "exploits" and o["relationship_type"] == "targets":
            o["description"] = "Known to exploit this vulnerability"
        if e["type"] == "targets":
            o["description"] = f'{e["weight"]} victims claimed in the last {graph["window_days"]} days'
            if e.get("first"): o["start_time"] = e["first"]
            if e.get("last"): o["stop_time"] = e["last"]
            o.pop("confidence")
        if o.get("confidence") is None:
            o.pop("confidence", None)
        refs = [{"source_name": s["name"], **({"url": s["url"]} if s.get("url") else {})} for s in e["sources"]]
        if refs:
            o["external_references"] = refs
        objs.append(o)
    json.dump({"type": "bundle", "id": "bundle--" + str(uuid.uuid5(NS, "graph" + gen)), "objects": objs},
              open(os.path.join(outdir, "api", "graph.stix.json"), "w"), separators=(",", ":"))

# ---------- AI attack sources: MITRE ATLAS, AI-stack vulns, misuse reports, AIID, GreyNoise ----------
ATLAS_BASE = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/"

@source("OpenAttacks.ai")
def openattacks():
    """Curated database of AI-enabled attacks and attacks on AI, each with sources, ATLAS techniques and IoCs."""
    d = get_json("https://openattacks.ai/api/attacks.json")
    return [a for a in (d if isinstance(d, list) else d.get("attacks", [])) if isinstance(a, dict) and a.get("id")]

def _refang(x):
    return (x or "").replace("[.]", ".").replace("hxxp", "http").replace("[:]", ":").strip()

def openattacks_iocs(attacks):
    out, kinds = [], {"ips": "ip", "domains": "domain", "urls": "url", "hashes": "sha256"}
    for a in attacks:
        for k, t in kinds.items():
            for x in ((a.get("iocs") or {}).get(k) or []):
                x = _refang(x)
                if not x:
                    continue
                tt = t if t != "sha256" else {32: "md5", 40: "sha1"}.get(len(x), "sha256")
                out.append({"type": tt, "ioc": x, "malware": "AI-enabled attack: " + (a.get("name") or "")[:80],
                            "date": iso(a.get("date_reported")), "country": "", "status": "", "source": "OpenAttacks.ai",
                            "url": ((a.get("sources") or [{}])[0].get("url")) or "https://openattacks.ai", "ai_sig": "OpenAttacks.ai"})
    return out

def _md_plain(s):
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s or "")
    return re.sub(r"\[\[[^\]]+\]\]", "", s).strip()

@source("MITRE ATLAS")
def atlas():
    import posixpath
    import yaml  # installed by the workflow (pip install pyyaml)
    path = "ATLAS-latest.yaml"
    for _ in range(5):  # the "latest" files are git symlinks; raw.githubusercontent serves their target path
        raw = get(ATLAS_BASE + path, timeout=120)
        if len(raw) < 300 and raw.strip().endswith(b".yaml"):
            path = posixpath.normpath(posixpath.join(posixpath.dirname(path), raw.decode().strip()))
            continue
        break
    d = yaml.safe_load(raw)
    techs = {k: v["name"] for k, v in d["techniques"].items()}
    ents = {k: v["name"] for k, v in (d.get("entities") or {}).items()}
    rel = d.get("relationships") or {}
    cases = []
    for k, v in d["case-studies"].items():
        steps = [e for e in (rel.get(k) or {}).get("employs", []) if e.get("target") in techs]
        tids = list(dict.fromkeys(e["target"] for e in steps))
        ref = next((r.get("url") for r in (v.get("references") or []) if r.get("url")), None)
        actor = v.get("actor") or next((ents[e] for e in re.findall(r"/entities/(AML\.E\d+)", v.get("description", "")) if e in ents), "")
        cases.append({"id": k, "name": v["name"], "type": v.get("type", ""), "actor": actor, "target": v.get("target", ""),
                      "reporter": v.get("reporter", ""), "date": str(v.get("start-date") or v.get("created-date") or ""),
                      "added": str(v.get("created-date") or ""), "url": f"https://atlas.mitre.org/studies/{k}", "ref": ref,
                      "desc": _md_plain(v.get("description"))[:700],
                      "techniques": [[t, techs[t]] for t in tids]})
    cases.sort(key=lambda c: (c["added"], c["date"]), reverse=True)
    coll = d.get("collection") or {}
    print(f"[ok] ATLAS {coll.get('version')}: {len(techs)} techniques, {len(cases)} case studies", file=sys.stderr)
    return {"version": coll.get("version"), "modified": str(coll.get("modified-date") or ""), "techniques": len(techs),
            "tactics": len(d.get("tactics") or {}), "software": [v["name"] for v in (d.get("software") or {}).values()],
            "cases": cases, "names": techs}

# Keyword -> ATLAS technique (shown as a keyword match, never as a confirmed mapping)
ATLAS_KW = [
    (r"prompt[- ]injection", "AML.T0051"), (r"jailbr(e|o)ak", "AML.T0054"),
    (r"deepfake[- ]?(assisted )?phish|vishing|voice[- ]?clon", "AML.T0052.001"),
    (r"deepfake|face[- ]?swap|synthetic (video|voice|identity)", "AML.T0088"),
    (r"(AI|LLM|GPT)[- ](generated|written|powered|crafted) phish|phishing .*(AI|LLM)", "AML.T0052.000"),
    (r"RAG poison", "AML.T0070"), (r"(data|training|model) poison", "AML.T0020"),
    (r"(MCP|tool) poison|malicious MCP|rug[- ]pull", "AML.T0110"),
    (r"malicious (AI )?models?|pickle|poisoned model|hugging ?face", "AML.T0148"),
    (r"distillation|model (extraction|theft|stealing)", "AML.T0024"),
    (r"(AI|LLM)[- ](generated|written|powered|assisted) malware|malware .*(LLM|AI-generated)|PromptLock|LAMEHUG", "AML.T0017.003"),
    (r"autonomous|agentic attack|AI[- ]orchestrated|orchestrat", "AML.T0124"),
    (r"AI agent|agentic", "AML.T0108"),
    (r"LLMjacking|stolen (API|LLM) keys|exposed (API )?keys", "AML.T0055"),
]
ATLAS_KW = [(re.compile(p, re.I), t) for p, t in ATLAS_KW]

def atlas_tag(items, names):
    for i in items:
        t = (i.get("title") or "") + " " + (i.get("description") or "")
        hit = list(dict.fromkeys(tid for rx, tid in ATLAS_KW if tid in names and rx.search(t)))
        if hit:
            i["atlas"] = [[x, names[x]] for x in hit[:3]]

AI_STACK = re.compile(r"(?<![\w.-])(langchain|langflow|langgraph|langsmith|llama[_ -]?index|ollama|vllm|sglang|llama\.cpp|"
                      r"open[- ]?webui|comfyui|n8n|flowise|dify|anythingllm|localai|lobe-?chat|librechat|text-generation-webui|"
                      r"gradio|mlflow|chromadb|qdrant|milvus|weaviate|torchserve|triton inference|kserve|bentoml|litellm|autogen|auto-?gpt|crewai|semantic[- ]kernel|"
                      r"hugging ?face|transformers|safetensors|pytorch|tensorflow|keras|onnx|nvidia nim|"
                      r"model context protocol|mcp[- ]server|mcp|copilot|claude code|codex cli|gemini cli|openclaw|cursor ide|"
                      r"chatgpt|openai|anthropic|llm|ai agent)(?![\w-])", re.I)

def ai_stack_vulns(data):
    out = []
    for kind in ("kev", "cves", "advisories", "exploits"):
        for i in data.get(kind, []):
            t = " ".join(str(i.get(f) or "") for f in ("title", "vendor", "product", "description"))
            m = AI_STACK.search(t)
            if not m:
                continue
            out.append({"id": i.get("id") or i.get("cve") or "", "title": i.get("title") if kind not in ("cves",) else (i.get("description") or "")[:220],
                        "url": i.get("url"), "date": i.get("date"), "source": i.get("source") or {"kev": "KEV", "cves": "NVD"}.get(kind, kind),
                        "kind": kind, "product": m.group(1), "score": i.get("score"), "epss": i.get("epss"),
                        "kev": kind == "kev", "poc": bool(i.get("poc"))})
    seen, res = set(), []
    for o in sorted(out, key=lambda x: x.get("date") or "", reverse=True):
        k = o["id"] or _ukey(o["url"]) or _tkey(o["title"])
        if k in seen:
            continue
        seen.add(k); res.append(o)
    print(f"[ok] AI-stack vulnerabilities: {len(res)}", file=sys.stderr)
    return res[:200]

@source("Anthropic Threat Intelligence")
def anthropic_reports():
    t = get("https://www.anthropic.com/threat-intelligence").decode("utf-8", "replace").replace('\\"', '"')
    out, seen = [], set()
    def obj(pos):  # the JSON object that holds this title (field order differs between page blocks)
        depth, i = 0, pos
        while i > 0 and pos - i < 6000:
            i -= 1
            if t[i] == "}": depth += 1
            elif t[i] == "{":
                if depth == 0: break
                depth -= 1
        depth, j = 0, pos
        while j < len(t) and j - pos < 6000:
            if t[j] == "{": depth += 1
            elif t[j] == "}":
                if depth == 0: break
                depth -= 1
            j += 1
        return t[i:j + 1]
    def near(pat, pos):
        m2 = re.search(pat, obj(pos))
        return m2.group(1) if m2 else None
    for m in re.finditer(r'"title":"([^"]{10,160})"', t):
        title = m.group(1).strip().replace("\\u0026", "&")
        if title in seen or not re.search(r"misuse|malicious|threat|espionage|distillation|ATT&CK|cyber|fraud|abuse|influence", title, re.I):
            continue
        date = near(r'"(?:publishedOn|date)":"(\d{4}-\d\d-\d\d)', m.start())
        if not date:
            continue
        seen.add(title)
        href = near(r'"slug":\{"current":"([^"]+)"', m.start())
        href = "/news/" + href if href else near(r'"href":"(/[^"]+)"', m.start())
        out.append({"title": title, "date": iso(date), "source": "Anthropic",
                    "url": "https://www.anthropic.com" + (href or "/threat-intelligence")})
    return out

MISUSE_RE = re.compile(r"malicious uses?|misuse|disrupting|threat (intelligence|report)|influence operation|scam|adversar|espionage|deceptive", re.I)
AIID_RE = re.compile(r"scam|fraud|deepfake|phish|malware|hack|ransom|extort|impersonat|voice[- ]?clon|cyber|breach|stolen|"
                     r"jailbreak|prompt injection|exploit|crypto|sextortion|identity theft|espionage|disinformation|botnet", re.I)

def ai_sources(data, atl, oa=None, aliases=None):
    names = (atl or {}).get("names", {})
    attacks = []
    for a in oa or []:
        src = [x for x in (a.get("sources") or []) if isinstance(x, dict) and x.get("url")]
        att = a.get("attribution") or {}
        io = a.get("iocs") or {}
        attacks.append({"id": a["id"], "title": a.get("name") or a["id"], "date": iso(a.get("date_reported")),
                        "url": src[0]["url"] if src else "https://openattacks.ai", "source": a.get("org") or "OpenAttacks.ai",
                        "sources": [[x.get("publisher") or "", x["url"]] for x in src[:4]],
                        "category": a.get("category") or "", "role": a.get("ai_role") or "",
                        "ai_confidence": a.get("ai_involvement_confidence") or "", "actor": att.get("actor_name") or "",
                        "regions": a.get("regions") or [], "borderline": bool(a.get("borderline")),
                        "atlas": [[t.get("id"), names.get(t.get("id"), t.get("id"))] for t in (a.get("atlas_techniques") or []) if isinstance(t, dict) and t.get("id")][:6],
                        "iocs": sum(len(io.get(k) or []) for k in ("ips", "domains", "urls", "hashes")),
                        "detections": len(a.get("detections") or [])})
    attacks.sort(key=lambda x: x["date"] or "", reverse=True)
    oa_urls = {_ukey(u) for a in attacks for _, u in a["sources"]}
    # link curated attacks to ransomware groups
    for a in attacks:
        for g, al in (aliases or {}).items():
            if a["actor"] and any(re.search(r"(?<![\w])" + re.escape(x) + r"(?![\w])", a["actor"] + " " + a["title"], re.I) for x in al if x and len(x) >= 4):
                ev = data.setdefault("ai_groups", {}).setdefault(g, [])
                if not any(e.get("url") == a["url"] for e in ev):
                    ev.insert(0, {"title": a["title"], "url": a["url"], "date": a["date"], "source": "OpenAttacks.ai", "kind": "curated"})
    misuse = recent(anthropic_reports(), 400)
    misuse += [dict(i, source="OpenAI") for i in recent(news({"OpenAI": "https://openai.com/news/rss.xml"}), 400) if MISUSE_RE.search(i["title"])]
    misuse += [i for i in data.get("intel", []) if "Google" in (i.get("source") or "") and AI_TITLE.search(i.get("title") or "")]
    misuse.sort(key=lambda x: x.get("date") or "", reverse=True)
    aiid = [dict(i, source="AI Incident Database") for i in recent(news({"AI Incident Database": "https://incidentdatabase.ai/rss.xml"}), 120)
            if AIID_RE.search(i["title"] + " " + (i.get("description") or ""))]
    gn = [i for i in data.get("intel", []) + data.get("news", [])
          if "GreyNoise" in " ".join([i.get("source") or ""] + i.get("also", []))
          and (AI_TITLE.search(i.get("title") or "") or AI_STACK.search(i.get("title") or ""))]
    def drop_dupes(lst):  # items already curated in OpenAttacks.ai stay there only
        keep = []
        for i in lst:
            if _ukey(i.get("url")) in oa_urls:
                continue
            keep.append(i)
        return keep
    misuse, aiid, gn = drop_dupes(misuse), drop_dupes(aiid), drop_dupes(gn)
    for i in data.get("ai", []):
        if _ukey(i.get("url")) in oa_urls:
            i["curated"] = True
    vulns = ai_stack_vulns(data)
    for lst in (misuse, aiid, gn, data.get("ai", [])):
        atlas_tag(lst, names)
    print(f"[ok] AI sources: misuse {len(misuse)}, AIID {len(aiid)}, GreyNoise AI {len(gn)}, vulns {len(vulns)}", file=sys.stderr)
    a = dict(atl or {}); a.pop("names", None)
    if a.get("cases"):
        a["cases"] = a["cases"][:40]
    print(f"[ok] OpenAttacks.ai: {len(attacks)} curated attacks", file=sys.stderr)
    return {"atlas": a, "vulns": vulns, "misuse": misuse[:60], "aiid": aiid[:80], "greynoise": gn[:40], "openattacks": attacks[:120]}


def main(outpath):
    import os
    hist = load_history(HISTORY)
    dedup = merge_victims(hist + ransomware_live() + ransomfeed() + ransomlook() + ecrime())
    dedup = enrich(geo_enrich(recent(dedup, 30)))
    os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
    with open(HISTORY, "w", encoding="utf-8") as f:
        json.dump(dedup, f, ensure_ascii=False, indent=0)
    from collections import Counter
    active_groups = [g for g, _ in Counter(v["group"] for v in dedup if v.get("group")).most_common(60)]
    epss = epss_scores() or {}
    EPSS_CACHE.update(epss)
    cves = nvd()
    kev = {}
    for k in cisa_kev():
        k["kev_sources"] = ["CISA"]; kev[k["id"]] = k
    for k in vulncheck_kev():
        if k["id"] in kev:
            kev[k["id"]]["kev_sources"].append("VulnCheck")
        else:
            kev[k["id"]] = k
    kev = sorted(recent(list(kev.values()), 30), key=lambda x: x["date"] or "", reverse=True)
    exploits = sorted(recent(github_pocs() + exploitdb() + circl_sightings(), 14), key=lambda x: x["date"] or "", reverse=True)
    poc = {e["cve"] for e in exploits if e.get("cve")}
    for c in cves + kev:
        if c["id"] in poc:
            c["poc"] = True
    for c in cves + kev:
        if c["id"] in epss:
            c["epss"], c["epss_pct"] = epss[c["id"]]
    OA = openattacks()
    OFF = offensive_agency()
    data = {
        "generated": NOW.isoformat().replace("+00:00", "Z"),
        "ransomware": recent(dedup),
        "stats": stats(dedup),
        "mitre": mitre_profiles(dedup),
        "malpedia": malpedia_profiles(active_groups),
        "rl_groups": ransomlook_groups(active_groups),
        "kev": kev,
        "cves": cves,
        "advisories": sorted(advisories() + recent(ghsa(), 30)[:150] + recent(osv_recent(), 30)[:100], key=lambda x: x.get("date") or "", reverse=True),
        "exploits": exploits,
        "phishing": sorted(recent(news(PHISHING), 30), key=lambda x: x.get("date") or "", reverse=True),
        "certs": certificates(load_lines("domains.txt")),
        "iocs": sorted(openattacks_iocs(OA) + offensive_iocs(OFF) + feodo() + threatfox() + urlhaus() + malwarebazaar() + openphish() + phishtank() + sslbl() + c2_intel() + spamhaus_drop(),
                       key=lambda x: x.get("date") or "", reverse=True),
        "breaches": sorted(hibp()[:40] + [dict(b, name=b["title"], domain="", breach_date="", count=None, data=[])
                                          for b in recent(news(BREACH_NEWS), 30)],
                           key=lambda x: x.get("date") or "", reverse=True),
        "news": sorted(recent(news() + hn_security()), key=lambda x: x.get("date") or "", reverse=True),
        "intel": sorted(recent(news(INTEL), 30) + otx() + [i for i in recent(news({"OpenAI": "https://openai.com/news/rss.xml"}), 60)
                                                           if re.search(r"malicious|threat|disrupt|influence operation|abuse|scam", i["title"], re.I)], key=lambda x: x.get("date") or "", reverse=True),
        "errors": errors,
    }
    from collections import Counter
    data["phish_targets"] = Counter(re.sub(r"^phishing \((.*)\)$", r"\1", i["malware"]) for i in data["iocs"]
                                    if i["source"] == "PhishTank" and i["malware"] != "phishing").most_common(15)
    data["group_cves"] = group_cves(data, epss)
    aliases, texts = {}, {}
    for g in active_groups:
        names = {g}
        P = next((p for p in data["mitre"]["profiles"] if p["group"] == g), None)
        M, RLg = data["malpedia"].get(g), data["rl_groups"].get(g)
        if P: names |= set(P["aliases"]) | {P["name"]}; texts.setdefault(g, []).append(("MITRE ATT&CK", P["description"], P["url"]))
        if M: names |= set(M["alt_names"]) | {M["name"]}; texts.setdefault(g, []).append(("Malpedia", M["description"], M["url"]))
        if RLg: texts.setdefault(g, []).append(("RansomLook", RLg["meta"], RLg["url"]))
        aliases[g] = names
    data["_profile_texts"] = texts
    data["ai"], data["ai_groups"] = ai_threats(data, aliases)
    tor = tor_exits() or set()
    for i in data["iocs"]:
        if (i.get("ioc") or "").rsplit(":", 1)[0] in tor:
            i["tor"] = True
    data["agentic"] = agentic_analysis(agentic_signatures(), data, aliases)
    from collections import Counter as _C
    live, conf_live = _C(), _C()
    for h in OFF:
        tools = h.get("tools") or {}
        for f in (tools or h.get("families") or {}):
            live[_fwkey(f)] += 1
            if "confirmed" in json.dumps(tools.get(f, "")):
                conf_live[_fwkey(f)] += 1
    for f in data["agentic"].get("frameworks", []):
        k = _fwkey(f["id"])
        if live.get(k):
            f["exposed"], f["exposed_confirmed"] = live[k], conf_live.get(k, 0)
    data["agentic"]["exposed_total"] = len(OFF)
    data["agentic"]["exposed_top"] = live.most_common(12)
    del data["_profile_texts"]
    for v in data["ransomware"]:
        own = sorted({c.upper() for c in CVE_RE.findall(v.get("description") or "")})
        if own:
            v["cves"] = own
    data["watch_terms"] = load_watchlist()
    dedupe_lists(data)
    data["ai_sources"] = ai_sources(data, atlas(), OA, aliases)
    data["watch"] = watch_matches(data["watch_terms"], data)
    global WATCH_RE
    WATCH_RE = re.compile("|".join(r"(?<![\w])" + re.escape(t) + r"(?![\w])" for t in data["watch_terms"]), re.I) if data["watch_terms"] else None
    context_features(data, dedup)
    confirm_victims(data)
    profiled = {p["group"] for p in data["mitre"]["profiles"]} | set(data["malpedia"]) | set(data["rl_groups"])
    gcount = Counter(v.get("group") for v in dedup)
    for v in data["ransomware"]:
        v["confidence"], v["confidence_why"] = confidence(v, profiled, gcount)
    fl = Counter("green" if v["confidence"] >= 75 else "yellow" if v["confidence"] >= 50 else "red" for v in data["ransomware"])
    print(f"[ok] Reliability flags: {dict(fl)}", file=sys.stderr)
    send_alerts(data["watch"])
    try:  # ATT&CK matrix data and Navigator layers: an extra, never blocks the update
        write_attack(data, dedup, os.path.dirname(outpath) or ".")
    except Exception as e:
        errors.append(f"ATT&CK matrix: {e}")
        print(f"[error] ATT&CK matrix: {e}", file=sys.stderr)
    data["mitre"].pop("catalog", None)
    write_exports(data, os.path.dirname(outpath) or ".")
    # knowledge graph over the 30-day history (victims older than the dashboard window get the same checks)
    try:
        older = [v for v in dedup if "confidence" not in v]
        confirm_victims(dict(data, ransomware=older))
        for v in older:
            v["confidence"], v["confidence_why"] = confidence(v, profiled, gcount)
        write_graph(build_graph(data, dedup), os.path.dirname(outpath) or ".")
    except Exception as e:  # the graph is an extra: never block the dashboard update
        errors.append(f"Knowledge graph: {e}")
        print(f"[error] Knowledge graph: {e}", file=sys.stderr)
    data["errors"] = sorted({e.split(":")[0].strip() for e in errors})  # names only; details stay in the log
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Wrote {outpath}: " + ", ".join(f"{k}={len(v)}" for k, v in data.items() if isinstance(v, list)), file=sys.stderr)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "site/data.json")
