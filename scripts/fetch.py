#!/usr/bin/env python3
"""Scarica ogni giorno breach ransomware, CVE e notizie di sicurezza
e genera site/data.json per la dashboard. Solo libreria standard."""
import json, sys, time, datetime as dt, urllib.request, urllib.parse
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

UA = "breach-monitor/1.0 (+https://github.com)"
NOW = dt.datetime.now(dt.timezone.utc)
DAYS = 7  # finestra mostrata nella dashboard
errors = []

def get(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def get_json(url):
    return json.loads(get(url))

def iso(s):
    """Normalizza una data in ISO 8601 UTC, o None."""
    if not s:
        return None
    s = str(s).strip()
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        d = None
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
                print(f"[errore] {name}: {e}", file=sys.stderr)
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
            "url": v.get("url") or v.get("claim_url") or "", "source": "ransomware.live",
        })
    return out

@source("Ransomfeed")
def ransomfeed():
    data = get_json(f"https://api.ransomfeed.it/date/{NOW.year}")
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
            "url": pick(v, "permalink", "link", "url") or "https://ransomfeed.it",
            "source": "Ransomfeed",
        })
    return out

# ---------- CVE ----------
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
    return out[:200]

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
        time.sleep(6)  # limite NVD senza API key
    out.sort(key=lambda x: (x["score"] or 0), reverse=True)
    return out

# ---------- Notizie ----------
FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}

def parse_feed(name, raw):
    root = ET.fromstring(raw)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = root.findall(".//item")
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

INTEL = {
    "Cisco Talos": "https://blog.talosintelligence.com/rss/",
    "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "Check Point Research": "https://research.checkpoint.com/feed/",
    "SentinelLabs": "https://www.sentinelone.com/labs/feed/",
    "Microsoft Security": "https://www.microsoft.com/en-us/security/blog/feed/",
    "Google Threat Intelligence": "https://cloud.google.com/blog/topics/threat-intelligence/rss/",
    "Securelist (Kaspersky)": "https://securelist.com/feed/",
    "ESET WeLiveSecurity": "https://feeds.feedburner.com/eset/blog",
    "The DFIR Report": "https://thedfirreport.com/feed/",
    "Sophos X-Ops": "https://news.sophos.com/en-us/category/threat-research/feed/",
}

def news(feeds=FEEDS):
    out = []
    for name, url in feeds.items():
        out += source(name)(lambda n=name, u=url: parse_feed(n, get(u)))()
    return out

# ---------- Main ----------
def recent(items, days=DAYS):
    cutoff = (NOW - dt.timedelta(days=days)).isoformat().replace("+00:00", "Z")
    return [i for i in items if (i.get("date") or "") >= cutoff]

def main(outpath):
    victims = ransomware_live() + ransomfeed()
    seen, dedup = set(), []
    for v in sorted(victims, key=lambda x: x.get("date") or "", reverse=True):
        key = ((v.get("victim") or "").lower().strip(), (v.get("group") or "").lower().strip())
        if not key[0] or key in seen:
            continue
        seen.add(key); dedup.append(v)
    data = {
        "generated": NOW.isoformat().replace("+00:00", "Z"),
        "ransomware": recent(dedup),
        "kev": recent(cisa_kev(), 30),
        "cves": nvd(),
        "news": sorted(recent(news()), key=lambda x: x.get("date") or "", reverse=True),
        "intel": sorted(recent(news(INTEL), 14), key=lambda x: x.get("date") or "", reverse=True),
        "errors": errors,
    }
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Scritto {outpath}: " + ", ".join(f"{k}={len(v)}" for k, v in data.items() if isinstance(v, list)), file=sys.stderr)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "site/data.json")
