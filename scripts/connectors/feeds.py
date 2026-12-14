"""RSS/Atom feeds: news, national agencies (CERT/CSIRT), vendor advisories, threat research; OTX."""
import json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.parse
import xml.etree.ElementTree as ET
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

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

def blurb(raw, n=320):
    """The short summary a feed publishes next to a headline, as plain text (for the newspaper page).
    Tags, entities and the usual feed boilerplate are removed; cut at a word boundary."""
    import html as H
    if not raw:
        return ""
    t = re.sub(r"<!\[CDATA\[|\]\]>", "", str(raw))
    t = re.sub(r"(?is)<(script|style|figure|figcaption)\b.*?</\1>", " ", t)
    t = H.unescape(re.sub(r"<[^>]+>", " ", H.unescape(t)))
    t = re.sub(r"(?i)\s*(the post .{3,200}? appeared first on .{2,80}?\.?$|continue reading.*$|read more.*$|\[(…|\.\.\.)\]\s*$)", "", t.strip())
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) > n:
        t = t[:n].rsplit(" ", 1)[0].rstrip(",;:-–—") + "…"
    return t

def regex_feed(name, txt):
    """Last resort for broken XML: pull title, link and date out of each item or entry."""
    import html as H
    out = []
    for blk in re.findall(r"<(?:item|entry)\b.*?</(?:item|entry)>", txt, re.S):
        t = re.search(r"<title[^>]*>(.*?)</title>", blk, re.S)
        l = re.search(r"<link[^>]*href=\"([^\"]+)\"", blk) or re.search(r"<link>(.*?)</link>", blk, re.S)
        d = re.search(r"<(?:updated|published|pubDate|dc:date)>(.*?)</", blk, re.S)
        b = re.search(r"<(description|summary|content)\b[^>]*>(.*?)</\1>", blk, re.S)
        if t:
            title = H.unescape(re.sub(r"<!\[CDATA\[|\]\]>", "", t.group(1))).strip()
            out.append({"title": title, "url": H.unescape(l.group(1).strip()) if l else "",
                        "date": iso(d.group(1).strip()) if d else None, "source": name,
                        "blurb": blurb(b.group(2)) if b else ""})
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
                 "date": iso(it.findtext(DC + "date")), "source": name, "blurb": blurb(it.findtext(R + "description"))} for it in items]
    out = []
    if items:
        for it in items:
            out.append({"title": (it.findtext("title") or "").strip(), "url": (it.findtext("link") or "").strip(),
                        "date": iso(it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date")), "source": name,
                        "blurb": blurb(it.findtext("description") or it.findtext("{http://purl.org/rss/1.0/modules/content/}encoded"))})
    else:
        for it in root.findall(".//a:entry", ns):
            link = it.find("a:link", ns)
            out.append({"title": (it.findtext("a:title", namespaces=ns) or "").strip(),
                        "url": link.get("href") if link is not None else "",
                        "date": iso(it.findtext("a:updated", namespaces=ns) or it.findtext("a:published", namespaces=ns)),
                        "source": name, "blurb": blurb(it.findtext("a:summary", namespaces=ns) or it.findtext("a:content", namespaces=ns))})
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
    "Google Threat Intelligence (Mandiant)": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    "Recorded Future (Insikt Group)": ["https://www.recordedfuture.com/feed", "https://www.recordedfuture.com/feed/blog"],
    "Trend Micro Research": "https://www.trendmicro.com/en_us/research.rss.xml",
    "Zscaler ThreatLabz": "https://www.zscaler.com/blogs/feeds/security-research",
    "Elastic Security Labs": ["https://www.elastic.co/security-labs/rss/feed.xml", "https://www.elastic.co/security-labs/rss/categories/reports.xml"],
    "FortiGuard Labs": ["https://feeds.fortinet.com/fortinet/blog/threat-research", "https://feeds.fortinet.com/fortinet/blog/threat-research&x=1"],
    "watchTowr Labs": "https://labs.watchtowr.com/rss/",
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

# Feeds whose reliability differs from the default of their kind (Admiralty A-F)
FEED_RELIABILITY = {"CERT-AGID": "A", "ZDI published": "B", "ZDI upcoming": "B", "DataBreaches.net": "C",
                    "Shadowserver": "A", "OpenAI": "B"}

def _first(urls):
    return urls if isinstance(urls, str) else urls[0]

def news(feeds=FEEDS, kind=None):
    kind = kind or {id(FEEDS): "news", id(PHISHING): "phishing", id(BREACH_NEWS): "breaches", id(INTEL): "intel"}.get(id(feeds), "intel")
    out = []
    for name, urls in feeds.items():
        out += source(name, kind=kind, url=_first(urls), reliability=FEED_RELIABILITY.get(name))(lambda n=name, u=urls: fetch_feed(n, u))()
    return out

@source("Hacker News (security)", kind="news", url="https://news.ycombinator.com", reliability="D")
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
            out.append({"title": h.get("title") or "", "date": iso(h.get("created_at")), "source": "Hacker News", "points": h.get("points"),
                        "url": h.get("url") or f"https://news.ycombinator.com/item?id={h['objectID']}"})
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
TITLE_FILTER = {"Europol": re.compile(r"cyber|ransom|hack|malware|botnet|phish|dark ?web|takedown|DDoS|crypto|fraud|stealer|exploit|server", re.I),
                "Android (Google)": re.compile(r"\bandroid\b|\bpixel\b", re.I),
                "Google Chrome": re.compile(r"stable channel update for desktop|security fix|extended stable", re.I)}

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
    # vendors with a fixed monthly patch day (Patch Tuesday section): ICS vendors, Android, browsers
    "Siemens ProductCERT": ["https://cert-portal.siemens.com/productcert/rss/advisories.atom", "https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Siemens"],
    "Schneider Electric": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Schneider%20Electric"],
    "Android (Google)": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=100&vendor=Google"],
    "Google Chrome": ["https://chromereleases.googleblog.com/feeds/posts/default"],
    "Mozilla": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Mozilla"],
    # edge and IT-management products that are often mass-exploited
    "Juniper Networks": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Juniper%20Networks"],
    "F5": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=F5"],
    "Progress (MOVEit, WhatsUp Gold)": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Progress%20Software%20Corporation"],
    "SolarWinds": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=SolarWinds"],
    "Zyxel": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Zyxel"],
    "Veeam": ["https://vulnerability.circl.lu/recent/cvelistv5.rss?per_page=50&vendor=Veeam"],
}

def advisories(per_source=100):
    """Last 30 days, at most 100 per source (MSRC publishes one item per CVE)."""
    out, seen = [], set()
    for cat, feeds in (("Agency", AGENCIES), ("Vendor", ADVISORIES)):
        for name, url in feeds.items():
            items = sorted(recent(source(name, kind="advisories", url=_first(url), reliability=FEED_RELIABILITY.get(name))(lambda n=name, u=url: fetch_feed(n, u))(), 30),
                           key=lambda x: x.get("date") or "", reverse=True)
            items = [i for i in items if not (i.get("url") and i["url"] in seen)]
            if name in TITLE_FILTER:
                items = [i for i in items if TITLE_FILTER[name].search(i.get("title") or "")]
            seen |= {i.get("url") for i in items}
            for i in items[:per_source]:
                i["category"] = cat
            out += items[:per_source]
    return sorted(out, key=lambda x: x.get("date") or "", reverse=True)


# ---------- Threat intel with an API key (OTX) ----------
@source("AlienVault OTX", kind="intel", url="https://otx.alienvault.com", key_env="OTX_API_KEY", reliability="C")
def otx():
    key = os.environ.get("OTX_API_KEY", "").strip()
    if not key:
        return []
    d = json.loads(get("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=" +
                       (NOW - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%S"), headers={"X-OTX-API-KEY": key}))
    return [{"title": f'{p.get("name")} ({len(p.get("indicators") or [])} IoC)', "url": f'https://otx.alienvault.com/pulse/{p.get("id")}',
             "date": iso(p.get("modified") or p.get("created")), "source": "AlienVault OTX"} for p in d.get("results") or []]
