"""Vulnerabilities, exploited-vulnerability catalogues, exploits and PoCs, EPSS."""
import json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.parse
import xml.etree.ElementTree as ET
from .feeds import parse_feed
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

# ---------- CVE ----------
KEV_ALL = {}

@source("CISA KEV", kind="vulnerabilities", url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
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

@source("VulnCheck KEV", kind="vulnerabilities", url="https://vulncheck.com/kev", key_env="VULNCHECK_API_TOKEN")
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

@source("GitHub Advisories", kind="advisories", url="https://github.com/advisories", reliability="B")
def ghsa():
    out = []
    for a in json.loads(get("https://api.github.com/advisories?per_page=100&type=reviewed&sort=published&direction=desc", headers=gh_headers())):
        pk = ", ".join(sorted({(v.get("package") or {}).get("name", "") for v in a.get("vulnerabilities") or []} - {""}))[:120]
        out.append({"title": f'{a.get("cve_id") or a.get("ghsa_id")} · {a.get("summary")}' + (f" ({pk})" if pk else ""),
                    "url": a.get("html_url"), "date": iso(a.get("published_at")), "source": "GitHub Advisories",
                    "severity": (a.get("severity") or "").upper()})
    return out

@source("GitHub PoC", kind="exploits", url="https://github.com/search?q=CVE-&type=repositories", reliability="D")
def github_pocs():
    since = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    q = urllib.parse.quote(f"CVE- in:name created:>={since}")
    d = json.loads(get(f"https://api.github.com/search/repositories?q={q}&sort=updated&order=desc&per_page=100", headers=gh_headers()))
    out = []
    for r in d.get("items") or []:
        m = re.search(r"CVE-\d{4}-\d{4,7}", r.get("full_name") or "", re.I)
        if not m:
            continue
        desc = (r.get("description") or "")[:300]
        # detection content (Sigma/KQL/SPL/YARA rules, hunting queries) is not an exploit
        det = bool(DETECTION_RE.search(f'{r.get("full_name")} {desc} {" ".join(r.get("topics") or [])}'))
        out.append({"cve": m.group(0).upper(), "title": r.get("full_name"), "description": desc,
                    "date": iso(r.get("created_at")), "url": r.get("html_url"), "stars": r.get("stargazers_count", 0),
                    "source": "GitHub PoC", "detection": det})
    return out

DETECTION_RE = re.compile(r"detect|sigma|\\bkql\\b|splunk|\\bspl\\b|sentinel|yara|suricata|snort|hunt(?:ing)?\\b|\\brules?\\b|\\bioc", re.I)

@source("Exploit-DB", kind="exploits", url="https://www.exploit-db.com", reliability="B")
def exploitdb():
    out = []
    for it in parse_feed("Exploit-DB", get("https://www.exploit-db.com/rss.xml")):
        m = re.search(r"CVE-\d{4}-\d{4,7}", it["title"], re.I)
        it.update({"cve": m.group(0).upper() if m else "", "description": "", "stars": None})
        out.append(it)
    return out

@source("NVD", kind="vulnerabilities", url="https://nvd.nist.gov")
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


# ---------- Vulnerability sightings and open-source advisories ----------
@source("CIRCL sightings", kind="exploits", url="https://vulnerability.circl.lu", reliability="B")
def circl_sightings():
    items = parse_feed("CIRCL Vulnerability-Lookup", get("https://vulnerability.circl.lu/sightings/feed.rss?per_page=50"))
    for i in items:
        m = CVE_RE.search(i["title"] or "")
        i["cve"] = m.group(0).upper() if m else ""
        i["description"] = "Sighting reported on Vulnerability-Lookup (exploitation, PoC or mention)"
    return items

@source("OSV", kind="advisories", url="https://osv.dev", reliability="B")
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
@source("EPSS", kind="vulnerabilities", url="https://www.first.org/epss/")
def epss_scores():
    raw = gzip.decompress(get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", timeout=120))
    lines = [l for l in raw.decode().splitlines() if not l.startswith("#")]
    out = {}
    for row in csv.DictReader(lines):
        out[row["cve"]] = (round(float(row["epss"]), 4), round(float(row["percentile"]), 4))
    return out
