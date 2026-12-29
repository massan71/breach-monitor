#!/usr/bin/env python3
"""Red Pill: collector (runs every hour) for ransomware victims, CVEs, advisories, IoCs and security news.
Writes site/data.json for the dashboard. Python standard library only.

Data sources are modular connectors in scripts/connectors/ (one function per source, registered with
@source); this file merges, enriches and correlates what they return, then writes the site data."""
import json, os, re, sys, time, gzip, io, csv, smtplib, ssl, datetime as dt, urllib.request, urllib.parse
from email.message import EmailMessage
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import connectors
from connectors.core import (meta_of, UA, NOW, errors, CVE_RE, get, get_json, iso, source, recent, load_lines, clean_links)
from connectors.ransomware import (ransomware_live, ransomfeed, ransomlook, ecrime)
from connectors.vulns import (KEV_ALL, cisa_kev, vulncheck_kev, ghsa, github_pocs, exploitdb, nvd, circl_sightings, osv_recent, epss_scores)
from connectors.feeds import (PHISHING, BREACH_NEWS, INTEL, news, hn_security, advisories, otx)
from connectors.iocs import (sslbl, spamhaus_drop, c2_intel, trap, tor_exits, feodo, threatfox, threatfox_domains, urlhaus, malwarebazaar, openphish, phishtank)
from connectors.breaches import (certificates, hibp)
from connectors.groupintel import (tool_matrix, vuln_matrix, read_reports)
from connectors.isc import isc_data, research_scanner
from connectors.patchday import (msrc_release, MSRC_META, PATCH_DAYS, schedule_dates)
from connectors.campaigns import (read_campaign_pages, _ok_nick, nicknames as title_nicknames, activities as title_activities, ACTIVITY)
from connectors.exposure import (exposure_raw, scanner_posts, exposure_counts, dashboard_link, country_name as expo_country)
from connectors.supplychain import (malicious_packages, compromised_packages, research_feeds)
from connectors.ai import (offensive_agency, offensive_iocs, _fwkey, openattacks, openattacks_iocs, atlas, anthropic_reports)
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

@source("ransomware.live monthly victims", kind="enrichment", url="https://www.ransomware.live")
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
def group_cves(data, epss, report_cves=None, rvm=None, resolve=None):
    links = {}
    def add(g, cve, src, url, rel=None):
        cve = cve.upper()
        d = links.setdefault(g, {})
        if cve not in d:
            k = KEV_ALL.get(cve)
            d[cve] = {"cve": cve, "sources": [], "kev": bool(k), "kev_ransomware": bool(k and k.get("ransomware")),
                      "product": f'{k["vendor"]} {k["product"]}' if k else "", "epss": (epss.get(cve) or (None,))[0]}
        if not any(x["name"] == src and x["url"] == url for x in d[cve]["sources"]):
            d[cve]["sources"].append({"name": src, "url": url, "rel": rel or {"MITRE ATT&CK": "A", "Malpedia": "B", "RansomLook": "C"}.get(src) or meta_of(src)[0]})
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
    # Ransomware Vulnerability Matrix: each row names the groups and the reports (same order when the counts match)
    for row in rvm or []:
        gs = [resolve(x) for x in row["groups"]] if resolve else []
        aligned = len(gs) == len(row["sources"])
        for i, g in enumerate(gs):
            if not g:
                continue
            for c in row["cves"]:
                if aligned and row["sources"][i]["url"]:  # the report behind this group's entry
                    s = row["sources"][i]
                    name, rel = report_source(s["url"])
                    add(g, c, name, s["url"], rel)
                if not any(x["name"] == "Ransomware Vulnerability Matrix" for x in links.get(g, {}).get(c, {}).get("sources", [])):
                    add(g, c, "Ransomware Vulnerability Matrix", row["url"], "C")
    # CVEs printed in agency advisories and research reports about the group (vendor reports: KEV CVEs only)
    for g, d in (report_cves or {}).items():
        for c, srcs in d.items():
            for s in srcs:
                add(g, c, s["name"], s["url"], s["rel"])
    out = {}
    for g, d in links.items():
        for x in d.values():  # the matrix is an index of the reports, not an extra independent source
            x["confidence"], x["admiralty"] = grade([s for s in x["sources"] if s["name"] != "Ransomware Vulnerability Matrix"] or x["sources"],
                                                    5 if x["kev_ransomware"] else 0)
        out[g] = sorted(d.values(), key=lambda x: (not x["kev"], -(x["epss"] or 0), x["cve"]))[:40]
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

@source("Agentic attack signatures", kind="ai", url="https://github.com/ThreatDefence/agentic-attack-detections")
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

# ---------- Confidence (0-100) and TLP for every item ----------
# Base = reliability of the best source (Admiralty A-F), +10 for each other independent source that
# reports the same item, then a few type-specific signals. Same bands as the victim flag:
# green >= 75, yellow 50-74, red < 50. "admiralty" = source letter + information digit
# (1 confirmed: 3+ sources or an agency, 2 probably true: 2 sources or an authoritative source, 3 possibly true).
REL_BASE = {"A": 90, "B": 75, "C": 60, "D": 40, "E": 25, "F": 50}
TLP_ORDER = {"clear": 0, "green": 1, "amber": 2, "amber+strict": 3, "red": 4}
LIST_SOURCE = {"cves": "NVD", "certs": None}

def victim_tlp(v):
    return max((meta_of(x["name"])[1] for x in v.get("sources") or []) or ["clear"], key=lambda x: TLP_ORDER.get(x, 2))

def isc_context(isc, data, tor):
    """Puts the IPs that DShield sensors report most next to what Red Pill already knows about them:
    other IoC sources that list the IP (each one is an independent source for the confidence), Tor exit,
    known research scanner. ISC warns these lists are unfiltered: they stay context, never IoCs."""
    if not isc:
        return {}
    rel, tlp = meta_of("SANS ISC Top IPs")
    if tlp != "clear":  # the site is public: only TLP:CLEAR data is published
        isc["ips"] = []
    by_ip = {}
    for i in data.get("iocs", []):
        v = (i.get("ioc") or "").strip()
        ip = v.rsplit(":", 1)[0] if v.count(":") == 1 else v
        if ip:
            by_ip.setdefault(ip, set()).add(i.get("source") or "")
    for r in isc.get("ips", []):
        also = sorted(x for x in by_ip.get(r["ip"], ()) if x)
        r["also"], r["tor"] = also, r["ip"] in (tor or ())
        r["scanner"] = research_scanner(r.get("feeds"))
        n = 1 + len(also)
        r["confidence"] = max(5, min(98, REL_BASE.get(rel, 50) + 10 * (n - 1) - (25 if r["scanner"] else 0)))
        r["admiralty"] = rel + ("1" if n >= 3 else "2" if n == 2 else "3")
    return isc

def assess(data):
    from collections import Counter
    kev_ids = {k["id"] for k in data.get("kev", [])}
    def mark(it, srcs, extra=0, digit=None):
        srcs = list(dict.fromkeys(x for x in srcs if x))
        metas = [meta_of(x) for x in srcs] or [("F", "clear")]
        best = min(m[0] for m in metas)
        n = len(srcs)
        it["confidence"] = max(5, min(98, REL_BASE.get(best, 50) + 10 * (n - 1) + extra))
        it["admiralty"] = best + str(digit or (1 if n >= 3 else 2 if n == 2 or best == "A" else 3))
        it["tlp"] = max((m[1] for m in metas), key=lambda x: TLP_ORDER.get(x, 2))
        it["sources_n"] = n
    for k in data.get("kev", []):
        srcs = [{"CISA": "CISA KEV", "VulnCheck": "VulnCheck KEV"}.get(x, x) for x in k.get("kev_sources") or ["CISA"]]
        mark(k, srcs, digit=1)  # exploitation confirmed by the catalogue owner
    for name in ("cves", "advisories", "exploits", "phishing", "iocs", "breaches", "news", "intel", "certs", "supplynews"):
        for it in data.get(name, []):
            srcs = [it.get("source") or LIST_SOURCE.get(name) or (f'crt.sh {it.get("domain")}' if name == "certs" else None)] + list(it.get("also") or [])
            extra = 0
            if name == "exploits" and it.get("cve") in kev_ids:
                extra = 15  # exploitation of this CVE confirmed by a KEV catalogue
            if name == "iocs":
                st = (it.get("status") or "").lower()
                extra = 5 if st in ("online", "verified", "confirmed") else -10 if st == "offline" else 0
            if name == "cves" and it.get("id") in kev_ids:
                extra = 8
            mark(it, srcs, extra)
    for v in data.get("ransomware", []):  # the fuzzy reliability score is the confidence of a claim
        srcs = [x["name"] for x in v.get("sources") or []]
        metas = [meta_of(x) for x in srcs] or [("C", "clear")]
        n = len(set(srcs))
        v["admiralty"] = min(m[0] for m in metas) + ("1" if v.get("verified") == "cert" or n >= 3 else "2" if v.get("verified") or n == 2 else "3")
        v["tlp"] = victim_tlp(v)
    # TLP: the site is public, so only TLP:CLEAR data is published
    dropped = Counter()
    for name in ("ransomware", "kev", "cves", "advisories", "exploits", "phishing", "iocs", "breaches", "news", "intel", "certs", "supplynews"):
        if name in data:
            keep = [it for it in data[name] if it.get("tlp", "clear") == "clear"]
            dropped[name] = len(data[name]) - len(keep)
            data[name] = keep
    bands = Counter(("green" if it["confidence"] >= 75 else "yellow" if it["confidence"] >= 50 else "red")
                    for name in ("kev", "cves", "advisories", "exploits", "phishing", "iocs", "breaches", "news", "intel", "certs")
                    for it in data.get(name, []) if "confidence" in it)
    print(f"[ok] Confidence bands {dict(bands)}; not TLP:CLEAR, kept off the site: {sum(dropped.values())}", file=sys.stderr)
    data["tlp_withheld"] = {k: n for k, n in dropped.items() if n}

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
        if not re.search(r"ransom|extort|leak", o.get("description") or "", re.I):
            unmatched.append([g, n])  # same name as unrelated software or APT (e.g. "Aurora" is an alias of Hydraq, "Inception" an espionage group)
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
            "techniques": [dict(x, sources=[{"name": "MITRE ATT&CK", "url": url, "rel": "A"}]) for x in techs],
            "by_tactic": {k: v for k, v in by_tactic.items() if v},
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
    for o in objs.values():  # ATT&CK software by name, to link tools named in reports to their ATT&CK entry
        if o.get("type") in ("malware", "tool"):
            sid, surl = ext(o)
            for n in [o.get("name")] + (o.get("x_mitre_aliases") or []):
                k = re.sub(r"[^a-z0-9]", "", (n or "").lower())
                if len(k) >= 4:
                    catalog.setdefault("software", {}).setdefault(k, {"name": o["name"], "type": o["type"], "id": sid, "url": surl})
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
                              "techniques": [t["id"] for t in p["techniques"] if t["id"] in cat["techniques"]],
                              "origin": p.get("origin") or "mitre",
                              # sources of each technique: index into "refs"
                              "refs": [], "src": {}}
        refs = groups[p["group"]]["refs"]
        for t in p["techniques"]:
            for s_ in t.get("sources") or []:
                r = {"name": s_["name"], "url": s_.get("url") or ""}
                if r not in refs:
                    refs.append(r)
                groups[p["group"]]["src"].setdefault(t["id"], []).append(refs.index(r))
    cat.pop("software", None)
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
                "legendItems": [], "metadata": [{"name": "generated", "value": data["generated"]}, {"name": "source", "value": "Red Pill (MITRE ATT&CK and public reports)"}],
                "links": [{"label": "Red Pill", "url": link}], "showTacticRowBackground": False, "selectTechniquesAcrossTactics": True}
    layers = {}
    allsc = {}
    for g, G in groups.items():
        sc = {t: (1, f'{G["name"]}: ' + ", ".join(G["refs"][i]["name"] for i in G["src"].get(t, []))) for t in G["techniques"]}
        if not sc:
            continue
        slug = _slug(g)
        json.dump(layer(f'{G["name"]} · Red Pill', f'Techniques of {G["name"]}' + (f' ({G["id"]}) from MITRE ATT&CK and public reports' if G["id"] else ' printed in public reports (agency advisories, vendor research)')
                        + f'; the comment of each technique names its sources. {G["victims"]} ransomware victims claimed in the last 30 days.',
                        sc, base + "entity.html?id=intrusion-set--" + slug),
                  open(os.path.join(outdir, "api", "attack", slug + ".json"), "w"), separators=(",", ":"))
        layers[g] = base + "api/attack/" + slug + ".json"
        for t in G["techniques"]:
            allsc.setdefault(t, []).append(G["name"])
    json.dump(layer("Active ransomware groups · Red Pill", f"Score = number of ransomware groups active in the last 30 days that use the technique ({len(groups)} groups with techniques from MITRE ATT&CK or public reports).",
                    {t: (len(v), ", ".join(sorted(v))) for t, v in allsc.items()}, base + "matrix.html"),
              open(os.path.join(outdir, "api", "attack", "active-groups.json"), "w"), separators=(",", ":"))
    print(f"[ok] ATT&CK matrix: {len(cat['techniques'])} techniques, {len(groups)} groups, {len(layers)} Navigator layers", file=sys.stderr)

# ---------- Group TTPs, tools and CVEs from public reports (sourced; nothing inferred) ----------
# Names used by the leak-site trackers vs. names in reports. Only same-brand spellings and versions:
# rebrands and successors are NOT merged (see LINEAGE), so their techniques stay separate.
GROUP_ALIASES = {"lockbit5": ["lockbit", "lockbit30", "lockbit3"], "lockbit3": ["lockbit", "lockbit30"], "clop": ["cl0p"], "cl0p": ["clop"],
                 "alphv": ["blackcat", "alphvblackcat"], "blackcat": ["alphv"], "incransom": ["inc"], "hunters": ["huntersinternational"],
                 "play": ["playcrypt"], "thegentlemen": ["gentlemen"], "medusa": ["medusaransomware"]}
AGENCY_HOSTS = ("cisa.gov", "ic3.gov", "fbi.gov", "ncsc.gov.uk", "cyber.gov.au", "ccb.belgium.be", "cyber.gc.ca", "bsi.bund.de",
                "cert.ssi.gouv.fr", "acn.gov.it", "csirt.gov.it", "jpcert.or.jp", "europol.europa.eu", "nsa.gov", "hhs.gov")
REPORT_HOSTS = {"cisa.gov": "CISA", "ic3.gov": "FBI IC3", "fbi.gov": "FBI", "ncsc.gov.uk": "NCSC UK", "cyber.gov.au": "ACSC",
                "ccb.belgium.be": "CCB Belgium", "hhs.gov": "HHS HC3", "thedfirreport.com": "The DFIR Report", "trendmicro.com": "Trend Micro",
                "sophos.com": "Sophos", "talosintelligence.com": "Cisco Talos", "unit42.paloaltonetworks.com": "Unit 42",
                "checkpoint.com": "Check Point Research", "sentinelone.com": "SentinelOne", "microsoft.com": "Microsoft Threat Intelligence",
                "cloud.google.com": "Google Threat Intelligence", "mandiant.com": "Mandiant", "securelist.com": "Kaspersky Securelist",
                "welivesecurity.com": "ESET", "huntress.com": "Huntress", "crowdstrike.com": "CrowdStrike", "secureworks.com": "Secureworks",
                "bitdefender.com": "Bitdefender", "security.com": "Symantec", "symantec-enterprise-blogs.security.com": "Symantec",
                "arcticwolf.com": "Arctic Wolf", "rapid7.com": "Rapid7", "esentire.com": "eSentire", "team-cymru.com": "Team Cymru",
                "kelacyber.com": "KELA", "group-ib.com": "Group-IB", "fortinet.com": "FortiGuard Labs", "proofpoint.com": "Proofpoint",
                "zscaler.com": "Zscaler ThreatLabz", "elastic.co": "Elastic Security Labs", "darktrace.com": "Darktrace",
                "redcanary.com": "Red Canary", "cybereason.com": "Cybereason", "trellix.com": "Trellix", "morphisec.com": "Morphisec",
                "s-rminform.com": "S-RM", "forescout.com": "Forescout", "stairwell.com": "Stairwell", "picussecurity.com": "Picus",
                "redpiranha.net": "Red Piranha", "ransom-isac.com": "Ransom-ISAC", "ctrlaltintel.com": "ctrlaltintel",
                "acronis.com": "Acronis TRU", "wiz.io": "Wiz", "watchtowr.com": "watchTowr Labs", "greynoise.io": "GreyNoise",
                "shadowserver.org": "Shadowserver", "censys.com": "Censys", "vulncheck.com": "VulnCheck", "horizon3.ai": "Horizon3.ai",
                "msrc.microsoft.com": "Microsoft MSRC", "isc.sans.edu": "SANS ISC", "recordedfuture.com": "Recorded Future"}
RESEARCH_B = {"The DFIR Report", "Trend Micro", "Sophos", "Cisco Talos", "Unit 42", "Check Point Research", "SentinelOne", "Microsoft Threat Intelligence",
              "Google Threat Intelligence", "Mandiant", "Kaspersky Securelist", "ESET", "Huntress", "CrowdStrike", "Secureworks", "Bitdefender",
              "Symantec", "Arctic Wolf", "Rapid7", "eSentire", "Team Cymru", "KELA", "Group-IB", "FortiGuard Labs", "Proofpoint",
              "Zscaler ThreatLabz", "Elastic Security Labs", "Darktrace", "Red Canary", "Cybereason", "Trellix", "Morphisec", "Forescout",
              "Acronis TRU", "Wiz", "watchTowr Labs", "GreyNoise", "Shadowserver", "Censys", "VulnCheck", "Horizon3.ai", "Microsoft MSRC", "SANS ISC", "Recorded Future"}

def _mn(n):
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\s+ransomware\s*$", "", (n or "").lower().strip()))

def _host(u):
    return (urllib.parse.urlsplit(u).hostname or "").lower().removeprefix("www.")

def report_source(url, feed=None):
    """(name, Admiralty letter) of a report, from its host (agency A, established research team B, other C)."""
    h = _host(url)
    name = next((n for k, n in REPORT_HOSTS.items() if h == k or h.endswith("." + k)), None)
    if any(h == k or h.endswith("." + k) for k in AGENCY_HOSTS):
        m = re.search(r"/(aa\d{2}-\d{3}[a-z])\b", url, re.I)
        return (f"{name or h} {m.group(1).upper()}" if m else (name or h)), "A"
    if name:
        return name, ("B" if name in RESEARCH_B else "C")
    if feed:
        return feed, meta_of(feed)[0]
    return h or "report", "C"

def grade(sources, extra=0):
    """Confidence 0-100 and Admiralty code of a link, from its independent sources (same scale as assess())."""
    by = {}
    for s in sources:
        k = _host(s.get("url") or "") or s.get("name")
        by[k] = min(by.get(k, "F"), s.get("rel") or "C")
    if not by:
        return None, None
    best, n = min(by.values()), len(by)
    return max(5, min(98, REL_BASE.get(best, 50) + 10 * (n - 1) + extra)), best + str(1 if n >= 3 else 2 if n == 2 or best == "A" else 3)

def group_resolver(active, data):
    """Function: name as written in a report or collection → tracker group key, or None."""
    keys = {}
    profiles = {p["group"]: p for p in data["mitre"]["profiles"]}
    for g in active:
        P, M = profiles.get(g), data["malpedia"].get(g)
        cand = [g] + ([P["name"]] + P.get("aliases", []) if P else []) + ([M["name"]] + M.get("alt_names", []) if M else [])
        cand += GROUP_ALIASES.get(_mn(g), [])
        base = re.sub(r"\d+$", "", _mn(g))
        if len(base) >= 5 and base != _mn(g):
            cand.append(base)
        for c in cand:
            k = _mn(c)
            if len(k) >= 3:
                keys.setdefault(k, g)
    def resolve(name):
        n = (name or "").strip()
        if not n or n.startswith("*") or n.endswith(("*", "+")):
            return None  # initial access brokers, affiliates and state actors: not the ransomware group itself
        for part in re.split(r"/|\(aka\s+|\(|\)", n):
            g = keys.get(_mn(part))
            if g:
                return g
        return None
    return resolve

def group_intel(data, victims30):
    """Adds sourced techniques to data["mitre"]["profiles"] (new profiles for groups without an ATT&CK entry),
    and returns ({group: [tools]}, {group: {cve: [sources]}})."""
    from collections import Counter, defaultdict
    cat = data["mitre"].get("catalog") or {}
    techs = cat.get("techniques") or {}
    sw = cat.get("software") or {}
    vcount = Counter(v["group"] for v in victims30 if v.get("group"))
    active = [g for g, _ in vcount.most_common(80)]
    resolve = group_resolver(active, data)
    rtm, rvm = tool_matrix(), vuln_matrix()
    # 1. report URLs about one group: the collections' per-group report lists, and feed items naming one group
    wanted = defaultdict(dict)  # group -> {url: feed name or None}
    for r in rtm:
        if r["kind"] == "report":
            g = resolve(r["group"])
            if g:
                wanted[g].setdefault(r["url"], None)
    for row in rvm:
        gs = [resolve(x) for x in row["groups"]]
        if len(gs) == len(row["sources"]):  # sources listed in the same order as the groups
            for g, s in zip(gs, row["sources"]):
                if g:
                    wanted[g].setdefault(s["url"], None)
    pats = {g: re.compile(r"(?<![\w])" + re.escape(g) + r"(?![\w])", re.I) for g in active if len(g) >= 4}
    for kind in ("intel", "advisories", "news"):
        for n in data.get(kind, []):
            t, u = n.get("title") or "", n.get("url") or ""
            if not u.startswith("http") or not re.search(r"ransom|extortion|gang|affiliate|threat actor", t, re.I):
                continue
            hit = [g for g, p in pats.items() if p.search(t)]
            if len(hit) == 1:
                wanted[hit[0]].setdefault(u, n.get("source"))
    # fetch order (new pages are capped per run): agency advisories first, then by the group's victims
    urls = list(dict.fromkeys(u for _, u in sorted(((report_source(u)[1], -vcount.get(g, 0), u), u) for g, d in wanted.items() for u in d)))
    reports = read_reports(urls) or {}
    # 2. techniques and CVEs printed in those reports
    found = defaultdict(lambda: defaultdict(list))
    rcves = defaultdict(lambda: defaultdict(list))
    used = defaultdict(list)
    for g, d in wanted.items():
        for u, feed in d.items():
            r = reports.get(u)
            if not r:
                continue
            name, rel = report_source(u, feed)
            src = {"name": name, "url": u, "rel": rel, "title": r.get("title") or ""}
            valid = [t for t in r.get("ttps", []) if t in techs]
            if 3 <= len(valid) <= 150:  # an ATT&CK table or list; one-off mentions and full-matrix pages are ignored
                for t in valid:
                    found[g][t].append(src)
                used[g].append(dict(src, techniques=len(valid)))
            agency = rel == "A"
            if agency or len(r.get("cves", [])) <= 30:
                for c in r.get("cves", []):
                    if agency or c in KEV_ALL:  # vendor reports: only CVEs known to be exploited, to skip "see also" mentions
                        rcves[g][c].append(src)
    # 3. merge into the ATT&CK profiles
    profiles = {p["group"]: p for p in data["mitre"]["profiles"]}
    q = urllib.parse.quote
    order = [t["short"] for t in cat.get("tactics", [])] or TACTIC_ORDER
    added = new = 0
    for g, tmap in found.items():
        P = profiles.get(g)
        if not P:
            P = {"group": g, "victims": vcount.get(g, 0), "name": g, "type": "intrusion-set", "id": None, "url": None, "origin": "reports",
                 "aliases": [], "description": "", "techniques": [], "by_tactic": {}, "software": [], "used_by": [], "software_refs": [], "cves": [],
                 "sigma": "https://github.com/search?type=code&q=" + q("repo:SigmaHQ/sigma " + g),
                 "yara": "https://github.com/search?type=code&q=" + q("repo:Neo23x0/signature-base " + g),
                 "malpedia": "https://malpedia.caad.fkie.fraunhofer.de/search?q=" + q(g)}
            data["mitre"]["profiles"].append(P)
            profiles[g] = P
            new += 1
        have = {t["id"]: t for t in P["techniques"]}
        for tid, srcs in tmap.items():
            T = have.get(tid)
            if not T:
                c = techs[tid]
                T = {"id": tid, "name": c["name"], "url": c.get("url"), "tactics": c.get("tactics", []), "sources": []}
                P["techniques"].append(T)
                have[tid] = T
                added += 1
            for s in srcs:
                if not any(x.get("url") == s["url"] for x in T["sources"]):
                    T["sources"].append({k: s[k] for k in ("name", "url", "rel")})
        P["techniques"].sort(key=lambda x: x["id"])
        P["by_tactic"] = {k: v for k, v in {o: [x["id"] for x in P["techniques"] if o in x["tactics"]] for o in order}.items() if v}
        P["reports"] = sorted({s["url"]: s for s in used[g]}.values(), key=lambda s: (s["rel"], s["name"]))[:30]
    for P in data["mitre"]["profiles"]:
        for T in P["techniques"]:
            T["confidence"], T["admiralty"] = grade(T.get("sources") or [])
    if data["mitre"].get("unmatched"):
        data["mitre"]["unmatched"] = [[g, n] for g, n in data["mitre"]["unmatched"] if g not in profiles]
    # 4. tools (Ransomware Tool Matrix), linked to their ATT&CK software entry when there is one
    tools = defaultdict(dict)
    for r in rtm:
        if r["kind"] != "tool":
            continue
        for x in r["groups"]:
            g = resolve(x)
            if not g:
                continue
            name = re.sub(r"\s*\(.*?\)\s*$", "", r["tool"]).strip() or r["tool"]
            m = sw.get(re.sub(r"[^a-z0-9]", "", name.lower()))
            t = tools[g].setdefault(_mn(name), {"name": m["name"] if m else name, "category": r["category"], "source": "Ransomware Tool Matrix", "url": r["url"]})
            if m:
                t.update(mitre=m["id"], mitre_url=m["url"], type=m["type"])
            if "GroupProfiles/" in r["url"]:
                t["url"] = r["url"]  # the group's own page in the matrix lists the reports behind it
    out_tools = {g: sorted(d.values(), key=lambda t: (t["category"], t["name"].lower())) for g, d in tools.items()}
    for g, ts in out_tools.items():
        P = profiles.get(g)
        if P:
            P["software"] = (P.get("software") or []) + [t["name"] for t in ts if t["name"] not in (P.get("software") or [])][:25]
    print(f"[ok] Group intel: {len(found)} groups with techniques from {sum(len(v) for v in used.values())} reports "
          f"({added} techniques added, {new} new profiles), tools for {len(out_tools)} groups, CVEs from reports for {len(rcves)} groups", file=sys.stderr)
    return out_tools, {g: dict(d) for g, d in rcves.items()}, rvm, resolve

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
                    s.starttls(context=ssl.create_default_context())  # verify the server certificate before sending the password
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
    try:  # "most used CVEs" ranking: an extra, never blocks the update
        data["top_cves"] = top_cves(data, stats, epss)
    except Exception as ex:
        errors.append(f"Top CVEs: {ex}")
        print(f"[error] Top CVEs: {ex}", file=sys.stderr)
        data["top_cves"] = []
    try:  # "Trending now": an extra, never blocks the update
        data["trending"] = campaigns(data, stats)
    except Exception as ex:
        errors.append(f"Trending now: {ex}")
        print(f"[error] Trending now: {ex}", file=sys.stderr)
        data["trending"] = []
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

# ---------- 24-hour forecast (scripts/forecast.py): trend and outlook with a measured reliability ----------
FORECAST_LOG = "data/forecast_log.json"

def forecast_base(victims):
    """Longest consistent victim history: ransomware.live's monthly lists (this and last month) when they are
    complete enough, else Red Pill's own 30-day history (all aggregators, deduplicated)."""
    uniq = list({id(x): x for x in RL_INDEX.values()}.values())
    since30 = (NOW - dt.timedelta(days=30)).isoformat()[:19]
    if sum(1 for x in uniq if (x.get("date") or "") >= since30) >= 200:
        return uniq, "ransomware.live"
    return victims, "Red Pill history"

def forecast_24h(data, victims, known=()):
    import forecast as F
    base, src = forecast_base(victims)
    pool, seen = [], set()
    def add(cid, vendor, product, why, kev=False):
        if cid and cid not in seen:
            seen.add(cid); pool.append({"cve": cid, "vendor": vendor or "", "product": product or "", "why": why, "kev": kev})
    for x in data.get("trending", []):
        add(x["cve"], x.get("vendor"), x.get("product"), "trending", bool(x.get("kev")))
    for x in data.get("top_cves", []):
        add(x["cve"], x.get("vendor"), x.get("product"), "top", bool(x.get("kev")))
    for x in data.get("kev", []):
        add(x["id"], x.get("vendor"), x.get("product"), "kev", True)
    for x in data.get("patch_first", [])[:60]:
        add(x["cve"], x.get("vendor"), x.get("product"), "patch-first", True)
    for x in data.get("cves", []):
        add(x["id"], x.get("vendor"), x.get("product"), "new", False)
    for x in data.get("_msrc", []):  # Microsoft's own flags: exploited, disclosed, exploitation more likely
        if x["exploited"] or x["disclosed"] or x["likelihood"] in ("Detected", "More Likely"):
            add(x["cve"], "Microsoft", x.get("family"), "patch-tuesday", x["cve"] in KEV_ALL)
    log = load_history(FORECAST_LOG)
    vols = {k: data.get(k, []) for k in ("iocs", "phishing", "advisories", "exploits", "intel", "news")}
    out, log = F.build(base, NOW, kev_all=KEV_ALL, epss=EPSS_CACHE, cve_pool=pool, volumes=vols, log=log, source=src, known=known)
    os.makedirs(os.path.dirname(FORECAST_LOG), exist_ok=True)
    with open(FORECAST_LOG, "w", encoding="utf-8") as f:
        json.dump(log, f, separators=(",", ":"))
    r = out["ransomware"]
    print(f"[ok] Forecast: {r['mean']} victims next 24h (80% {r['lo80']}-{r['hi80']}), reliability {r['reliability']}%, "
          f"{len(out['groups'])} groups, track record {r['track'].get('n', 0)} scored", file=sys.stderr)
    return out

# ---------- Patch Tuesday: Microsoft's monthly release (MSRC CVRF API) crossed with KEV, EPSS, PoCs and the forecast ----------
MSRC_ROWS = []  # every Microsoft CVE of the latest release, for api/patch-tuesday.json
TIER_ORDER = {"Patch now": 0, "This week": 1, "Normal cycle": 2}

def pt_priority(r, kev, epss, poc, trending, fc, groups):
    """Tier, score and reasons of one Microsoft CVE. Each reason is a fact from a named source, never a guess."""
    k = kev.get(r["cve"]) or {}
    e = epss.get(r["cve"]) or (None, None)
    why = []
    if r["exploited"]:
        why.append("exploited")
    if k:
        why.append("kev_ransomware" if k.get("ransomware") else "kev")
    if r["cve"] in trending:
        why.append("trending")
    if groups.get(r["cve"]):
        why.append("groups")
    if r["disclosed"]:
        why.append("disclosed")
    if r["cve"] in poc:
        why.append("poc")
    if r["likelihood"] == "More Likely":
        why.append("more_likely")
    if r["network"] and r["no_auth"] and r["no_ui"] and r["impact"] == "Remote Code Execution":
        why.append("network_rce")
    if e[1] is not None and e[1] >= 0.9:
        why.append("epss")
    if r["cve"] in fc:
        why.append("forecast")
    if r["oob"]:
        why.append("oob")
    score = (100 * bool(r["exploited"] or k) + 30 * ("trending" in why) + 25 * bool(groups.get(r["cve"])) + 20 * bool(k.get("ransomware"))
             + 40 * r["disclosed"] + 25 * ("poc" in why) + 30 * ("more_likely" in why) + 20 * ("network_rce" in why)
             + 10 * (r["severity"] == "Critical") + 50 * (e[0] or 0) + 15 * ("forecast" in why) + 10 * r["oob"] + (r["cvss"] or 0))
    if r["exploited"] or k or "trending" in why:
        tier = "Patch now"
    elif r["disclosed"] or "poc" in why or "epss" in why or "network_rce" in why or r["oob"] or \
            ("more_likely" in why and (r["cvss"] or 0) >= 7) or (r["severity"] == "Critical" and r["network"]):
        tier = "This week"
    else:
        tier = "Normal cycle"
    return tier, round(score, 1), why, e

def patch_tuesday(data, rows, meta, now=None, n_priority=15, per_group=8):
    """Summary of the latest Microsoft release: counts, out-of-band fixes, patch priority, view by product, and the
    patch-day calendar of other vendors (counts from the advisory feeds Red Pill already reads)."""
    from collections import Counter, defaultdict
    now = now or NOW
    poc = {e["cve"] for e in data.get("exploits", []) if e.get("cve") and not e.get("detection")}
    trending = {x["cve"] for x in data.get("trending", [])}
    fc = {x["cve"] for x in ((data.get("forecast") or {}).get("epss24") or [])}
    groups = defaultdict(set)
    for g, lst in (data.get("group_cves") or {}).items():
        for c in lst:
            groups[c["cve"]].add(g)
    out = []
    for r in rows:
        tier, score, why, e = pt_priority(r, KEV_ALL, EPSS_CACHE, poc, trending, fc, groups)
        out.append(dict(r, tier=tier, score=score, why=why, epss=e[0], epss_pct=e[1], kev=r["cve"] in KEV_ALL,
                        poc=r["cve"] in poc, groups=sorted(groups.get(r["cve"], ()))[:8]))
    out.sort(key=lambda x: (TIER_ORDER[x["tier"]], -x["score"], x["cve"]))
    MSRC_ROWS[:] = out
    slim = lambda x: {k: x[k] for k in ("cve", "title", "family", "group", "severity", "impact", "cvss", "exploited", "disclosed", "likelihood",
                                        "kbs", "published", "oob", "exploited_flagged", "tier", "why", "epss", "epss_pct", "kev", "poc", "groups", "url")}
    rel = (meta.get("release") or "")[:10]
    counts = {"total": len(out), "critical": sum(x["severity"] == "Critical" for x in out), "exploited": sum(x["exploited"] for x in out),
              "disclosed": sum(x["disclosed"] for x in out), "more_likely": sum(x["likelihood"] == "More Likely" for x in out),
              "kev": sum(x["kev"] for x in out), "poc": sum(x["poc"] for x in out), "oob": sum(x["oob"] for x in out),
              "patch_now": sum(x["tier"] == "Patch now" for x in out), "this_week": sum(x["tier"] == "This week" for x in out)}
    impact = Counter(x["impact"] for x in out if x["impact"]).most_common()
    oob = sorted([x for x in out if x["oob"] or x["exploited_flagged"]], key=lambda x: x["exploited_flagged"] or x["published"] or "", reverse=True)
    prods = defaultdict(list)
    for x in out:
        prods[x["group"]].append(x)
    products = [{"group": g, "total": len(L), "critical": sum(x["severity"] == "Critical" for x in L), "exploited": sum(x["exploited"] or x["kev"] for x in L),
                 "more_likely": sum(x["likelihood"] == "More Likely" for x in L), "rce": sum(x["impact"] == "Remote Code Execution" for x in L),
                 "patch_now": sum(x["tier"] == "Patch now" for x in L),
                 "families": [f for f, _ in Counter(x["family"] for x in L).most_common(6)], "top": [slim(x) for x in L[:per_group]]}
                for g, L in prods.items()]
    products.sort(key=lambda p: (-p["exploited"], -p["patch_now"], -p["critical"], -p["total"]))
    today = now.date()
    cal = []
    for v in PATCH_DAYS:
        last, nxt = schedule_dates(v["rule"], today)
        if v["vendor"] == "Microsoft":
            items, cnt = [], len(out)
            last = dt.date.fromisoformat(rel) if rel else last
        else:
            since = (last - dt.timedelta(days=1)).isoformat() if last else "9999"
            items = sorted([a for a in data.get("advisories", []) if a.get("source") in v["feeds"] and (a.get("date") or "") >= since],
                           key=lambda a: a.get("date") or "", reverse=True)
            cnt = len(items)
        cal.append({"vendor": v["vendor"], "label": v["label"], "url": v["url"], "last": last.isoformat() if last else None,
                    "next": nxt.isoformat() if nxt else None, "count": cnt,
                    "items": [{"title": a.get("title"), "url": a.get("url"), "date": a.get("date")} for a in items[:4]]})
    cal.sort(key=lambda c: (c["vendor"] != "Microsoft", c["next"] or "9999"))
    nxt = schedule_dates("second-tuesday", today)[1]
    print(f"[ok] Patch Tuesday: {meta.get('id')} {counts['total']} CVEs, {counts['exploited']} exploited, {counts['oob']} out-of-band, "
          f"{counts['patch_now']} patch now", file=sys.stderr)
    return {"release": meta, "counts": counts, "impact": impact, "next_patch_tuesday": nxt.isoformat() if nxt else None,
            "out_of_band": [slim(x) for x in oob[:10]], "priority": [slim(x) for x in out[:n_priority]],
            "products": products, "calendar": cal}

# ---------- Internet exposure: vulnerable systems per CVE and per country, cross-checked across sources ----------
EXPOSURE_COUNTRIES = tuple(c.strip().upper() for c in os.environ.get("REDPILL_EXPOSURE_COUNTRIES", "IT").split(",") if c.strip()) or ("IT",)
EXPOSURE = {}  # full table for api/exposure.json (the Exposure page); data.json only gets a summary

def _pct_change(series, back=7):
    """Change in % between the last value and the value `back` days earlier (None when not measurable)."""
    if not series or len(series) <= back:
        return None
    old, cur = series[-1 - back], series[-1]
    return None if not old else round(100 * (cur - old) / old)

def _from_hist(h, days=30):
    """Daily values from the cache history (for CVEs outside Shadowserver's 30-day top 100)."""
    if not h:
        return []
    ks = sorted(h)[-days:]
    return [h[k] for k in ks]

def exposure_focus(data):
    """CVEs Red Pill already follows, most important first: they get a per-country map."""
    out = [x["cve"] for x in data.get("trending", [])] + [x["cve"] for x in data.get("top_cves", [])]
    out += [x["cve"] for x in MSRC_ROWS if x.get("exploited") or x.get("kev")]
    out += [x["cve"] for x in data.get("patch_first", [])[:10]] + [k["id"] for k in data.get("kev", [])[:20]]
    return [c.upper() for c in dict.fromkeys(out) if c]

def reported_counts(data, posts, pages=None):
    """{CVE: [reported figure]} from scanner posts, article pages read for "Trending now" and headlines."""
    from collections import defaultdict
    rep, seen = defaultdict(list), set()
    def add(c, r):
        k = (c, r.get("url"), r["n"], r["kind"])
        if k not in seen:
            seen.add(k); rep[c].append(r)
    for p in posts or []:
        for c in p["cves"]:
            add(c, {"n": p["n"], "approx": p["approx"], "kind": p["kind"], "by": p["by"], "source": p["source"] + " (Bluesky)",
                    "url": p["url"], "date": p["date"], "day": p.get("day"), "text": p["text"], "rel": "B"})
    if pages is None:
        try:
            with open("data/campaign_cache.json", encoding="utf-8") as f:
                pages = json.load(f)
        except (FileNotFoundError, ValueError):
            pages = {}
    for u, pg in pages.items():
        if not pg.get("ok") or not pg.get("exposure") or not u.startswith("http"):
            continue
        name, rel = report_source(u)
        for x in pg["exposure"]:
            for c in x["cves"]:
                add(c, {"n": x["n"], "approx": x["approx"], "kind": x["kind"], "by": x.get("by") or name, "source": name,
                        "url": u, "date": (pg.get("t") or "")[:19] + "Z", "day": (pg.get("t") or "")[:10], "text": x["text"], "rel": rel})
    for kind in ("news", "intel", "advisories"):
        for it in data.get(kind, []):
            t = it.get("title") or ""
            if not CVE_RE.search(t):
                continue
            for x in exposure_counts(t):
                name, rel = report_source(it.get("url") or "", it.get("source"))
                for c in x["cves"]:
                    add(c, {"n": x["n"], "approx": x["approx"], "kind": x["kind"], "by": x.get("by") or name, "source": name,
                            "url": it.get("url"), "date": it.get("date"), "day": (it.get("date") or "")[:10], "text": t, "rel": rel})
    return rep

def exposure(data, raw, posts, countries=EXPOSURE_COUNTRIES, pages=None):
    """One row per CVE that Shadowserver sees exposed or attacked, or that a source reports a count for, with every
    independent signal side by side: Shadowserver scans (vulnerable IPs) and honeypots (attacking IPs), counts
    reported by scanning organisations and articles (and how they compare with Shadowserver on the same day),
    CISA KEV, Microsoft's exploited flag, EPSS, public exploits, ransomware groups and Trending now."""
    from collections import defaultdict
    import math
    sc, hp = raw.get("scan") or {}, raw.get("honeypot") or {}
    sw, hw = sc.get("world") or {}, hp.get("world") or {}
    cc = countries[0]
    ccn = expo_country(cc)
    s_cc, h_cc = (sc.get("countries") or {}).get(cc) or {}, (hp.get("countries") or {}).get(cc) or {}
    sdays, sser = sc.get("days") or [], sc.get("series") or {}
    hdays, hser = hp.get("days") or [], hp.get("series") or {}
    hist, maps, desc = raw.get("history") or {}, raw.get("maps") or {}, raw.get("desc") or {}
    rep = reported_counts(data, posts, pages)
    groups = defaultdict(set)
    for g, lst in (data.get("group_cves") or {}).items():
        for c in lst:
            groups[c["cve"]].add(g)
    trending = {x["cve"]: x for x in data.get("trending", [])}
    top = {x["cve"] for x in data.get("top_cves", [])}
    msrc = {x["cve"]: x for x in MSRC_ROWS}
    poc = {e["cve"] for e in data.get("exploits", []) if e.get("cve") and not e.get("detection")}
    nvd_desc = {x["id"]: x.get("description") for x in data.get("cves", []) if x.get("description")}
    rows = []
    for c in sorted(set(sw) | set(hw) | set(rep)):
        k = KEV_ALL.get(c) or {}
        m = msrc.get(c) or {}
        tr = trending.get(c) or {}
        e = EPSS_CACHE.get(c) or (None, None)
        s_series = sser.get(c) or _from_hist((hist.get(c) or {}).get("scan"))
        h_series = hser.get(c) or _from_hist((hist.get(c) or {}).get("attack"))
        reports = sorted(rep.get(c, []), key=lambda r: r.get("date") or "", reverse=True)[:8]
        for r in reports:  # the same day in Shadowserver's own series, when both measured exposure
            if r["kind"] == "exposed" and c in sser and r.get("day") in sdays:
                r["shadowserver_same_day"] = sser[c][sdays.index(r["day"])]
        exposed, attackers = sw.get(c, 0), hw.get(c, 0)
        attacked_by = [s for s, ok in (("Shadowserver honeypots", attackers > 0), ("CISA KEV", bool(k)),
                                       ("Microsoft: exploited", bool(m.get("exploited"))), ("Trending now", bool(tr)))
                       if ok] + sorted({r["by"] for r in reports if r["kind"] in ("attacking", "compromised")})
        evidence = sorted(({"Shadowserver scans"} if exposed else set()) | ({"Shadowserver honeypots"} if attackers else set()) | ({"CISA KEV"} if k else set())
                          | ({"Microsoft MSRC"} if m.get("exploited") else set()) | {r["by"] or r["source"] for r in reports if (r["by"] or r["source"]) != "Shadowserver" or not (exposed or attackers)}
                          | ({"Ransomware reports"} if groups.get(c) else set()))
        tier = ("Exposed and exploited" if exposed and attacked_by else "Exposed" if exposed
                else "Exploited" if attacked_by else "Reported")
        score = (10 * math.log10(exposed + 1) + 5 * math.log10(attackers + 1) + 30 * bool(attacked_by) + 20 * bool(k.get("ransomware"))
                 + 10 * bool(groups.get(c)) + 25 * bool(tr) + 15 * bool(s_cc.get(c) or h_cc.get(c)) + 10 * (e[0] or 0))
        mp = maps.get(c) or {}
        title = (tr.get("title") or k.get("title") or m.get("title") or "")
        vendor = " ".join(x for x in (k.get("vendor") or tr.get("vendor") or "", k.get("product") or tr.get("product") or "") if x)
        rows.append({
            "cve": c, "title": title, "product": vendor or (m.get("family") or ""),
            "description": _short(k.get("description") or nvd_desc.get(c) or (desc.get(c) or {}).get("text") or "", 220),
            "nickname": (tr.get("nicknames") or [""])[0],
            "exposed": exposed, "exposed_cc": s_cc.get(c, 0), "exposed_7d": _pct_change(s_series), "exposed_series": s_series[-30:],
            "attackers": attackers, "attackers_cc": h_cc.get(c, 0), "attackers_7d": _pct_change(h_series), "attackers_series": h_series[-30:],
            "top_countries": list((mp.get("scan") or {}).items())[:8], "attack_countries": list((mp.get("attack") or {}).items())[:8],
            "has_map": bool(mp.get("scan") or mp.get("attack")),
            "kev": bool(k), "kev_added": k.get("date"), "kev_ransomware": bool(k.get("ransomware")),
            "msrc_exploited": bool(m.get("exploited")), "epss": e[0], "epss_pct": e[1], "poc": c in poc,
            "groups": sorted(groups.get(c, ()))[:8], "trending": bool(tr), "top_cve": c in top,
            "reported": reports, "attacked_by": attacked_by, "evidence": evidence, "source_count": len(evidence),
            "tier": tier, "score": round(score, 1),
            "links": {"scan": dashboard_link(c) if exposed else None, "attack": dashboard_link(c, "attack") if attackers else None,
                      "nvd": f"https://nvd.nist.gov/vuln/detail/{c}"}})
    rows.sort(key=lambda r: (-r["score"], -r["exposed"], r["cve"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    sgeo, hgeo = sc.get("geo") or {}, hp.get("geo") or {}
    def place(geo):
        order = list(geo)
        return {"rank": order.index(ccn) + 1 if ccn in geo else None, "count": geo.get(ccn, 0),
                "share": round(100 * geo.get(ccn, 0) / max(1, sum(geo.values())), 2), "of": len(order)}
    day = (sdays or hdays or [raw.get("day") or ""])[-1]
    summary = {"day": day, "fetched": raw.get("fetched"), "country": cc, "country_name": ccn,
               "shadowserver_ok": bool(sw or hw), "shadowserver_day": raw.get("day") if (sw or hw) else None,
               "cves_exposed": len(sw), "cves_attacked": len(hw), "both": len(set(sw) & set(hw)),
               "exposed_total_ips": sum(sgeo.values()), "attacking_total_ips": sum(hgeo.values()),
               "country_exposed": place(sgeo), "country_attacking": place(hgeo),
               "cc_cves_exposed": sum(1 for v in s_cc.values() if v), "kev_exposed": sum(1 for r in rows if r["exposed"] and r["kev"]),
               "reported": sum(len(r["reported"]) for r in rows), "multi_source": sum(1 for r in rows if r["source_count"] >= 3),
               "top": [{k: r[k] for k in ("cve", "title", "product", "nickname", "exposed", "exposed_cc", "attackers", "tier", "kev", "source_count")}
                       for r in rows[:5]],
               "source": "The Shadowserver Foundation (dashboard.shadowserver.org)", "url": "https://dashboard.shadowserver.org"}
    EXPOSURE.clear()
    EXPOSURE.update(dict(summary, rows=rows, geo={"scan": sgeo, "attack": hgeo},
                         maps={c: maps[c] for c in maps if maps[c]}, series_days={"scan": sdays[-30:], "attack": hdays[-30:]}))
    clean_links(EXPOSURE)  # reported figures carry article links from feeds: only http(s) links reach the site
    print(f"[ok] Exposure: {len(rows)} CVEs ({summary['both']} exposed and attacked, {summary['reported']} reported figures), "
          f"{ccn}: {summary['cc_cves_exposed']} CVEs exposed, rank {summary['country_exposed']['rank']}", file=sys.stderr)
    return summary

# ---------- Most used CVEs: the vulnerabilities that the most threat groups and reports point to ----------
def cve_summary(cid):
    """One-line description from the CVE record (cve.org), for CVEs that are not in KEV."""
    try:
        r = get_json(f"https://cveawg.mitre.org/api/cve/{urllib.parse.quote(cid)}")
        for d in (r.get("containers", {}).get("cna", {}).get("descriptions") or []):
            if (d.get("lang") or "").lower().startswith("en") and d.get("value"):
                return d["value"]
    except Exception as e:
        print(f"[warn] cve.org {cid}: {e}", file=sys.stderr)
    return ""

def _short(t, n=260):
    t = re.sub(r"\s+", " ", t or "").strip()
    return t if len(t) <= n else t[:n].rsplit(" ", 1)[0].rstrip(",;:") + "…"

def top_cves(data, stats, epss, n=5, lookup=cve_summary):
    """Rank CVEs by how many distinct threat groups are linked to them (MITRE, Malpedia, RansomLook, agency and vendor
    reports), then by how many recent news/intel/advisory/exploit items and victim posts mention them.
    A link says a group is reported to exploit the CVE, never that a given victim was breached through it."""
    from collections import defaultdict
    groups, srcs = defaultdict(set), defaultdict(dict)
    for g, lst in (data.get("group_cves") or {}).items():
        for c in lst:
            groups[c["cve"]].add(g)
            for s in c.get("sources", []):
                if s["name"] != "Ransomware Vulnerability Matrix":
                    srcs[c["cve"]].setdefault(s["name"], s.get("url") or "")
    mentions, poc = defaultdict(set), set()
    for kind in ("news", "intel", "advisories", "exploits", "phishing", "ransomware"):
        for it in data.get(kind, []):
            txt = " ".join(str(it.get(f) or "") for f in ("title", "description", "cve", "id"))
            for c in {x.upper() for x in CVE_RE.findall(txt)}:
                # many PoC repositories for one CVE count once per exploit source, not once per repository
                mentions[c].add(f"exploits:{it.get('source')}" if kind == "exploits" else
                                it.get("url") or f"{kind}:{it.get('title') or it.get('victim')}")
                if kind == "exploits" and not it.get("detection"):
                    poc.add(c)
    known = {x.get("id"): x for k in ("cves", "advisories") for x in data.get(k, []) if x.get("id")}
    rows = []
    for c in set(groups) | {c for c, m in mentions.items() if len(m) >= 2}:
        k = KEV_ALL.get(c) or {}
        e = epss.get(c) or (None, None)
        gl = sorted(groups.get(c, ()))
        rows.append({"cve": c, "groups": gl, "group_count": len(gl), "mentions": len(mentions.get(c, ())),
                     "sources": [{"name": a, "url": b} for a, b in sorted(srcs.get(c, {}).items())],
                     "victims30": sum(stats[g]["d30"] for g in gl if g in stats),
                     "kev": bool(k), "kev_ransomware": bool(k.get("ransomware")),
                     "vendor": k.get("vendor") or "", "product": k.get("product") or "", "title": k.get("title") or "",
                     "description": k.get("description") or (known.get(c) or {}).get("description") or "",
                     "poc": c in poc, "epss": e[0], "epss_pct": e[1]})
    rows.sort(key=lambda x: (-x["group_count"], -x["mentions"], -len(x["sources"]), not x["kev_ransomware"], -(x["epss"] or 0), x["cve"]))
    top = rows[:n]
    for i, x in enumerate(top, 1):
        x["rank"] = i
        if not x["description"] and lookup:
            x["description"] = lookup(x["cve"])
        x["description"] = _short(x["description"])
    return top

# ---------- Trending now: vulnerabilities being exploited at scale (e.g. "NemesIIS", CVE-2026-142748) ----------
EXPLOIT_WORDS = re.compile(r"exploit|attack|in the wild|zero-?day|0-?day|campaign|hack|compromis|breach|abuse|target|weaponi[sz]|mass|botnet|patch now|actively", re.I)

def campaigns(data, stats=None, n=5, days=30, read=None):
    """The n vulnerabilities most reported as exploited right now, with what attackers do with them.
    Candidates: CVEs added to a KEV catalog in the last `days` days, and CVEs that at least two independent sites
    report as exploited. Context comes only from what the linked pages print (see connectors/campaigns.py).
    Rank: independent sources, then KEV with known ransomware use, public exploit, EPSS, most recent."""
    from collections import defaultdict
    read = read or read_campaign_pages
    cutoff = (NOW - dt.timedelta(days=days)).isoformat()
    items = [dict(it, _kind=k) for k in ("news", "intel", "advisories") for it in data.get(k, [])
             if (it.get("date") or "") >= cutoff and (it.get("url") or "").startswith("http")]
    kev = {k["id"]: k for k in data.get("kev", [])}
    # 1. nicknames written in headlines ("NemesIIS: ...", "... iis2bleed (CVE-2026-145705)")
    nick = defaultdict(set)
    nick_hosts = defaultdict(set)  # (cve, nickname) -> sites that use it: the most used name is shown first
    for it in items:
        for nm, c in title_nicknames(it.get("title") or "", True):
            if c:
                nick[c].add(nm)
                nick_hosts[(c, nm.lower())].add(_host(it.get("url") or ""))
    # 2. articles per CVE: headline names the CVE or one of its nicknames
    def arts_for(c):
        pats = [re.compile(r"(?<![\w-])" + re.escape(x) + r"(?![\w-])", re.I) for x in [c] + sorted(nick.get(c, ()))]
        return [it for it in items if any(p.search(it.get("title") or "") for p in pats)]
    cand = set(kev)
    for it in items:
        if EXPLOIT_WORDS.search(it.get("title") or ""):
            cand |= {x.upper() for x in CVE_RE.findall(it.get("title") or "")}
    arts = {c: arts_for(c) for c in cand}
    hosts = lambda lst: {_host(a["url"]) for a in lst}
    cand = [c for c in cand if (c in kev and arts[c]) or len(hosts([a for a in arts[c] if EXPLOIT_WORDS.search(a.get("title") or "")])) >= 2]
    # 3. read the linked pages (research and agencies first; cached, capped per run)
    def prio(a):
        return (report_source(a["url"], a.get("source"))[1], a["_kind"] != "intel", -(len(a.get("title") or "")))
    pre = sorted(cand, key=lambda c: (-len(hosts(arts[c])), c))[: n * 4]
    urls = list(dict.fromkeys(a["url"] for c in pre for a in sorted(arts[c], key=prio)[:5]))
    try:
        pages = read(urls) or {}
    except Exception as e:
        errors.append(f"Exploitation campaign reports: {e}")
        pages = {}
    # nicknames printed in the pages: bound to a CVE, or "dubbed X" on a page about this CVE only
    for c in pre:
        for a in arts[c]:
            pg = pages.get(a["url"]) or {}
            for nc in pg.get("nicks", []):
                nm, _, bound = nc.partition("|")
                if not _ok_nick(nm):  # pages cached by an older version of the rules
                    continue
                if bound == c or (not bound and len(pg.get("cves", [])) == 1 and pg["cves"][0] == c):
                    nick[c].add(nm)
                    nick_hosts[(c, nm.lower())].add(_host(a["url"]))
    for c in pre:
        if nick.get(c):  # a nickname found in a page brings in the headlines that use only the nickname
            arts[c] = arts_for(c)
    cat = (data.get("mitre") or {}).get("catalog") or {}
    techs = cat.get("techniques") or {}
    by_cve = defaultdict(set)
    for g, lst in (data.get("group_cves") or {}).items():
        for x in lst:
            by_cve[x["cve"]].add(g)
    epss = EPSS_CACHE
    rows = []
    for c in pre:
        k = kev.get(c) or KEV_ALL.get(c) or {}
        if not k.get("description"):
            other = next((x for x in data.get("cves", []) + data.get("advisories", []) if x.get("id") == c and x.get("description")), None)
            if other:
                k = dict(k, description=other["description"])
        srcs, kinds, ttps, iocs = {}, defaultdict(dict), defaultdict(dict), {}
        if k:
            srcs["cisa.gov"] = {"name": "CISA KEV" if "CISA" in (k.get("kev_sources") or ["CISA"]) else "VulnCheck KEV",
                                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + urllib.parse.quote(c),
                                "rel": "A", "title": k.get("title") or "", "date": k.get("date")}
            if k.get("ransomware"):
                kinds["Ransomware"]["cisa.gov"] = "CISA KEV"
        for a in sorted(arts[c], key=lambda a: a.get("date") or ""):
            u = a["url"]; h = _host(u)
            name, rel = report_source(u, a.get("source"))
            pg = pages.get(u) or {}
            if h not in srcs or rel < srcs[h]["rel"]:
                srcs[h] = {"name": name, "url": u, "rel": rel, "title": a.get("title") or pg.get("title") or "", "date": a.get("date")}
            # what the page says attackers do: only from pages about this CVE (roundups list many unrelated things)
            focused = pg and (c in (pg.get("cves") or []) or any(x.lower() in (a.get("title") or "").lower() for x in nick.get(c, ()))) and len(pg.get("cves") or []) <= 6
            for kd in set(title_activities(a.get("title") or "")) | (set(pg.get("kinds") or []) if focused else set()):
                kinds[kd].setdefault(h, name)
            if focused:
                valid = [t for t in pg.get("ttps", []) if t in techs] if techs else list(pg.get("ttps", []))
                if len(valid) >= 2:
                    for t in valid:
                        ttps[t].setdefault(h, name)
                for t, v in pg.get("iocs", [])[:60]:
                    if not benign_ioc({"type": t, "ioc": v}) and h not in v and v not in iocs:
                        iocs[v] = {"type": t, "ioc": v, "source": name, "url": u}
        pats = [c.lower()] + [x.lower() for x in nick.get(c, ())]
        for i in data.get("iocs", []):  # feed IoCs tagged with the CVE or the nickname (e.g. ThreatFox tags)
            tag = f'{i.get("malware") or ""} {i.get("tags") or ""}'.lower()
            if any(p in tag for p in pats) and i.get("ioc") and i["ioc"] not in iocs:
                iocs[i["ioc"]] = {"type": (i.get("type") or "").split(":")[0], "ioc": i["ioc"], "source": i.get("source"), "url": i.get("url")}
        ex = [e for e in data.get("exploits", []) if (e.get("cve") or "").upper() == c]
        poc = [e for e in ex if not e.get("detection")]
        det = [{"name": e.get("title") or e.get("url"), "url": e.get("url"), "source": e.get("source")} for e in ex if e.get("detection")]
        q = urllib.parse.quote
        det.append({"name": "SigmaHQ rules", "url": "https://github.com/search?type=code&q=" + q(f"repo:SigmaHQ/sigma {c}"), "source": "search"})
        det.append({"name": "GitHub: detection rules", "url": "https://github.com/search?type=repositories&q=" + q(f"{c} detection"), "source": "search"})
        conf, adm = grade(list(srcs.values()))
        e = epss.get(c) or (None, None)
        gl = sorted(by_cve.get(c, ()))
        dates = [s["date"] for s in srcs.values() if s.get("date")]
        for x in list(nick.get(c, ())):  # headlines also use the name in lower case: keep one spelling
            if any(y != x and y.lower() == x.lower() and y < x for y in nick[c]):
                nick[c].discard(x)
        for x in nick.get(c, ()):
            nick_hosts[(c, x.lower())] |= {_host(a["url"]) for a in arts[c] if x.lower() in (a.get("title") or "").lower()}
        rows.append({"cve": c, "nicknames": sorted(nick.get(c, ()), key=lambda x: (-len(nick_hosts[(c, x.lower())]), x.lower())), "vendor": k.get("vendor") or "", "product": k.get("product") or "",
                     "title": k.get("title") or "", "description": _short(k.get("description") or "", 300),
                     "kev": bool(k), "kev_added": k.get("date"), "kev_ransomware": bool(k.get("ransomware")),
                     "poc": bool(poc), "poc_links": [{"name": p.get("title"), "url": p.get("url")} for p in poc[:3]],
                     "epss": e[0], "epss_pct": e[1], "first_seen": min(dates) if dates else None,
                     "activity": sorted(({"kind": kd, "sources": sorted(set(v.values()))} for kd, v in kinds.items()),
                                        key=lambda x: (-len(x["sources"]), list(ACTIVITY).index(x["kind"]) if x["kind"] in ACTIVITY else 99)),
                     "techniques": sorted(({"id": t, "name": (techs.get(t) or {}).get("name", ""), "url": (techs.get(t) or {}).get("url") or f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/",
                                            "sources": len(v)} for t, v in ttps.items()), key=lambda x: x["id"])[:40],
                     "iocs": list(iocs.values())[:40], "ioc_count": len(iocs), "groups": gl,
                     "victims30": sum((stats or {}).get(g, {}).get("d30", 0) for g in gl),
                     "detections": det[:6], "sources": sorted(srcs.values(), key=lambda s: (s["rel"], s.get("date") or ""))[:12],
                     "source_count": len(srcs), "confidence": conf, "admiralty": adm})
    rows.sort(key=lambda x: (-x["source_count"], not x["kev_ransomware"], not x["poc"], -(x["epss"] or 0), -(int((x["kev_added"] or x["first_seen"] or "0")[:10].replace("-", "") or 0))))
    top = rows[:n]
    for i, x in enumerate(top, 1):
        x["rank"] = i
    print(f"[ok] Trending now: {len(cand)} exploited CVEs with coverage, top {len(top)}: " +
          ", ".join(f'{x["cve"]}{"/" + x["nicknames"][0] if x["nicknames"] else ""} ({x["source_count"]})' for x in top), file=sys.stderr)
    return top

# ---------- IoC sanity: never publish private addresses or well-known services as indicators ----------
# A poisoned or buggy feed could list e.g. a public DNS resolver or a LAN address: anyone who blocks or alerts
# on Red Pill IoCs (firewalls, SIEM) would then break their own network or drown in false alarms.
KNOWN_GOOD_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222",
                  "208.67.220.220", "94.140.14.14", "94.140.15.15", "2606:4700:4700::1111", "2001:4860:4860::8888"}
KNOWN_GOOD_DOMAINS = {"google.com", "microsoft.com", "apple.com", "amazon.com", "cloudflare.com", "github.com",
                      "githubusercontent.com", "windows.com", "windowsupdate.com", "office.com", "live.com",
                      "akamai.net", "facebook.com", "youtube.com", "wikipedia.org", "mozilla.org", "dropbox.com"}

def benign_ioc(i):
    """True for an indicator that must not be published: non-public IP/network, well-known resolver or domain."""
    import ipaddress
    t, v = (i.get("type") or "").split(":")[0].lower(), (i.get("ioc") or "").strip().lower()
    try:
        if t == "ip":
            host = v.rsplit(":", 1)[0] if v.count(":") == 1 else v.strip("[]")
            return host in KNOWN_GOOD_IPS or not ipaddress.ip_address(host).is_global
        if t == "cidr":
            n = ipaddress.ip_network(v, strict=False)
            return not n.is_global or n.prefixlen < (8 if n.version == 4 else 20)
        if t == "domain":
            return v.removeprefix("www.") in KNOWN_GOOD_DOMAINS
        if t == "url":
            u = urllib.parse.urlsplit(v if "://" in v else "http://" + v)
            h = (u.hostname or "").removeprefix("www.")
            try:
                if not ipaddress.ip_address(h).is_global or h in KNOWN_GOOD_IPS:
                    return True
            except ValueError:
                pass
            return h in KNOWN_GOOD_DOMAINS and u.path in ("", "/") and not u.query  # bare site, not a file on it
    except ValueError:
        return False
    return False

def drop_benign_iocs(iocs):
    keep = [i for i in iocs if not benign_ioc(i)]
    if len(keep) < len(iocs):
        print(f"[warn] IoCs: dropped {len(iocs) - len(keep)} private or well-known indicators", file=sys.stderr)
    return keep

def write_blocklist(domains, outdir, generated):
    """api/domains.txt: malicious domains for a DNS filter (EzyOpn, OPNsense, AdGuard Home, Pi-hole...), one "*.domain" per line."""
    names = sorted(d for d in domains if not benign_ioc({"type": "domain", "ioc": d}))
    if not names:
        return 0  # better no file than an empty one: who downloads it keeps the last good copy
    with open(os.path.join(outdir, "api", "domains.txt"), "w", encoding="utf-8") as f:
        f.write(f"# Red Pill: malware domains seen by ThreatFox (abuse.ch) in the last 7 days, confidence 75 or more\n# Generated: {generated}\n# Entries: {len(names)}\n")
        f.write("".join(f"*.{d}\n" for d in names))
    return len(names)

def write_trap_list(iocs, outdir, generated):
    """api/trap.txt: addresses that attacked the honeypot, one per line, for a firewall alias. Tor exits are shared by many people: left out."""
    ips = sorted({i["ioc"] for i in iocs if i.get("source") == "Red Pill trap" and not i.get("tor")})
    if not ips:
        return 0  # better no file than an empty one: who downloads it keeps the last good copy
    with open(os.path.join(outdir, "api", "trap.txt"), "w", encoding="utf-8") as f:
        f.write(f"# Red Pill: addresses that attacked an EzyOpn honeypot in the last 30 days (exploits, password guessing, AI agents)\n"
                f"# One honeypot, one point of view: an address can change hands. Entries expire after 30 days.\n# Generated: {generated}\n# Entries: {len(ips)}\n")
        f.write("".join(ip + "\n" for ip in ips))
    return len(ips)

def csv_cell(x):
    """CSV value that a spreadsheet will not run as a formula."""
    x = "" if x is None else str(x)
    return "'" + x if x[:1] in ("=", "+", "-", "@", "\t", "\r") else x

# ---------- Exports: CSV, STIX 2.1, RSS, JSON API ----------
# STIX 2.1 predefined TLP marking (TLP:WHITE in TLP 1.0 = TLP:CLEAR in TLP 2.0): everything published is CLEAR.
TLP_CLEAR_STIX = {"type": "marking-definition", "spec_version": "2.1", "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
                  "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": "TLP:WHITE", "definition": {"tlp": "white"}}
def write_exports(data, outdir):
    import uuid, csv as _csv, io as _io
    from xml.sax.saxutils import escape as X
    os.makedirs(os.path.join(outdir, "api"), exist_ok=True)
    gen = data["generated"]
    # IoCs CSV
    buf = _io.StringIO(); w = _csv.writer(buf)
    w.writerow(["type", "ioc", "malware", "first_seen", "status", "source", "reference", "confidence", "admiralty", "tlp"])
    for i in data["iocs"]:
        w.writerow([csv_cell(x) for x in (i.get("type"), i.get("ioc"), i.get("malware"), i.get("date") or "", i.get("status"), i.get("source"), i.get("url"),
                    i.get("confidence", ""), i.get("admiralty", ""), "TLP:" + i.get("tlp", "clear").upper())])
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
             "created": gen, "modified": gen, "name": "Red Pill", "identity_class": "system"}, TLP_CLEAR_STIX]
    for i in data["iocs"]:
        pt = pattern(i)
        if not pt:
            continue
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(NS, pt)),
                     "created": gen, "modified": gen, "valid_from": i.get("date") or gen, "pattern_type": "stix",
                     "pattern": pt, "name": f'{i.get("malware") or "malicious"} ({i.get("source")})',
                     "indicator_types": ["malicious-activity"], "created_by_ref": objs[0]["id"],
                     "confidence": i.get("confidence"), "object_marking_refs": [TLP_CLEAR_STIX["id"]],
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
           "groups": data["group_stats"], "takedowns": data["takedowns"], "top-cves": data.get("top_cves", []), "trending": data.get("trending", []), "forecast": data.get("forecast") or {},
           "patch-tuesday": dict(data.get("patch_tuesday") or {}, cves=MSRC_ROWS) if data.get("patch_tuesday") else {},
           "supply-chain": dict(data.get("supply_info") or {}, packages=data.get("supply", []), news=data.get("supplynews", [])),
           "exposure": dict(EXPOSURE) if EXPOSURE else {}}
    for k, v in api.items():
        json.dump({"generated": gen, "count": len(v), "data": v}, open(os.path.join(outdir, "api", k + ".json"), "w"),
                  ensure_ascii=False, separators=(",", ":"))
    json.dump({"generated": gen, "endpoints": {k: f"{base}api/{k}.json" for k in api},
               "exports": {"domain_blocklist": base + "api/domains.txt", "trap_blocklist": base + "api/trap.txt", "iocs_csv": base + "iocs.csv", "iocs_stix": base + "iocs.stix.json", "graph_stix": base + "api/graph.stix.json", "graph": base + "graph.json", "rss": base + "feed.xml",
                           "attack_matrix": base + "attack.json", "misp_feed": base + "misp/manifest.json", "attack_navigator_layer": base + "api/attack/active-groups.json"},
               "license": "Code MIT; data belongs to each source (see about.html)"},
              open(os.path.join(outdir, "api", "index.json"), "w"), indent=1)

# ---------- MISP feed ----------
# A MISP instance can add Red Pill as a feed (Sync Actions > Feeds > Add feed, input "Network",
# source format "MISP Feed", URL .../misp/): manifest.json, one JSON file per event, hashes.csv.
# One event per day for IoCs, ransomware claims and KEV additions; TLP and Admiralty tags from the
# confidence assessment (MISP taxonomies "tlp" and "admiralty-scale").
def _misp_ioc(i):
    t, v = (i.get("type") or "").lower(), (i.get("ioc") or "").strip()
    if not v:
        return None
    if t.startswith("ip:port") or re.fullmatch(r"\d+\.\d+\.\d+\.\d+:\d+", v):
        ip, port = v.rsplit(":", 1)
        return ("ip-dst|port", "Network activity", f"{ip}|{port}")
    if t in ("ip", "ip_address", "cidr") or re.fullmatch(r"\d+\.\d+\.\d+\.\d+(/\d+)?", v):
        return ("ip-dst", "Network activity", v)
    if "url" in t or v.startswith("http"):
        return ("url", "Network activity", v)
    if "domain" in t:
        return ("domain", "Network activity", v.lower())
    if "sha256" in t:
        return ("sha256", "Payload delivery", v.lower())
    if "md5" in t:
        return ("md5", "Payload delivery", v.lower())
    if "sha1" in t and "cert" in t:
        return ("x509-fingerprint-sha1", "Network activity", v.lower())
    if "sha1" in t:
        return ("sha1", "Payload delivery", v.lower())
    return None

def write_misp(data, outdir, days=7):
    import uuid, hashlib
    from collections import defaultdict
    NS = uuid.UUID("2b1d1d27-0c1c-4b3a-9a3e-2f5b6f0e7a11")
    d = os.path.join(outdir, "misp")
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):  # rebuilt every update
        if f.endswith(".json") or f == "hashes.csv":
            os.remove(os.path.join(d, f))
    org = {"name": "Red Pill", "uuid": str(uuid.uuid5(NS, "red-pill-org"))}
    gen_ts = str(int(NOW.timestamp()))
    cutoff = (NOW - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    def ts(x):
        try:
            return str(int(dt.datetime.fromisoformat((x or "").replace("Z", "+00:00")).timestamp()))
        except ValueError:
            return gen_ts
    def tags(it):
        out = [{"name": "tlp:" + it.get("tlp", "clear")}]
        a = it.get("admiralty") or ""
        if len(a) == 2:
            out.append({"name": f'admiralty-scale:source-reliability="{a[0].lower()}"'})
            out.append({"name": f'admiralty-scale:information-credibility="{a[1]}"'})
        if it.get("confidence") is not None:
            out.append({"name": f'redpill:confidence="{it["confidence"]}"'})
        return out
    events = defaultdict(list)  # (kind, day) -> attributes
    for i in data.get("iocs", []):
        m = _misp_ioc(i)
        day = (i.get("date") or data["generated"])[:10]
        if not m or day < cutoff:
            continue
        typ, cat, val = m
        src = ", ".join([i.get("source") or ""] + list(i.get("also") or []))
        trap = i.get("source") == "Red Pill trap"
        if trap and typ == "ip-dst":  # it connected to the honeypot: a source of attacks, not a place malware calls home to
            typ = "ip-src"
        events[("trap" if trap else "iocs", day)].append({"type": typ, "category": cat, "value": val, "to_ids": not i.get("tor"),
            "comment": f'{i.get("malware") or "malicious"} · {src}' + (f' · {i["url"]}' if i.get("url") else ""),
            "timestamp": ts(i.get("date")), "Tag": tags(i)})
    for v in data.get("ransomware", []):
        day = (v.get("date") or "")[:10]
        if not day or day < cutoff:
            continue
        srcs = ", ".join(x["name"] for x in v.get("sources") or [])
        base = {"timestamp": ts(v.get("date")), "to_ids": False, "Tag": tags(v) + [{"name": f'redpill:ransomware-group="{v.get("group") or ""}"'}]}
        cm = f'Claimed by {v.get("group")} · {srcs} · reliability {v.get("confidence")}% (as published; masked names are never guessed)'
        events[("ransomware", day)].append(dict(base, type="target-org", category="Targeting data", value=v.get("victim") or "", comment=cm))
        if v.get("domain") and "." in v["domain"]:
            events[("ransomware", day)].append(dict(base, type="domain", category="Targeting data", value=v["domain"].lower(), comment=cm))
        if v.get("country"):
            events[("ransomware", day)].append(dict(base, type="target-location", category="Targeting data", value=v["country"], comment=cm))
    for k in data.get("kev", []):
        day = (k.get("date") or "")[:10]
        if not day or day < cutoff:
            continue
        events[("kev", day)].append({"type": "vulnerability", "category": "External analysis", "value": k["id"], "to_ids": False,
            "comment": f'{k.get("vendor")} {k.get("product")}: {k.get("title") or ""}' + (" · known ransomware use" if k.get("ransomware") else ""),
            "timestamp": ts(k.get("date")), "Tag": tags(k)})
    INFO = {"iocs": "Red Pill: indicators of compromise", "ransomware": "Red Pill: ransomware leak-site claims", "kev": "Red Pill: known exploited vulnerabilities added",
            "trap": "Red Pill: addresses that attacked an EzyOpn honeypot"}
    manifest, hashes = {}, []
    for (kind, day), attrs in sorted(events.items()):
        eu = str(uuid.uuid5(NS, f"misp-{kind}-{day}"))
        seen, A = set(), []
        for a in attrs:
            key = (a["type"], a["value"])
            if not a["value"] or key in seen:
                continue
            seen.add(key)
            a = dict(a, uuid=str(uuid.uuid5(NS, f"{eu}|{a['type']}|{a['value']}")), distribution="5", disable_correlation=False)
            A.append(a)
            for part in a["value"].split("|"):
                hashes.append(f'{hashlib.md5(part.encode()).hexdigest()},{eu}')
        ev_tags = [{"name": "tlp:clear"}]
        if kind == "trap":  # one sensor, and addresses change hands
            ev_tags += [{"name": 'honeypot-basic:interaction-level="low"'}, {"name": 'honeypot-basic:role="server"'}]
        ev = {"uuid": eu, "info": f"{INFO[kind]} {day}", "date": day, "threat_level_id": {"kev": "1", "trap": "3"}.get(kind, "2"), "analysis": "2",
              "distribution": "3", "published": True, "timestamp": max([a["timestamp"] for a in A] or [gen_ts]), "publish_timestamp": gen_ts,
              "Orgc": org, "Tag": ev_tags, "Attribute": A}
        with open(os.path.join(d, eu + ".json"), "w", encoding="utf-8") as f:
            json.dump({"Event": ev}, f, ensure_ascii=False, separators=(",", ":"))
        manifest[eu] = {k: ev[k] for k in ("info", "date", "threat_level_id", "analysis", "timestamp", "publish_timestamp", "Orgc", "Tag")}
    with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(d, "hashes.csv"), "w") as f:
        f.write("\n".join(hashes) + ("\n" if hashes else ""))
    print(f"[ok] MISP feed: {len(manifest)} events, {len(hashes)} attributes", file=sys.stderr)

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
        if source and not any(x["name"] == source and x["url"] == (url or "") for x in e["sources"]):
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
        for t in data.get("group_tools", {}).get(g, []):  # Ransomware Tool Matrix (tools seen in intrusions, with reports)
            mid = node(t.get("type") or "tool", _slug(t["name"]), t["name"], mitre=t.get("mitre"), mitre_url=t.get("mitre_url"), category=t.get("category"))
            edge(gid(g), "uses", mid, t["source"], t["url"])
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
                    e = edges[(gid(g), "exploits", vid)]
                    if c.get("confidence") is not None:
                        e["confidence"], e["admiralty"] = c["confidence"], c["admiralty"]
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

def write_newspaper(data, blurbs, outdir):
    """site/news.json for the newspaper page: the collected news grouped into stories and sections."""
    import newspaper
    from connectors.feeds import AGENCIES
    try:
        ids = [n["id"] for n in json.load(open(os.path.join(outdir, "graph.json"), encoding="utf-8")).get("nodes", [])]
    except Exception:
        ids = []
    ed = newspaper.build(data, blurbs, graph_ids=ids, agencies=list(AGENCIES) + ["CERT-AGID"], now=NOW)
    json.dump(ed, open(os.path.join(outdir, "news.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    multi = sum(1 for s in ed["stories"] if s["source_count"] > 1)
    print(f"[ok] Newspaper: {ed['articles']} articles from {ed['outlets']} outlets -> {len(ed['stories'])} stories "
          f"({multi} covered by 2+ outlets), {sum(1 for x in blurbs.values() if x)} summaries", file=sys.stderr)

def write_graph(graph, outdir):
    """graph.json for the site, plus api/graph.stix.json: the same graph as a STIX 2.1 bundle."""
    import uuid
    os.makedirs(os.path.join(outdir, "api"), exist_ok=True)
    json.dump(graph, open(os.path.join(outdir, "graph.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    NS = uuid.UUID("2b1d1d27-0c1c-4b3a-9a3e-2f5b6f0e7a11")
    gen = graph["generated"]
    sid = lambda nid: nid.split("--")[0] + "--" + str(uuid.uuid5(NS, nid))
    me = "identity--" + str(uuid.uuid5(NS, "red-pill"))
    objs = [{"type": "identity", "spec_version": "2.1", "id": me, "created": gen, "modified": gen, "name": "Red Pill", "identity_class": "system"}, TLP_CLEAR_STIX]
    tlp = [TLP_CLEAR_STIX["id"]]
    for n in graph["nodes"]:
        o = {"type": n["type"], "spec_version": "2.1", "id": sid(n["id"]), "created": gen, "modified": gen,
             "name": n["name"], "created_by_ref": me, "object_marking_refs": tlp}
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
             "created_by_ref": me, "object_marking_refs": tlp,
             "confidence": e.get("confidence") or (min(100, 40 + 20 * len(e["sources"])) if e["sources"] else None)}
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

# ---------- AI threats: ATLAS tagging, AI-stack vulns, misuse reports (processing of connector data) ----------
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


# ---------- Software supply chain ----------
SC_RE = re.compile(r"supply[- ]chain|malicious (?:npm |pypi |python |ruby |rust |go |nuget |vs ?code |open ?vsx |chrome |firefox |browser |docker )?"
                   r"(?:packages?|librar(?:y|ies)|extensions?|add-?ons?|gems?|crates?|modules?|images?|dependenc(?:y|ies))|typo-?squat|slop-?squat|"
                   r"dependency confusion|starjack|protestware|\bnpm\b|\bpypi\b|rubygems|crates\.io|\bnuget\b|open ?vsx|vs ?code (?:extension|marketplace)|"
                   r"github actions?|\bci/cd\b|build (?:system|pipeline|server)|code[- ]signing|signing (?:key|certificate)|"
                   r"compromised (?:package|maintainer|update|extension|librar|dependenc|developer account|npm|pypi)|"
                   r"trojani[sz]ed (?:update|installer|package|version)|backdoor(?:ed)? (?:package|librar|update|dependenc|release|version)|"
                   r"shai-?hulud|xz utils|docker hub|hugging ?face|malicious (?:ai )?models?|package registr|open[- ]source (?:package|maintainer|ecosystem)", re.I)
SC_ATTACK_RE = re.compile(r"malicious|malware|compromis|backdoor|stealer|worm|hijack|attack|threat|campaign|typosquat|exfiltrat|credential", re.I)
WAVE_STOP = {"arm64", "x64", "amd64", "linux", "musl", "gnu", "win32", "windows", "ia32", "x86_64", "core", "utils", "util", "test", "tests", "plugin", "plugins", "node", "react", "types", "client", "server", "helper",
             "helpers", "tools", "tool", "config", "common", "build", "with", "from", "package", "module", "lib", "libs", "python",
             "sdk", "cli", "api", "app", "web", "dev", "next", "vue", "eslint", "babel", "webpack", "vite", "lite", "pro", "demo"}

def supply_chain(data, pkgs, comp, research, days=30):
    """data.supply (malicious and hijacked packages), data.supplynews (supply-chain news and research), data.supply_info."""
    from collections import Counter, defaultdict
    for p in pkgs:
        n = max(1, len(p.get("origins") or []))
        p["confidence"] = min(95, 65 + 10 * n + (5 if p.get("description") else 0))
        p["admiralty"] = "B" + ("1" if n >= 3 else "2" if n == 2 else "3")
        p["sources_n"], p["source"] = n, "OpenSSF malicious packages (OSV)"
    # waves: the same word in the names of many packages of one ecosystem (a campaign or a worm)
    tok = defaultdict(list)
    for p in pkgs:
        for t in {t for t in re.split(r"[@/_.\-]+", p["name"].lower()) if len(t) >= 4 and not t.isdigit() and t not in WAVE_STOP}:
            tok[(p["ecosystem"], t)].append(p)
    waves = []
    for (eco, t), L in sorted(tok.items(), key=lambda x: -len(x[1])):
        if len(L) < 5 or len(waves) >= 10:
            continue
        names = {x["name"] for x in L}
        if any(names <= set(w["_names"]) for w in waves if w["ecosystem"] == eco):
            continue
        ds = sorted(x["date"] for x in L if x.get("date"))
        waves.append({"ecosystem": eco, "token": t, "count": len(L), "hijacked": sum(x["kind"] == "hijacked" for x in L),
                      "first": ds[0] if ds else None, "last": ds[-1] if ds else None, "examples": sorted(names)[:8], "_names": sorted(names)})
    for w in waves:
        del w["_names"]
    # news and research about supply-chain attacks, linked to the packages they name
    names = {p["name"].lower() for p in pkgs if len(p["name"]) >= 6}
    seen, news = set(), []
    pool = [(i, False) for k in ("news", "intel", "advisories") for i in data.get(k, []) if not (k == "advisories" and i.get("category") == "Vendor")]
    pool += [(i, True) for i in research]
    for i, specialist in pool:
        t = i.get("title") or ""
        if not t or (i.get("url") or t) in seen:
            continue
        if not (SC_RE.search(t) or (specialist and SC_ATTACK_RE.search(t))):
            continue
        seen.add(i.get("url") or t)
        it = dict(i) if specialist else i
        hit = sorted({w for w in re.findall(r"[@\w][\w@./-]*[\w]", t.lower()) if w in names})
        if hit:
            it["packages"] = hit[:6]
        it["specialist"] = specialist
        news.append(it)
    news = sorted(recent(news, days), key=lambda x: x.get("date") or "", reverse=True)[:250]
    # defanged domains and URLs written in the package reports become IoCs
    for p in pkgs:
        for v in p.get("iocs") or []:
            data["iocs"].append({"type": "url" if "://" in v else "domain", "ioc": v, "malware": f'malicious {p["ecosystem"]} package {p["name"]}',
                                 "date": p.get("date"), "status": "", "country": "", "source": "OpenSSF malicious packages (OSV)", "url": p["url"]})
    days7 = [(NOW - dt.timedelta(days=d)).strftime("%Y-%m-%d") for d in range(6, -1, -1)]
    per_day = {d: Counter() for d in days7}
    for p in pkgs:
        d = (p.get("date") or "")[:10]
        if d in per_day:
            per_day[d][p["ecosystem"]] += 1
    info = {"compromised": comp[:25],
            "waves": waves,
            "by_ecosystem": Counter(p["ecosystem"] for p in pkgs).most_common(),
            "by_origin": Counter(o for p in pkgs for o in p.get("origins") or []).most_common(10),
            "by_day": [[d, sum(per_day[d].values()), dict(per_day[d])] for d in days7],
            "hijacked": sum(p["kind"] == "hijacked" for p in pkgs),
            "dependency_confusion": sum(p.get("tactic") == "dependency confusion" for p in pkgs),
            "with_iocs": sum(bool(p.get("iocs")) for p in pkgs),
            "total": len(pkgs), "news": len(news)}
    return pkgs, news, info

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
    poc = {e["cve"] for e in exploits if e.get("cve") and not e.get("detection")}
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
        "iocs": sorted(openattacks_iocs(OA) + offensive_iocs(OFF) + feodo() + threatfox() + urlhaus() + malwarebazaar() + openphish() + phishtank() + sslbl() + c2_intel() + trap() + spamhaus_drop(),
                       key=lambda x: x.get("date") or "", reverse=True),
        "breaches": sorted(hibp()[:40] + [dict(b, name=b["title"], domain="", breach_date="", count=None, data=[])
                                          for b in recent(news(BREACH_NEWS), 30)],
                           key=lambda x: x.get("date") or "", reverse=True),
        "news": sorted(recent(news() + hn_security()), key=lambda x: x.get("date") or "", reverse=True),
        "intel": sorted(recent(news(INTEL), 30) + otx() + [i for i in recent(news({"OpenAI": "https://openai.com/news/rss.xml"}), 60)
                                                           if re.search(r"malicious|threat|disrupt|influence operation|abuse|scam", i["title"], re.I)], key=lambda x: x.get("date") or "", reverse=True),
        "errors": errors,
    }
    # drop-in plugin connectors (scripts/connectors/*.py with output="<list>")
    connectors.load_plugins()
    for run in connectors.core.PLUGINS:
        target = connectors.core.REGISTRY[run.connector]["output"]
        if isinstance(data.get(target), list):
            data[target] = sorted(data[target] + [r for r in run() if isinstance(r, dict)], key=lambda x: x.get("date") or "", reverse=True)
    # feed summaries feed only the newspaper page (news.json): keep them out of data.json and the API
    blurbs = {}
    for v in data.values():
        if isinstance(v, list):
            for it in v:
                if isinstance(it, dict) and "blurb" in it:
                    b = it.pop("blurb")
                    if b and it.get("url"):
                        blurbs.setdefault(it["url"], b)
    from collections import Counter
    data["phish_targets"] = Counter(re.sub(r"^phishing \((.*)\)$", r"\1", i["malware"]) for i in data["iocs"]
                                    if i["source"] == "PhishTank" and i["malware"] != "phishing").most_common(15)
    try:  # techniques, tools and CVEs from public reports: an extra, never blocks the update
        data["group_tools"], rcves, rvm, resolve = group_intel(data, dedup)
    except Exception as e:
        errors.append(f"Group intel: {e}")
        print(f"[error] Group intel: {e}", file=sys.stderr)
        data["group_tools"], rcves, rvm, resolve = {}, {}, [], None
    data["group_cves"] = group_cves(data, epss, rcves, rvm, resolve)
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
    try:  # SANS ISC / DShield: Internet-wide attack context, an extra that never blocks the update
        data["isc"] = isc_context(isc_data(), data, tor)
    except Exception as e:
        errors.append(f"SANS ISC: {e}")
        print(f"[error] SANS ISC: {e}", file=sys.stderr)
        data["isc"] = {}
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
    data["iocs"] = drop_benign_iocs(data["iocs"])
    dedupe_lists(data)
    data["ai_sources"] = ai_sources(data, atlas(), OA, aliases)
    data["watch"] = watch_matches(data["watch_terms"], data)
    global WATCH_RE
    WATCH_RE = re.compile("|".join(r"(?<![\w])" + re.escape(t) + r"(?![\w])" for t in data["watch_terms"]), re.I) if data["watch_terms"] else None
    data["_msrc"] = msrc_release()
    context_features(data, dedup)
    confirm_victims(data)
    profiled = {p["group"] for p in data["mitre"]["profiles"]} | set(data["malpedia"]) | set(data["rl_groups"])
    try:  # 24-hour forecast: an extra, never blocks the update
        data["forecast"] = forecast_24h(data, dedup, profiled)
    except Exception as e:
        errors.append(f"Forecast: {e}")
        print(f"[error] Forecast: {e}", file=sys.stderr)
        data["forecast"] = None
    try:  # Patch Tuesday: an extra, never blocks the update
        data["patch_tuesday"] = patch_tuesday(data, data["_msrc"], dict(MSRC_META)) if data["_msrc"] else None
    except Exception as e:
        errors.append(f"Patch Tuesday: {e}")
        print(f"[error] Patch Tuesday: {e}", file=sys.stderr)
        data["patch_tuesday"] = None
    try:  # Internet exposure (Shadowserver + cross-checks): an extra, never blocks the update
        raw = exposure_raw(exposure_focus(data), EXPOSURE_COUNTRIES, describe=cve_summary)
        data["exposure"] = exposure(data, raw, scanner_posts())
    except Exception as e:
        errors.append(f"Exposure: {e}")
        print(f"[error] Exposure: {e}", file=sys.stderr)
        data["exposure"] = None
    try:  # software supply chain: an extra, never blocks the update
        data["supply"], data["supplynews"], data["supply_info"] = supply_chain(data, malicious_packages(), compromised_packages(), research_feeds())
        data["iocs"] = drop_benign_iocs(data["iocs"])
    except Exception as e:
        errors.append(f"Supply chain: {e}")
        print(f"[error] Supply chain: {e}", file=sys.stderr)
        data["supply"], data["supplynews"], data["supply_info"] = [], [], {}
    del data["_msrc"]
    gcount = Counter(v.get("group") for v in dedup)
    for v in data["ransomware"]:
        v["confidence"], v["confidence_why"] = confidence(v, profiled, gcount)
    fl = Counter("green" if v["confidence"] >= 75 else "yellow" if v["confidence"] >= 50 else "red" for v in data["ransomware"])
    print(f"[ok] Reliability flags: {dict(fl)}", file=sys.stderr)
    clean_links(data); clean_links(dedup)  # only http(s) links reach the site, the exports and the alerts
    assess(data)
    send_alerts(data["watch"])
    try:  # ATT&CK matrix data and Navigator layers: an extra, never blocks the update
        write_attack(data, dedup, os.path.dirname(outpath) or ".")
    except Exception as e:
        errors.append(f"ATT&CK matrix: {e}")
        print(f"[error] ATT&CK matrix: {e}", file=sys.stderr)
    data["mitre"].pop("catalog", None)
    write_exports(data, os.path.dirname(outpath) or ".")
    try:  # domain blocklist: an extra, never blocks the update
        print(f'[ok] Domain blocklist: {write_blocklist(threatfox_domains(), os.path.dirname(outpath) or ".", data["generated"])}', file=sys.stderr)
    except Exception as e:
        errors.append(f"Domain blocklist: {e}")
        print(f"[error] Domain blocklist: {e}", file=sys.stderr)
    try:  # honeypot blocklist: an extra, never blocks the update
        print(f'[ok] Trap blocklist: {write_trap_list(data["iocs"], os.path.dirname(outpath) or ".", data["generated"])}', file=sys.stderr)
    except Exception as e:
        errors.append(f"Trap blocklist: {e}")
        print(f"[error] Trap blocklist: {e}", file=sys.stderr)
    try:  # MISP feed: an extra, never blocks the update
        write_misp(data, os.path.dirname(outpath) or ".")
    except Exception as e:
        errors.append(f"MISP export: {e}")
        print(f"[error] MISP export: {e}", file=sys.stderr)
    # knowledge graph over the 30-day history (victims older than the dashboard window get the same checks)
    try:
        older = [v for v in dedup if "confidence" not in v]
        confirm_victims(dict(data, ransomware=older))
        for v in older:
            v["confidence"], v["confidence_why"] = confidence(v, profiled, gcount)
        write_graph(build_graph(data, [v for v in dedup if victim_tlp(v) == "clear"]), os.path.dirname(outpath) or ".")
    except Exception as e:  # the graph is an extra: never block the dashboard update
        errors.append(f"Knowledge graph: {e}")
        print(f"[error] Knowledge graph: {e}", file=sys.stderr)
    # enrichment sources that run inside this file, then the status of every connector (Sources page)
    failed = {e.split(":")[0].strip() for e in errors}
    rec = connectors.core.record
    rec("MITRE ATT&CK", "enrichment", "https://attack.mitre.org", "MITRE ATT&CK" not in failed, len(data["mitre"]["profiles"]))
    rec("Malpedia", "enrichment", "https://malpedia.caad.fkie.fraunhofer.de", "Malpedia" not in failed, len(data["malpedia"]))
    rec("RansomLook group profiles", "enrichment", "https://www.ransomlook.io", bool(data["rl_groups"]) or not active_groups, len(data["rl_groups"]))
    try:
        connectors.core.write_status(os.path.dirname(outpath) or ".", data["generated"])
    except Exception as e:
        print(f"[error] Connector status: {e}", file=sys.stderr)
    try:  # Red Pill Daily (news.html): an extra, never blocks the update
        write_newspaper(data, blurbs, os.path.dirname(outpath) or ".")
    except Exception as e:
        errors.append(f"Newspaper: {e}")
        print(f"[error] Newspaper: {e}", file=sys.stderr)
    data["errors"] = sorted({e.split(":")[0].strip() for e in errors})  # names only; details stay in the log
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Wrote {outpath}: " + ", ".join(f"{k}={len(v)}" for k, v in data.items() if isinstance(v, list)), file=sys.stderr)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "site/data.json")
