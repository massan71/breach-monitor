"""Ransomware leak-site aggregators (public APIs only: no dark web scraping)."""
import json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.parse
import xml.etree.ElementTree as ET
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

# ---------- Ransomware ----------
@source("ransomware.live", kind="ransomware", url="https://www.ransomware.live")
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

@source("Ransomfeed", kind="ransomware", url="https://ransomfeed.it", license="CC BY 4.0")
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

@source("RansomLook", kind="ransomware", url="https://www.ransomlook.io")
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

@source("eCrime.ch", kind="ransomware", url="https://ecrime.ch", key_env="ECRIME_API_KEY")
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
