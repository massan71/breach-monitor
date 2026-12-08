"""Data breaches and certificate transparency."""
import json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.parse
import xml.etree.ElementTree as ET
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

# ---------- Certificates (crt.sh) ----------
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
        out += source(f"crt.sh {dom}", kind="certificates", url="https://crt.sh")(run)()
        time.sleep(2)
    return sorted(out, key=lambda x: x["date"], reverse=True)[:500]

# ---------- Data breach (Have I Been Pwned) ----------
@source("Have I Been Pwned", kind="breaches", url="https://haveibeenpwned.com", reliability="A")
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
