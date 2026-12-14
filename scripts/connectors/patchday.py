"""Microsoft Patch Tuesday from the official MSRC CVRF API, plus the patch-day calendar of other vendors.

Microsoft: https://api.msrc.microsoft.com/cvrf/v3.0/ (public, no key). Every monthly release ("2026-Dec") lists each
CVE with its product family, severity, impact, CVSS, KB articles, revision history and Microsoft's own exploitability
flags ("Publicly Disclosed:Yes;Exploited:Yes;Latest Software Release:Exploitation Detected"). Red Pill keeps only
CVEs whose CNA is Microsoft (the same document also lists Azure Linux, Chromium and other third-party CVEs).

Out-of-band: a CVE whose first revision comes after the Patch Tuesday date, or whose FAQ tells customers to install
an out-of-band update, is flagged as an emergency fix. A CVE that Microsoft flags as exploited in a revision made
after the release ("reliable evidence of observed attacks") carries the date of that revision.

The document is large (thousands of CVEs), so the parsed rows are cached in data/msrc_cache.json (data branch) and the
document is read again only when its CurrentReleaseDate changes. Python standard library only."""
import html, json, os, re, datetime as dt
from .core import get, get_json, source, NOW

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
CACHE = "data/msrc_cache.json"
MONTHLY = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")  # "2026-Dec"; "Dec-2026" is the early release (Edge, cloud)
SEV = {"Critical": 4, "Important": 3, "Moderate": 2, "Low": 1}
LIKELY = ("Exploitation Detected", "Exploitation More Likely", "Exploitation Less Likely", "Exploitation Unlikely")
TAGS = re.compile(r"<[^>]+>")
OOB_RE = re.compile(r"out-of-band|out of band", re.I)
EXPLOITED_REV = re.compile(r"evidence of (?:observed )?(?:attacks|exploitation)|exploited:\s*yes|updated? (?:the )?exploitability", re.I)

# Product groups for the "by product" view. First match wins; families come from the CVRF "product family" note.
PRODUCT_GROUPS = [
    ("Exchange", r"exchange"),
    ("SharePoint", r"sharepoint"),
    ("Web stack (IIS, .NET, ASP.NET)", r"internet information services|\biis\b|\.net|asp\.net|http\.sys"),
    ("Identity and cloud (Entra, Azure, AD)", r"entra|azure|active directory|kerberos|\bldap\b|intune|autopilot|defender for|power (?:bi|apps|automate)|dynamics|copilot|microsoft 365"),
    ("SQL Server", r"sql server"),
    ("Office", r"office|excel|\bword\b|outlook|powerpoint|visio|\baccess\b|onenote|\bproject\b|publisher|teams|skype"),
    ("Hyper-V and virtualization", r"hyper-v|virtual machine|virtualization|container|subsystem for linux"),
    ("Remote access (RDP, RRAS, VPN)", r"remote desktop|\brdp\b|routing and remote|rras|\bvpn\b|remote access"),
    ("Developer tools", r"visual studio|vs code|github|powershell|\bgit\b|nuget|python|typescript"),
    ("Browser (Edge)", r"\bedge\b|chromium"),
    ("Windows", r"windows|win32|kernel|desktop window|ntfs|smb|dns|dhcp|tcp/ip|bitlocker|print spooler|graphics|lsass|cng|netlogon|\bole\b|mshtml"),
]
PRODUCT_RES = [(g, re.compile(p, re.I)) for g, p in PRODUCT_GROUPS]

def product_group(family):
    for g, r in PRODUCT_RES:
        if r.search(family or ""):
            return g
    return "Other Microsoft products"

def _text(v):
    return re.sub(r"\s+", " ", html.unescape(TAGS.sub(" ", v or ""))).strip()

def _d(s):
    """'2026-12-08T08:00:00' -> aware datetime (UTC), or None for empty / placeholder dates (0001, 1601, 1753)."""
    if not s or str(s)[:4] in ("0001", "1601", "1753"):
        return None
    try:
        d = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)

def _z(d):
    return d.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z") if d else None

def latest_release(updates, now=None):
    """The newest monthly security update (e.g. 2026-Dec) already released."""
    now = now or NOW
    rel = [u for u in updates if MONTHLY.match(u.get("ID") or "") and _d(u.get("InitialReleaseDate")) and _d(u["InitialReleaseDate"]) <= now]
    return max(rel, key=lambda u: _d(u["InitialReleaseDate"])) if rel else None

def parse_cvrf(doc):
    """Rows (one per Microsoft CVE) and release metadata from a CVRF v3 JSON document."""
    tr = doc.get("DocumentTracking") or {}
    rel_id = ((tr.get("Identification") or {}).get("ID") or {}).get("Value") or ""
    release = _d(tr.get("InitialReleaseDate"))
    pt_day = release.date() if release else None
    rows = []
    for v in doc.get("Vulnerability") or []:
        notes = v.get("Notes") or []
        nt = lambda t: [n for n in notes if n.get("Type") == t]
        cna = next((n.get("Value") or n.get("Title") for n in nt(8)), "")
        if cna != "Microsoft":
            continue  # third-party CVEs shipped in Microsoft products (Linux, Chromium...) have their own sources
        cve = (v.get("CVE") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        family = next((n.get("Value") or n.get("Title") for n in nt(7)), "") or ""
        sev, impact, flags = 0, {}, ""
        for t in v.get("Threats") or []:
            val = ((t.get("Description") or {}).get("Value") or "").strip()
            if not val:
                continue
            if t.get("Type") == 3:
                sev = max(sev, SEV.get(val, 0))
            elif t.get("Type") == 0:
                impact[val] = impact.get(val, 0) + 1
            elif t.get("Type") == 1 and not flags:
                flags = val
        fl = {k.strip(): x.strip() for k, x in (p.split(":", 1) for p in flags.split(";") if ":" in p)}
        likely = next((x for x in LIKELY if x in fl.get("Latest Software Release", "")), "")
        cv = max(v.get("CVSSScoreSets") or [{}], key=lambda c: c.get("BaseScore") or 0)
        vec = cv.get("Vector") or ""
        kbs = []
        for r in v.get("Remediations") or []:
            kb = ((r.get("Description") or {}).get("Value") or "").strip()
            if r.get("Type") == 2 and kb.isdigit() and kb not in kbs:
                kbs.append(kb)
        revs = sorted(((_d(r.get("Date")), _text((r.get("Description") or {}).get("Value"))) for r in v.get("RevisionHistory") or []),
                      key=lambda x: x[0] or dt.datetime.min.replace(tzinfo=dt.timezone.utc))
        revs = [r for r in revs if r[0]]
        first = revs[0][0] if revs else release
        last = revs[-1][0] if revs else release
        faq = " ".join(_text(n.get("Value")) for n in nt(4))
        oob = bool(pt_day and first and first.date() > pt_day) or bool(OOB_RE.search(faq))
        exploited = fl.get("Exploited", "").lower() == "yes"
        flagged = next((r[0] for r in revs if pt_day and r[0].date() >= pt_day and EXPLOITED_REV.search(r[1])), None)
        rows.append({
            "cve": cve, "title": (v.get("Title") or {}).get("Value") or "", "family": family, "group": product_group(family),
            "severity": next((k for k, n in SEV.items() if n == sev), ""), "impact": max(impact, key=impact.get) if impact else "",
            "cvss": cv.get("BaseScore"), "vector": vec,
            "network": "AV:N" in vec, "no_auth": "PR:N" in vec, "no_ui": "UI:N" in vec,
            "exploited": exploited, "disclosed": fl.get("Publicly Disclosed", "").lower() == "yes",
            "likelihood": likely.replace("Exploitation ", ""), "kbs": kbs[:4],
            "published": _z(first), "revised": _z(last), "revisions": len(revs),
            "oob": oob, "exploited_flagged": _z(flagged) if exploited and flagged else None,
            "description": next((_text(n.get("Value")) for n in nt(2)), "")[:300],
            "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
        })
    meta = {"id": rel_id, "title": (doc.get("DocumentTitle") or {}).get("Value") or rel_id,
            "release": _z(release), "current": _z(_d(tr.get("CurrentReleaseDate"))),
            "url": f"https://msrc.microsoft.com/update-guide/releaseNote/{rel_id}"}
    return rows, meta

MSRC_META = {}

def _load_cache():
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}

@source("Microsoft MSRC (CVRF API)", kind="advisories", url="https://msrc.microsoft.com/update-guide", reliability="A")
def msrc_release():
    """Rows of the latest monthly release; MSRC_META gets its id, dates and link."""
    ups = get_json(f"{API}/updates").get("value") or []
    u = latest_release(ups)
    if not u:
        raise ValueError("no monthly release in the MSRC updates list")
    cache = _load_cache()
    if cache.get("id") == u["ID"] and cache.get("current") == u.get("CurrentReleaseDate") and cache.get("rows"):
        rows, meta = cache["rows"], cache["meta"]
    else:
        doc = json.loads(get(f"{API}/cvrf/{u['ID']}", headers={"Accept": "application/json"}, timeout=180))
        rows, meta = parse_cvrf(doc)
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump({"id": u["ID"], "current": u.get("CurrentReleaseDate"), "meta": meta, "rows": rows}, f, separators=(",", ":"))
    MSRC_META.clear(); MSRC_META.update(meta)
    return rows

# ---------- Patch-day calendar of other vendors ----------
def nth_weekday(year, month, weekday, n):
    """n-th weekday (0=Monday) of a month, as a date."""
    d = dt.date(year, month, 1)
    d += dt.timedelta(days=(weekday - d.weekday()) % 7)
    return d + dt.timedelta(weeks=n - 1)

def schedule_dates(rule, today):
    """Latest and next release dates of a vendor rule around `today` (a date)."""
    ds, y, m = [], today.year, today.month - 4  # start 4 months back: Oracle's update is quarterly
    if m <= 0:
        y, m = y - 1, m + 12
    for _ in range(18):
        if rule == "second-tuesday":
            ds.append(nth_weekday(y, m, 1, 2))
        elif rule == "first-monday":
            ds.append(nth_weekday(y, m, 0, 1))
        elif rule == "oracle-cpu" and m in (1, 4, 7, 10):
            ds.append(nth_weekday(y, m, 1, 3))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    past = [d for d in ds if d <= today]
    fut = [d for d in ds if d > today]
    return (past[-1] if past else None), (fut[0] if fut else None)

# Vendors with a fixed security-release day. "feeds": advisory connectors (feeds.py) whose items are counted for the
# latest release.
PATCH_DAYS = [
    {"vendor": "Microsoft", "rule": "second-tuesday", "label": "Patch Tuesday (2nd Tuesday)", "url": "https://msrc.microsoft.com/update-guide", "feeds": []},
    {"vendor": "Adobe", "rule": "second-tuesday", "label": "2nd Tuesday", "url": "https://helpx.adobe.com/security.html", "feeds": ["Adobe"]},
    {"vendor": "SAP", "rule": "second-tuesday", "label": "Security Patch Day (2nd Tuesday)", "url": "https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html", "feeds": ["SAP"]},
    {"vendor": "Siemens", "rule": "second-tuesday", "label": "ICS Patch Tuesday (2nd Tuesday)", "url": "https://cert-portal.siemens.com/productcert/", "feeds": ["Siemens ProductCERT"]},
    {"vendor": "Schneider Electric", "rule": "second-tuesday", "label": "ICS Patch Tuesday (2nd Tuesday)", "url": "https://www.se.com/ww/en/work/support/cybersecurity/security-notifications.jsp", "feeds": ["Schneider Electric"]},
    {"vendor": "Fortinet", "rule": "second-tuesday", "label": "Monthly PSIRT (2nd Tuesday)", "url": "https://www.fortiguard.com/psirt", "feeds": ["Fortinet PSIRT"]},
    {"vendor": "Ivanti", "rule": "second-tuesday", "label": "2nd Tuesday", "url": "https://www.ivanti.com/blog/topics/security-advisory", "feeds": ["Ivanti"]},
    {"vendor": "Android (Google)", "rule": "first-monday", "label": "Security Bulletin (1st Monday)", "url": "https://source.android.com/docs/security/bulletin", "feeds": ["Android (Google)"]},
    {"vendor": "Oracle", "rule": "oracle-cpu", "label": "Critical Patch Update (quarterly, 3rd Tuesday)", "url": "https://www.oracle.com/security-alerts/", "feeds": ["Oracle"]},
]
