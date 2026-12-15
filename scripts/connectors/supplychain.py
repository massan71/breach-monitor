"""Software supply chain: malicious and hijacked open-source packages, compromised legitimate
packages, and supply-chain research.

- OpenSSF Malicious Packages, read from the OSV.dev data bucket (MAL-* records, Apache 2.0): every
  ecosystem's modified_id.csv is read from the top (newest first) until it reaches records older
  than the window, then each new or changed MAL record is fetched once and kept in
  data/supply_cache.json (on the data branch), so an hourly run only downloads what changed.
- GitHub reviewed advisories with CWE-506 (Embedded Malicious Code): legitimate packages and
  GitHub Actions whose real releases were compromised (the built-in workflow token, no extra key).
- Research feeds of teams that specialise in package security (Socket, Aikido, StepSecurity,
  ReversingLabs, SafeDep, JFrog, Checkmarx, Snyk, OpenSSF).
No API keys. Python standard library only.
"""
import json, os, re, sys, datetime as dt, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from .core import get, iso, source, NOW
from .feeds import fetch_feed
from .vulns import gh_headers

OSV = "https://osv-vulnerabilities.storage.googleapis.com/"
CACHE = "data/supply_cache.json"
# OSV ecosystems that carry MAL-* records (OpenSSF malicious-packages)
ECOSYSTEMS = ["npm", "PyPI", "crates.io", "Go", "RubyGems", "NuGet", "Maven", "Packagist", "VSCode"]
WINDOW_DAYS = 7
KEEP_DAYS = 30
MAX_FETCH = int(os.environ.get("REDPILL_MAX_PACKAGES", "1500") or 1500)
CHUNK = 262_144
MAX_CSV = 4 * CHUNK

# Who reported each record (malicious-packages-origins[].source)
ORIGINS = {"ghsa-malware": "GitHub", "ossf-package-analysis": "OpenSSF Package Analysis", "amazon-inspector": "Amazon Inspector",
           "socket": "Socket", "checkmarx": "Checkmarx", "kam193": "kam193 (CERT Polska)", "safedep": "SafeDep",
           "phylum": "Phylum", "snyk": "Snyk", "datadog": "Datadog", "aikido": "Aikido", "jfrog": "JFrog",
           "reversinglabs": "ReversingLabs", "stepsecurity": "StepSecurity", "vexi": "Vexi", "protet": "Protet"}

STANDARD = re.compile(r"^Any computer that has this package installed", re.I)

def _load_cache(path=CACHE):
    try:
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}

def _save_cache(cache, path=CACHE):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, separators=(",", ":"))
    except OSError as e:
        print(f"[warn] supply cache not saved: {e}", file=sys.stderr)

def recent_ids(eco, cutoff):
    """(modified, id) of MAL records modified after cutoff, newest first, reading the CSV in chunks."""
    out, buf, start = [], b"", 0
    while start < MAX_CSV:
        part = get(OSV + urllib.parse.quote(eco) + "/modified_id.csv", timeout=60,
                   headers={"Range": f"bytes={start}-{start + CHUNK - 1}"})
        buf += part
        lines = buf.split(b"\n")
        complete = len(part) < CHUNK  # last chunk (or a server that ignored Range)
        if not complete:
            buf, lines = lines[-1], lines[:-1]
        oldest = None
        for ln in lines:
            p = ln.decode("utf-8", "replace").strip().split(",")
            if len(p) != 2:
                continue
            oldest = p[0]
            if p[0] < cutoff:
                return out
            vid = p[1].rsplit("/", 1)[-1]
            if vid.startswith("MAL-"):
                out.append((p[0], vid))
        if complete or oldest is None:
            break
        start += CHUNK
    return out

DEFANGED = re.compile(r"\b(?:hxxps?://)?[a-z0-9][a-z0-9.-]*\[\.\][a-z0-9.\[\]-]+(?:/[^\s`'\"<>)]*)?", re.I)

def _iocs(text):
    """Defanged domains and URLs written in the report (e.g. evil[.]top, hxxps://x[.]com/a)."""
    out = []
    for m in DEFANGED.findall(text or ""):
        v = m.rstrip(".,;:")
        val = v.replace("[.]", ".").replace("hxxp", "http")
        host = urllib.parse.urlsplit(val if "://" in val else "http://" + val).hostname or ""
        if "." in host and not host.endswith((".js", ".json", ".py", ".sh", ".exe", ".dll", ".zip", ".md")) and val not in out:
            out.append(val)
    return out[:20]

def _desc(details):
    """The report text: the free part before the per-source block, else the first non-standard source note."""
    details = details or ""
    head, _, rest = details.partition("\n---\n")
    parts = [head.strip()] + [re.sub(r"^## Source:.*\n", "", s).strip() for s in re.split(r"\n(?=## Source:)", rest)]
    for p in parts:
        p = re.sub(r"_-= Per source details.*?=-_", "", p).strip()
        if p and not STANDARD.match(p):
            return re.sub(r"\s+", " ", p)
    return ""

def _major(v):
    m = re.match(r"\D*(\d+)", v or "")
    return int(m.group(1)) if m else 0

def parse_record(d, eco):
    """One MAL record → the fields shown on the dashboard."""
    aff = (d.get("affected") or [{}])[0]
    pkg = aff.get("package") or {}
    versions = [str(v) for v in aff.get("versions") or []]
    ranges = aff.get("ranges") or []
    all_versions = any(e.get("introduced") == "0" for r in ranges for e in r.get("events") or [])
    origins = []
    for o in (d.get("database_specific") or {}).get("malicious-packages-origins") or []:
        n = ORIGINS.get(o.get("source"), o.get("source") or "")
        if n and n not in origins:
            origins.append(n)
    desc = _desc(d.get("details"))
    refs = [r.get("url") for r in d.get("references") or [] if r.get("url")]
    report = next((u for r, u in ((r.get("type"), r.get("url")) for r in d.get("references") or []) if r == "REPORT" and u), "")
    # Kind: a package whose malicious versions are listed one by one, with no "every version" range,
    # is a legitimate project whose releases were hijacked (stolen token, compromised maintainer, worm).
    kind = "hijacked" if versions and not all_versions else "malicious"
    tactic = ""
    if versions and max(_major(v) for v in versions) >= 90:
        tactic = "dependency confusion"
    elif re.search(r"postinstall|preinstall|install script|setup\.py", desc, re.I):
        tactic = "install script"
    return {"id": d.get("id"), "ecosystem": pkg.get("ecosystem") or eco, "name": pkg.get("name") or "",
            "versions": versions[:12], "n_versions": len(versions), "all_versions": all_versions, "kind": kind,
            "tactic": tactic, "date": iso(d.get("published")), "modified": iso(d.get("modified")),
            "withdrawn": bool(d.get("withdrawn")), "summary": d.get("summary") or "", "description": desc[:600],
            "origins": origins, "aliases": [a for a in d.get("aliases") or [] if isinstance(a, str)][:4],
            "report": report, "iocs": _iocs(d.get("details")),
            "url": f"https://osv.dev/vulnerability/{d.get('id')}", "refs": refs[:6]}

@source("OpenSSF malicious packages (OSV)", kind="iocs", url="https://github.com/ossf/malicious-packages", reliability="B",
        license="Apache 2.0 (OpenSSF), OSV data CC BY 4.0")
def malicious_packages(cache_path=CACHE):
    cache = _load_cache(cache_path)
    cutoff = (NOW - dt.timedelta(days=WINDOW_DAYS + 1)).isoformat().replace("+00:00", "Z")
    todo, failed = [], []
    for eco in ECOSYSTEMS:
        try:
            for mod, vid in recent_ids(eco, cutoff):
                c = cache.get(vid)
                if not c or c.get("m") != mod:
                    todo.append((mod, eco, vid))
        except Exception as e:
            failed.append(f"{eco}: {e}")
    todo.sort(reverse=True)
    def fetch(t):
        mod, eco, vid = t
        try:
            return mod, vid, parse_record(json.loads(get(OSV + urllib.parse.quote(eco) + "/" + vid + ".json", timeout=30)), eco)
        except Exception:
            return mod, vid, None
    with ThreadPoolExecutor(8) as ex:
        for mod, vid, rec in ex.map(fetch, todo[:MAX_FETCH]):
            if rec:
                cache[vid] = {"m": mod, "r": rec}
    if len(todo) > MAX_FETCH:
        print(f"[info] malicious packages: {len(todo) - MAX_FETCH} records left for the next run", file=sys.stderr)
    keep = (NOW - dt.timedelta(days=KEEP_DAYS)).isoformat().replace("+00:00", "Z")
    cache = {k: v for k, v in cache.items() if (v.get("r", {}).get("date") or v.get("m") or "") >= keep}
    _save_cache(cache, cache_path)
    if failed and len(failed) == len(ECOSYSTEMS):
        raise RuntimeError("; ".join(failed)[:300])
    win = (NOW - dt.timedelta(days=WINDOW_DAYS)).isoformat().replace("+00:00", "Z")
    out = [v["r"] for v in cache.values() if (v["r"].get("date") or "") >= win and not v["r"].get("withdrawn")]
    return sorted(out, key=lambda x: x.get("date") or "", reverse=True)

@source("GitHub compromised packages (CWE-506)", kind="advisories", url="https://github.com/advisories?query=cwe%3A506", reliability="A")
def compromised_packages():
    """Reviewed GitHub advisories with CWE-506: real releases of legitimate packages or Actions that shipped malicious code."""
    rows = json.loads(get("https://api.github.com/advisories?type=reviewed&cwes=506&per_page=50&sort=published&direction=desc",
                          headers=gh_headers()))
    out = []
    for a in rows:
        vulns = a.get("vulnerabilities") or []
        pk = [{"ecosystem": (v.get("package") or {}).get("ecosystem") or "", "name": (v.get("package") or {}).get("name") or "",
               "versions": v.get("vulnerable_version_range") or "", "fixed": v.get("first_patched_version") or ""} for v in vulns]
        out.append({"id": a.get("ghsa_id"), "cve": a.get("cve_id") or "", "title": a.get("summary") or "",
                    "description": re.sub(r"\s+", " ", a.get("description") or "")[:700], "packages": pk[:10],
                    "severity": (a.get("severity") or "").upper(), "date": iso(a.get("published_at")),
                    "url": a.get("html_url") or "", "source": "GitHub Advisories",
                    "refs": [r for r in a.get("references") or [] if isinstance(r, str)][:6]})
    return out

# Research teams that specialise in package and CI/CD security (all checked 2026-12-14)
FEEDS = {
    "Socket": "https://socket.dev/api/blog/feed.atom",
    "Aikido": "https://www.aikido.dev/blog/rss.xml",
    "StepSecurity": "https://www.stepsecurity.io/blog/rss.xml",
    "ReversingLabs": "https://www.reversinglabs.com/blog/rss.xml",
    "SafeDep": "https://safedep.io/rss.xml",
    "JFrog": "https://jfrog.com/blog/feed/",
    "Checkmarx": "https://checkmarx.com/feed/",
    "Snyk": "https://snyk.io/blog/feed/",
    "OpenSSF": "https://openssf.org/feed/",
}

def research_feeds():
    out = []
    for name, url in FEEDS.items():
        out += source(name, kind="intel", url=url, reliability="B")(lambda n=name, u=url: fetch_feed(n, u))()
    return out
