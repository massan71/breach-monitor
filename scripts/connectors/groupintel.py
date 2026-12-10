"""Ransomware group intelligence from public, sourced collections and the reports they cite.

- Ransomware Tool Matrix and Ransomware Vulnerability Matrix (BushidoUK, CC BY 4.0): which tools and
  which CVEs each ransomware group used, each row backed by public reports (CISA #StopRansomware,
  The DFIR Report, vendor research).
- Public threat reports: the reports those collections cite for a group, plus the vendor research and
  agency advisories already read by the feeds, are fetched once (cached on the data branch) and the
  MITRE ATT&CK technique IDs and CVE IDs printed in them are extracted. Nothing is inferred: a technique
  or CVE is linked to a group only when a report about that group prints it, and the report is kept as
  the source of the link.
Python standard library only.
"""
import html, io, json, os, re, sys, time, zipfile, datetime as dt, urllib.parse
from .core import source, get, errors, NOW, CVE_RE

RTM = "https://github.com/BushidoUK/Ransomware-Tool-Matrix"
RVM = "https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix"
TID_RE = re.compile(r"(?<![\w.])T1\d{3}(?:\.\d{3})?(?![\w])")
LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
URL_RE = re.compile(r"https?://[^\s|)<>\]]+")

def _repo_files(repo):
    """{path: text} of the .md/.csv files of a GitHub repository (default branch zip)."""
    name = repo.rstrip("/").split("/")[-1]
    raw = get(f"https://codeload.github.com/{repo.split('github.com/')[1]}/zip/refs/heads/main", timeout=90, max_bytes=100_000_000)
    out = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for i in z.infolist():
            n = i.filename
            if n.endswith((".md", ".csv")) and i.file_size <= 20_000_000:  # skip oversized (zip bomb) entries
                out[n.split("/", 1)[1] if "/" in n else n] = z.read(n).decode("utf-8", "replace")
    if not out:
        raise ValueError(f"{name}: empty archive")
    return out

def _blob(repo, path):
    return f"{repo}/blob/main/{urllib.parse.quote(path)}"

def _tables(text):
    """Markdown tables as lists of rows (lists of cells); separator rows skipped, header row kept first."""
    tables, cur = [], None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            cur = None
            continue
        if re.match(r"^\|\s*:?-{2,}", line):
            continue
        if cur is None:
            cur = []
            tables.append(cur)
        cur.append([c.strip() for c in line.strip("|").split("|")])
    return tables

def _rows(text):
    return [r for t in _tables(text) for r in t]

def _split_groups(cell):
    return [g.strip() for g in re.split(r",(?![^(]*\))", cell or "") if g.strip()]

def _date(s):
    s = re.sub(r"\bNay\b", "May", (s or "").strip())
    for fmt in ("%d %B %Y", "%d %b %Y", "%B %Y"):
        try:
            return dt.datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            pass
    return None

@source("Ransomware Tool Matrix", kind="enrichment", url=RTM, license="CC BY 4.0", reliability="B")
def tool_matrix():
    """Rows: {"kind": "tool", tool, category, groups, url} and {"kind": "report", group, url, title, date, via}."""
    files = _repo_files(RTM)
    out = []
    for path, text in files.items():
        if path.startswith("Tools/") and path.endswith(".md") and "MostUsed" not in path:
            cat = re.search(r"^##\s+(.+)$", text, re.M)
            for cells in _rows(text):
                if len(cells) >= 2 and cells[0] and cells[0].lower() != "tool name":
                    out.append({"kind": "tool", "tool": re.sub(r"\s+", " ", cells[0]), "category": (cat.group(1).strip() if cat else path[6:-3]),
                                "groups": _split_groups(cells[1]), "url": _blob(RTM, path)})
        elif path.startswith("ThreatIntel/"):
            for cells in _rows(text):
                if len(cells) >= 3 and _date(cells[0]):
                    for g in _split_groups(cells[1]):
                        for title, url in (LINK_RE.findall(cells[2]) or [(None, u) for u in URL_RE.findall(cells[2])]):
                            out.append({"kind": "report", "group": g, "url": url, "title": title, "date": _date(cells[0]), "via": _blob(RTM, path)})
        elif path.startswith("GroupProfiles/") and path.endswith(".md"):
            head = re.search(r"^#\s+(.+?)(?:'s|’s)?\s+Tools", text, re.M)
            g = head.group(1).strip() if head else path[14:-3].replace("_", " ")
            for tab in _tables(text):
                head = [c.lower() for c in tab[0]]
                if "date published" in head:  # the reports behind the group's tools
                    for cells in tab[1:]:
                        if len(cells) >= 2 and _date(cells[0]):
                            for url in URL_RE.findall(cells[1]):
                                out.append({"kind": "report", "group": g, "url": url, "date": _date(cells[0]), "via": _blob(RTM, path)})
                elif len(tab[0]) > 2:  # one column per tool category
                    for cells in tab[1:]:
                        for c, val in zip(tab[0], cells):
                            if val and c:
                                out.append({"kind": "tool", "tool": re.sub(r"\s+", " ", val), "category": c, "groups": [g], "url": _blob(RTM, path)})
    return out

@source("Ransomware Vulnerability Matrix", kind="enrichment", url=RVM, license="CC BY 4.0", reliability="B")
def vuln_matrix():
    """Rows: {product, cves, groups, sources: [{name, url}], url}. Sources are aligned with groups when the counts match."""
    files = _repo_files(RVM)
    out, seen = [], set()
    for path, text in sorted(files.items()):
        if not (path.startswith("Vulnerabilities/") or path.startswith("GroupProfiles/")) or not path.endswith(".md"):
            continue
        for cells in _rows(text):
            if len(cells) < 4 or not CVE_RE.search(cells[1]):
                continue
            cves = sorted({c.upper() for c in CVE_RE.findall(cells[1])})
            groups = _split_groups(cells[2])
            srcs = [{"name": n.strip(), "url": u} for n, u in LINK_RE.findall(cells[3])]
            key = (tuple(cves), tuple(groups), tuple(s["url"] for s in srcs))
            if key in seen:
                continue
            seen.add(key)
            out.append({"product": cells[0], "cves": cves, "groups": groups, "sources": srcs, "url": _blob(RVM, path)})
    return out

# ---------- reports: technique and CVE IDs printed in public reports ----------
CACHE = "data/report_cache.json"
FRESH_DAYS, RETRY_DAYS, KEEP_DAYS = 45, 3, 120

def _text(raw):
    s = raw.decode("utf-8", "replace")
    title = re.search(r"<title[^>]*>(.*?)</title>", s, re.I | re.S)
    s = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return html.unescape(re.sub(r"\s+", " ", title.group(1)).strip())[:200] if title else "", html.unescape(s)

def _load_cache():
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}

@source("Public threat reports", kind="enrichment", url="https://github.com/massan71/breach-monitor#readme", reliability="B")
def read_reports(urls, max_new=int(os.environ.get("REDPILL_MAX_REPORTS", "45"))):
    """{url: {title, ttps, cves}} for the given report URLs. Each page is fetched at most once every
    FRESH_DAYS days (cache on the data branch); at most max_new pages are fetched per run."""
    cache = _load_cache()
    now = NOW.isoformat()[:19]
    age = lambda e: (NOW - dt.datetime.fromisoformat(e["t"]).replace(tzinfo=dt.timezone.utc)).days
    todo = [u for u in urls if u not in cache or age(cache[u]) >= (FRESH_DAYS if cache[u].get("ok") else RETRY_DAYS)]
    fetched = 0
    for u in todo[:max_new]:
        if re.search(r"\.pdf($|\?)|/download\b", u, re.I):
            cache[u] = {"t": now, "ok": False, "why": "pdf"}
            continue
        try:
            title, text = _text(get(u, timeout=25, headers={"Accept": "text/html,application/xhtml+xml"}, max_bytes=6_000_000, public_only=True))
            cache[u] = {"t": now, "ok": True, "title": title, "ttps": sorted(set(TID_RE.findall(text))),
                        "cves": sorted({c.upper() for c in CVE_RE.findall(text)})}
            fetched += 1
        except Exception as e:
            cache[u] = {"t": now, "ok": False, "why": type(e).__name__}
        time.sleep(0.4)
    for u, e in cache.items():
        if u in urls:
            e["used"] = now
    cutoff = (NOW - dt.timedelta(days=KEEP_DAYS)).isoformat()[:19]
    cache = {u: e for u, e in cache.items() if (e.get("used") or e["t"]) >= cutoff}
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(cache, f, separators=(",", ":"))
    print(f"[ok] Reports: {len(urls)} wanted, {min(len(todo), max_new)} requested now ({fetched} read), {max(0, len(todo) - max_new)} left for later runs", file=sys.stderr)
    return {u: cache[u] for u in urls if cache.get(u, {}).get("ok")}
