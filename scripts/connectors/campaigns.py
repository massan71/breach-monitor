"""Exploitation campaigns: public articles and vendor reports about a vulnerability being exploited at scale
(for example a named flaw such as "NemesIIS", CVE-2026-142748 in IIS), read once and cached.

From each page Red Pill keeps only facts printed in it: the CVE IDs, ATT&CK technique IDs, the nickname the
article gives the flaw ("dubbed X", "X (CVE-...)"), the kinds of payload or activity it reports (cryptominer,
infostealer, DDoS botnet, web shell, ransomware...) and defanged indicators (hashes, IPs and domains written as
1.2.3[.]4 or evil[.]com, which is how reports mark indicators). Nothing is guessed.

Pages come from the news, research and advisory feeds Red Pill already reads. Cache: data/campaign_cache.json on
the data branch, one fetch per page per day, at most REDPILL_MAX_CAMPAIGN_PAGES new pages per run."""
import html, json, os, re, sys, time, datetime as dt
from .core import source, get, NOW, CVE_RE
from .exposure import exposure_counts

TID_RE = re.compile(r"(?<![\w.])T1\d{3}(?:\.\d{3})?(?![\w])")
CACHE = "data/campaign_cache.json"
FRESH_DAYS, RETRY_DAYS, KEEP_DAYS = 1, 1, 60  # re-read daily: exploitation reports get updated (new payloads, IoCs)

# What attackers do with the access. Patterns are matched on article titles and on page text.
ACTIVITY = {
    "Ransomware": r"\bransomware\b",
    "Cryptomining": r"\bcrypto-?(?:currency )?min(?:er|ers|ing)\b|\bcoin-?miner|\bxmrig\b|\bmonero miner",
    "Infostealer": r"\binfo-?stealers?\b|\bstealer malware\b|\bpassword stealer",
    "DDoS botnet": r"\bddos\b|\bbotnets?\b|\bmirai\b|\bnetwork flood",
    "Web shell": r"\bweb ?shells?\b|\bgodzilla\b|\bchina chopper\b",
    "Backdoor / RAT": r"\bbackdoors?\b|\bremote access trojans?\b|\bRATs?\b|\bimplants?\b",
    "Post-exploitation framework": r"\bcobalt strike\b|\bsliver\b|\bbrute ratel\b|\bmythic\b|\bhavoc c2\b|\bmetasploit\b",
    "Credential theft": r"\bcredential (?:theft|harvesting|dumping)\b|\bmachine ?keys?\b|\blsass\b|\bsteal(?:s|ing)? (?:credentials|passwords|tokens|session cookies)",
    "Security tool killer": r"\bedr[- ]?killers?\b|\b(?:disable|kill)s? (?:edr|antivirus|security (?:tools|products))\b|\bbyovd\b|\bvulnerable drivers?\b",
    "Wiper": r"\bwipers?\b|\bdata[- ]destroying\b",
    "Data theft / extortion": r"\bdata (?:theft|exfiltration)\b|\bexfiltrat\w+\b|\bextortion\b",
    "Initial access broker": r"\binitial access brokers?\b|\bIABs?\b|\bsell(?:s|ing)? access\b",
    "Espionage (state-linked)": r"\bespionage\b|\bstate-(?:sponsored|backed|linked)\b|\bnation-state\b|\bAPT ?\d+\b",
    "Mass scanning": r"\bmass[- ](?:scanning|exploit\w*)\b|\bscanning for vulnerable\b|\bspray(?:ing)? exploits?\b",
}
ACTIVITY_RE = {k: re.compile(v, re.I) for k, v in ACTIVITY.items()}

# A nickname given to a flaw: "dubbed NemesIIS", "nicknamed 'iis2bleed'", "NemesIIS (CVE-2026-142748)"
NICK_WORD = r"[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)?"
NICK_RES = [
    re.compile(r"\b(?:dubbed|nicknamed|codenamed|code-named|branded|known as|called)\s+[\"'“‘]?(" + NICK_WORD + r")[\"'”’]?", re.I),
    re.compile(r"[\"“‘](" + NICK_WORD + r")[\"”’]\s*\(?\s*CVE-\d{4}-\d{4,7}"),
    re.compile(r"\b(" + NICK_WORD + r")\s*\(\s*CVE-\d{4}-\d{4,7}\s*\)"),
]
# words that a "nickname" pattern can catch but that are not names of a flaw
NOT_NICK = {w.lower() for w in """the a an root admin user system kernel driver service web cloud this that it vulnerability vulnerabilities flaw flaws bug bugs exploit exploits critical high
    zero-day zeroday attack attacks patch update issue issues remote code execution rce cve microsoft windows linux apple google
    cisco fortinet ivanti citrix vmware oracle sap adobe atlassian juniper palo alto sonicwall f5 netscaler fortios fortigate
    exchange sharepoint iis apache nginx wordpress php java chrome firefox edge android ios macos server servers bypass injection
    overflow deserialization traversal authentication auth sql xss csrf ssrf lfi rfi poc github kev cisa nvd mitre and or of in
    on for with by to from new unpatched actively exploited malware ransomware backdoor botnet researchers hackers threat actors""".split()}

TITLE_NICK = re.compile(r"^\s*[\"“‘]?([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)?)[\"”’]?\s*[:–—-]\s")
CVE1 = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

COINED = re.compile(r"[a-z][A-Z]|[A-Za-z]\d|\d[A-Za-z]")
# advisory and bulletin IDs (AL26-030, ICSA-26-345-01, MS26-001, CB26-08...) are not nicknames
ADVISORY_ID = re.compile(r"^[A-Za-z]{1,6}-?\d{2,4}(?:-\d{1,4})+$|^[A-Za-z]{2,6}\d{2,}$")

def _ok_nick(n):
    return (4 <= len(n) <= 30 and n.lower() not in NOT_NICK and not n.isdigit() and not CVE1.fullmatch(n)
            and not ADVISORY_ID.match(n))

def nicknames(text, title=False):
    """[(nickname, CVE or None)] that a text gives to a vulnerability. A nickname written right before a CVE ID
    is bound to that CVE; "dubbed X" is not bound (the caller binds it only when the page is about one CVE).
    title=True also reads "X: ..." at the start of a headline that names a CVE, when X looks like a coined name
    (inner capitals or digits, e.g. NemesIIS, CitrixBleed, Log4Shell)."""
    out = []
    t = text or ""
    for m in NICK_RES[0].finditer(t):
        n = m.group(1).strip("-_")
        # "known as"/"called" also precede plain words ("known as root"): there, only a coined name counts
        weak = re.match(r"(?:known as|called)", m.group(0), re.I)
        if _ok_nick(n) and (not weak or COINED.search(n)):
            out.append((n, None))
    for rx in NICK_RES[1:]:
        for m in rx.finditer(t):
            n = m.group(1).strip("-_")
            c = CVE1.search(t, m.end(1))
            if _ok_nick(n) and c:
                out.append((n, c.group(0).upper()))
    if title:
        m = TITLE_NICK.match(t)
        cs = {c.upper() for c in CVE1.findall(t)}
        if m and len(cs) == 1 and _ok_nick(m.group(1)) and COINED.search(m.group(1)):
            out.append((m.group(1), cs.pop()))
    return out

def activities(text):
    return sorted(k for k, rx in ACTIVITY_RE.items() if rx.search(text or ""))

# Defanged indicators only: reports write indicators as 1.2.3[.]4, evil[.]com or hxxp://, so a defanged value is an
# indicator the author meant to share, not an example hostname. Hashes are unambiguous.
DEF_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3})(?![\d.])")
DEF_DOM = re.compile(r"\b((?:[a-z0-9-]+(?:\[\.\]|\(\.\)|\.))*[a-z0-9-]+(?:\[\.\]|\(\.\))[a-z]{2,24})\b", re.I)
SHA256 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.I)

def _refang(s):
    return re.sub(r"\[\.\]|\(\.\)", ".", s).lower()

def indicators(text, cap=60):
    """[(type, value)] of defanged IPs and domains and of SHA-256 hashes printed in a text."""
    out, seen = [], set()
    for m in DEF_IP.finditer(text):
        raw = m.group(1)
        if "[" not in raw and "(" not in raw:
            continue
        v = _refang(raw)
        if all(0 <= int(p) <= 255 for p in v.split(".")):
            out.append(("ip", v))
    for m in DEF_DOM.finditer(text):
        v = _refang(m.group(1))
        if not re.fullmatch(r"[\d.]+", v):
            out.append(("domain", v))
    for m in SHA256.finditer(text):
        out.append(("sha256", m.group(0).lower()))
    res = []
    for t, v in out:
        if (t, v) not in seen:
            seen.add((t, v)); res.append([t, v])
    return res[:cap]

def _text(raw):
    s = raw.decode("utf-8", "replace")
    title = re.search(r"<title[^>]*>(.*?)</title>", s, re.I | re.S)
    s = re.sub(r"(?is)<(script|style|noscript|svg|nav|footer|header|aside|form)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return (html.unescape(re.sub(r"\s+", " ", title.group(1)).strip())[:200] if title else ""), html.unescape(re.sub(r"\s+", " ", s))

def parse_page(raw):
    title, text = _text(raw)
    return {"title": title, "ttps": sorted(set(TID_RE.findall(text))), "cves": sorted({c.upper() for c in CVE_RE.findall(text)})[:60],
            "nicks": sorted({f"{n}|{c or ''}" for n, c in nicknames(title, True) + nicknames(text)})[:12], "kinds": activities(text), "iocs": indicators(text),
            "exposure": exposure_counts(text)[:8]}  # "N vulnerable instances" figures, cross-checked on the Exposure page

def _load_cache():
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}

@source("Exploitation campaign reports", kind="enrichment", url="https://github.com/massan71/breach-monitor#readme", reliability="B")
def read_campaign_pages(urls, max_new=int(os.environ.get("REDPILL_MAX_CAMPAIGN_PAGES", "30")), fetch=None):
    """{url: {title, ttps, cves, nicks, kinds, iocs}} for the given article URLs (cached; capped per run)."""
    fetch = fetch or (lambda u: get(u, timeout=25, headers={"Accept": "text/html,application/xhtml+xml"}, max_bytes=6_000_000, public_only=True))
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
            cache[u] = dict(parse_page(fetch(u)), t=now, ok=True)
            fetched += 1
        except Exception as e:
            cache[u] = {"t": now, "ok": False, "why": type(e).__name__}
        time.sleep(0.3)
    for u, e in cache.items():
        if u in urls:
            e["used"] = now
    cutoff = (NOW - dt.timedelta(days=KEEP_DAYS)).isoformat()[:19]
    cache = {u: e for u, e in cache.items() if (e.get("used") or e["t"]) >= cutoff}
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(cache, f, separators=(",", ":"))
    print(f"[ok] Campaign pages: {len(urls)} wanted, {min(len(todo), max_new)} requested now ({fetched} read), "
          f"{max(0, len(todo) - max_new)} left for later runs", file=sys.stderr)
    return {u: cache[u] for u in urls if cache.get(u, {}).get("ok")}
