"""Red Pill Daily: the news Red Pill already collects, laid out as a newspaper (site/news.html).

Input: the data dict built by fetch.py (news, breach news, threat research, agency advisories) and the
short summaries the RSS/Atom feeds publish next to each headline. No new source, no API key.

What it does:
- groups the articles that tell the same story (same CVE, or headline words that are rare in the
  pool and shared), so a story covered by five outlets shows once with "also covered by";
- ranks stories by independent coverage, freshness and what Red Pill knows (CISA KEV, groups with
  victims, the "Trending now" exploited flaws, the watchlist);
- puts each story in a section (breaches & ransomware, vulnerabilities, threats, law & policy, AI,
  Italy, agency alerts) and picks the front page.
Python standard library only. Headlines and summaries stay the publishers' own words, each linked
to the original article; nothing is rewritten or guessed.
"""
import math, re, datetime as dt
from collections import Counter, defaultdict

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
STOP = set("""
a an the and or but of to in on at by for from with without into over under after before about as is are was were be
been being it its this that these those their them they he she his her you your we our new now how why what when who
which will can could may might says said say more most than then also just still amid via vs per off out up down not no
all any some many much one two three four five first last next week weeks day days year years month report reports
reported warns warn update updates latest here there get gets got make makes made use uses used using
il lo la le gli i un una uno di da del della dei delle dello degli nel nella nei nelle sul sulla per con tra fra che
come cosa sono essere non più al alla alle agli ai dal dalla anche nuovo nuova nuovi nuove
""".split())
# words that say what a story is about but not which story it is: they never join two stories alone
GENERIC = set("""
security cyber cybersecurity attack attacks attacker attackers hacker hackers hack hacked hacking flaw flaws bug bugs
vulnerability vulnerabilities exploit exploits exploited exploitation critical patch patches patched fix fixes fixed
data breach breaches ransomware malware threat threats campaign campaigns actor actors researchers research users
user customers customer million billion company companies firm firms government agency agencies windows microsoft
google apple linux cloud ai zero-day 0-day remote code execution rce warns servers server systems system
active actively official critical emergency urgent issue issues release releases released hit hits target targets
targeting targeted deliver delivers push pushes allow allows allowing grant full access root auth bypass authentication
unauthenticated mass global international major massive large huge thousands hundreds dozens exposed exposes expose
spread spreading discloses disclosed disclose confirms confirmed confirm alert alerts warning risk risks impact impacts
impacted affect affects affected network networks device devices software app apps tool tools platform service services
online internet email emails account accounts password passwords people employees state states federal national
us u.s. uk eu europe european china chinese russia russian iran iranian north korea korean
""".split())

SECTIONS = [  # key, English title, Italian title
    ("breaches", "Breaches & ransomware", "Violazioni e ransomware"),
    ("vulns", "Vulnerabilities & patches", "Vulnerabilità e patch"),
    ("threats", "Threats & campaigns", "Minacce e campagne"),
    ("law", "Law, policy & takedowns", "Leggi, politica e takedown"),
    ("ai", "AI & security", "AI e sicurezza"),
    ("italy", "Italy", "Italia"),
    ("agencies", "Agency alerts", "Allerte delle agenzie"),
    ("industry", "Industry & opinion", "Settore e opinioni"),
]
RX = {
    "law": re.compile(r"\b(arrest\w*|charg(ed|es)|indict\w*|sentenc\w*|extradit\w*|plead\w*|guilty|police|europol|interpol|fbi|doj|"
                      r"justice department|court|lawsuit|sued|fine[ds]?|regulat\w*|legislat\w*|law|bill|gdpr|nis2|dora|"
                      r"cyber resilience act|sanction\w*|takedown|taken down|take[s]? down|seiz\w*|dismantl\w*|disrupt\w*|"
                      r"operation [A-Z]\w+|ban[s]?|banned|order[s]?|executive order|parliament|congress|senate|minist\w*)\b", re.I),
    "breaches": re.compile(r"\b(ransomware|extortion|data breach\w*|breach\w*|leak\w*|stolen|exfiltrat\w*|hacked|"
                           r"cyberattack\w*|cyber attack\w*|incident\w*|compromis\w*|exposed|exposes|violazion\w*|attacco)\b", re.I),
    "vulns": re.compile(r"\b(CVE-\d{4}-\d+|vulnerabilit\w*|zero[- ]day|0[- ]day|patch\w*|flaw\w*|bug[s]?|exploit\w*|rce|"
                        r"remote code|auth(entication)? bypass|security update\w*|advisory|hardening|unpatched|vulnerabilità|"
                        r"fix\w*|update[sd]?|end[- ]of[- ](support|life)|eol)\b", re.I),
    "threats": re.compile(r"\b(apt\d*|state[- ]sponsored|state[- ]backed|espionage|spy\w*|campaign\w*|malware|botnet\w*|backdoor\w*|"
                          r"trojan\w*|stealer\w*|infostealer\w*|loader\w*|rat|phish\w*|wiper\w*|rootkit\w*|bootkit\w*|"
                          r"supply[- ]chain|hijack\w*|poison\w*|implant\w*|c2|lure\w*|threat actor\w*|hackers?|linked)\b", re.I),
    "ai": re.compile(r"\b(ai|a\.i\.|llm\w*|gpt\w*|chatgpt|openai|anthropic|claude|gemini|copilot|deepfake\w*|agentic|"
                     r"ai agent\w*|machine learning|intelligenza artificiale|ia)\b", re.I),
    "italy": re.compile(r"\b(itali\w*|ital[yi]|roma|milano|acn|csirt italia|agid|garante|polizia postale)\b", re.I),
}
ITALIAN_SOURCES = {"Cybersecurity360", "CSIRT Italia (ACN)", "CERT-AGID", "Red Hot Cyber", "Garante Privacy"}
OUTLET_RANK = {  # who leads a story when several outlets cover it (lower first); others follow
    "The Record": 1, "BleepingComputer": 1, "SecurityWeek": 2, "The Hacker News": 2, "Krebs on Security": 1,
    "Dark Reading": 3, "DataBreaches.net": 3, "Cybersecurity360": 3, "SANS ISC": 2, "Schneier on Security": 3,
    "Hacker News": 9,
}
PROMO = re.compile(r"\b(webinar|sponsored|partner content|whitepaper|ebook|register now|podcast|stormcast|"
                   r"squid blogging|speaking engagements|deal[s]? of|% off|black friday|buyer'?s guide)\b", re.I)

def _dt(s):
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None

def _stem(w):
    if len(w) > 5 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 4 and w.endswith("es") and not w.endswith("ses"):
        return w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    return w

GENERIC = GENERIC | {_stem(w) for w in GENERIC}

def tokens(title):
    """Content words of a headline (stemmed), CVE IDs and numbers of 3+ digits."""
    t = re.sub(r"(\d)[,.](\d{3})\b", r"\1\2", (title or "").replace("’", "'"))
    out = {c.upper() for c in CVE_RE.findall(t)}
    for w in re.findall(r"[A-Za-zÀ-ÿ0-9][A-Za-zÀ-ÿ0-9.\-']*", CVE_RE.sub(" ", t)):
        w = w.lower().strip(".'-").replace("'s", "")
        if w.isdigit():
            if len(w) >= 3:
                out.add(w)
            continue
        if len(w) >= 3 and w not in STOP:
            out.add(_stem(w))
    return out

class _UF:
    def __init__(s, n): s.p = list(range(n))
    def f(s, a):
        while s.p[a] != a:
            s.p[a] = s.p[s.p[a]]; a = s.p[a]
        return a
    def u(s, a, b): s.p[s.f(a)] = s.f(b)

def cluster(items, hours=96, keys=()):
    """Groups articles that tell the same story. Two articles join when they are at most `hours` apart and
    - share a CVE ID or a known nickname of an exploited flaw (`keys`, e.g. from "Trending now"), or
    - share headline words whose weight (inverse document frequency, generic words left out) covers at least
      45% of the shorter headline and include a word rarer than the usual vocabulary, or
    - are at most 48 hours apart and share 2+ words, one of them a rare name (a word in very few headlines,
      such as a gang, company or malware name).
    Articles from the same publisher never join each other directly (a series is not independent coverage)."""
    keys = {k.lower() for k in keys if len(k) >= 4}
    toks = [tokens(i["title"]) | {k for k in keys if k in i["title"].lower()} for i in items]
    df = Counter(w for t in toks for w in t)
    n = max(len(items), 1)
    idf = {w: math.log((n + 1) / (c + 0.5)) for w, c in df.items()}
    when = [_dt(i.get("date")) for i in items]
    uf = _UF(len(items))
    weight = lambda ws: sum(idf[w] for w in ws if w not in GENERIC)
    rare_cut = math.log((n + 1) / (max(3, n * 0.02) + 0.5))   # word in at most ~2% of headlines
    name_df = max(4, n * 0.015)                                # a "rare name": in at most ~1.5% of headlines
    for a in range(len(items)):
        for b in range(a + 1, len(items)):
            if items[a]["source"] == items[b]["source"]:
                continue
            if when[a] and when[b] and abs((when[a] - when[b]).total_seconds()) > hours * 3600:
                continue
            shared = toks[a] & toks[b]
            if not shared:
                continue
            if any(w.startswith("CVE-") or w in keys for w in shared):
                uf.u(a, b); continue
            close = not (when[a] and when[b]) or abs((when[a] - when[b]).total_seconds()) <= 48 * 3600
            named = [w for w in shared if w not in GENERIC and not w.isdigit()]
            near = not (when[a] and when[b]) or abs((when[a] - when[b]).total_seconds()) <= 12 * 3600
            if (close and len(named) >= 2 or near and len(shared) >= 2) and any(w.isalpha() and df[w] <= name_df for w in named):
                uf.u(a, b); continue
            sw = weight(shared)
            lo = min(weight(toks[a]), weight(toks[b])) or 1
            content = [w for w in shared if w not in GENERIC]
            if len(content) >= 2 and sw / lo >= 0.45 and any(idf[w] >= rare_cut for w in content):
                uf.u(a, b)
    groups = defaultdict(list)
    for i in range(len(items)):
        groups[uf.f(i)].append(i)
    return [[items[i] for i in g] for g in groups.values()]

def _section(story):
    lead = story["items"][0]
    if lead["_kind"] == "advisories":
        return "agencies"
    text = " ".join(i["title"] + " " + (i.get("summary") or "")[:200] for i in story["items"][:3])
    head = " ".join(i["title"] for i in story["items"][:3])
    if any(i["source"] in ITALIAN_SOURCES for i in story["items"]) or RX["italy"].search(head):
        return "italy"
    hits = {k: len(RX[k].findall(head)) * 3 + len(RX[k].findall(text)) for k in ("law", "breaches", "vulns", "threats", "ai")}
    if RX["law"].search(head):
        return "law"
    if story.get("trending") or any(t.get("kev") for t in story.get("tags", [])):
        return "vulns"   # a flaw exploited in the wild, whatever else the headline says
    best = max(hits, key=lambda k: (hits[k], -["breaches", "vulns", "threats", "ai", "law"].index(k)))
    return best if hits[best] else "industry"

def build(data, summaries=None, graph_ids=(), agencies=(), now=None, days=7):
    """Returns the newspaper edition (dict) written to site/news.json."""
    now = now or dt.datetime.now(dt.timezone.utc)
    summaries = summaries or {}
    cutoff = now - dt.timedelta(days=days)
    pool, seen = [], set()
    def add(kind, it):
        u, t = it.get("url") or "", (it.get("title") or "").strip()
        d = _dt(it.get("date"))
        if not t or not u.startswith("http") or not d or d < cutoff or d > now + dt.timedelta(hours=2):
            return
        key = u.split("#")[0].rstrip("/").lower()
        if key in seen or PROMO.search(t):
            return
        seen.add(key)
        pool.append({"title": re.sub(r"\s+", " ", t), "url": u, "date": it["date"], "source": it.get("source") or "",
                     "summary": summaries.get(u) or it.get("blurb") or "", "_kind": kind,
                     "points": it.get("points")})
    for it in data.get("news", []):
        add("news", it)
    for it in data.get("breaches", []):
        if it.get("source") != "Have I Been Pwned" and not it.get("count"):
            add("news", it)
    for it in data.get("intel", []):
        if it.get("source") not in ("AlienVault OTX",):
            add("intel", it)
    agencies = set(agencies)
    for it in data.get("advisories", []):
        if it.get("source") in agencies:
            add("advisories", it)
    for it in data.get("phishing", []):
        if it.get("source") == "CERT-AGID":
            add("advisories", it)

    kev = {k["id"]: k for k in data.get("kev", []) if k.get("id")}
    trending = {}
    for x in data.get("trending") or []:
        for nm in [x["cve"]] + list(x.get("nicknames") or []):
            trending[nm.lower()] = x
    groups = {g for g, s in (data.get("group_stats") or {}).items() if s.get("d30")}
    group_rx = re.compile(r"(?<![\w-])(" + "|".join(re.escape(g) for g in sorted(groups, key=len, reverse=True) if len(g) >= 4) + r")(?![\w-])", re.I) if groups else None
    watch = [w for w in data.get("watch_terms") or [] if len(w) >= 3]
    watch_rx = re.compile(r"(?<![\w])(" + "|".join(re.escape(w) for w in watch) + r")(?![\w])", re.I) if watch else None
    graph_ids = set(graph_ids)

    stories = []
    for items in cluster(pool, keys=[k for k in trending if not k.startswith("cve-")]):
        # the headline is the latest development, from a news outlet when there is one
        items.sort(key=lambda i: (i["source"] == "Hacker News", OUTLET_RANK.get(i["source"], 5) > 3, not i.get("summary"),
                                  "".join(chr(0x10FFFF - ord(c)) for c in i["date"])))
        lead = items[0]
        sources = []
        for i in items:
            if i["source"] not in sources:
                sources.append(i["source"])
        text = " ".join(i["title"] + " " + (i.get("summary") or "") for i in items)
        cves = sorted({c.upper() for c in CVE_RE.findall(text)})
        tags = []
        for c in cves[:6]:
            k = kev.get(c)
            tags.append({"type": "cve", "name": c, "kev": bool(k), "ransomware": bool(k and k.get("ransomware")),
                         "page": f"entity.html?cve={c}" if "vulnerability--" + c in graph_ids else ""})
        if group_rx:
            for g in sorted({m.group(1) for m in group_rx.finditer(text)}, key=str.lower)[:4]:
                real = next((x for x in groups if x.lower() == g.lower()), g)
                tags.append({"type": "group", "name": real, "victims30": data["group_stats"][real]["d30"],
                             "page": f"entity.html?group={real}"})
        trend = None
        low = text.lower()
        for nm, x in trending.items():
            if re.search(r"(?<![\w-])" + re.escape(nm) + r"(?![\w-])", low):
                trend = {"cve": x["cve"], "nickname": (x.get("nicknames") or [""])[0], "rank": x.get("rank")}
                break
        watched = sorted({m.group(1) for m in watch_rx.finditer(text)}, key=str.lower) if watch_rx else []
        newest = max(_dt(i["date"]) for i in items)
        first = min(_dt(i["date"]) for i in items)
        age_h = max((now - newest).total_seconds() / 3600, 0)
        indep = len([s for s in sources if s != "Hacker News"]) + (0.5 if "Hacker News" in sources else 0)
        score = (1 + 1.6 * (indep - 1)) * math.exp(-age_h / 30)
        score *= 1 + 0.5 * bool(trend) + 0.3 * any(t.get("kev") for t in tags) + 0.25 * any(t["type"] == "group" for t in tags) + 0.3 * bool(watched)
        if lead["_kind"] == "advisories":
            score *= 0.6
        if lead["source"] == "Hacker News" and (lead.get("points") or 0) >= 300:
            score *= 1.3
        st = {"title": lead["title"], "url": lead["url"], "source": lead["source"], "date": lead["date"],
              "summary": lead.get("summary") or next((i["summary"] for i in items if i.get("summary")), ""),
              "first": first.isoformat().replace("+00:00", "Z"), "updated": newest.isoformat().replace("+00:00", "Z"),
              "kind": lead["_kind"], "points": lead.get("points"), "sources": sources, "source_count": len(sources),
              "also": [{"title": i["title"], "url": i["url"], "source": i["source"], "date": i["date"]} for i in items[1:8]],
              "tags": tags, "trending": trend, "watch": watched, "score": round(score, 4),
              "items": items}
        st["section"] = _section(st)
        stories.append(st)
    for s in stories:
        del s["items"]
    stories.sort(key=lambda s: (-s["score"], s["updated"]), reverse=False)
    # front page: the lead (highest score), then the next 8 stories, at most three per section
    front, per = [], Counter()
    for s in stories:
        if len(front) >= 9:
            break
        if s["kind"] == "advisories" or (front and per[s["section"]] >= 3):
            continue
        front.append(s); per[s["section"]] += 1
    for i, s in enumerate(stories):
        s["id"] = i
    edition_day = now.date().isoformat()
    by_sec = Counter(s["section"] for s in stories)
    newest = max((s["updated"] for s in stories), default=None)
    return {
        "generated": data.get("generated") or now.isoformat().replace("+00:00", "Z"),
        "edition": edition_day, "days": days,
        "sections": [{"key": k, "title": en, "title_it": it, "count": by_sec.get(k, 0)} for k, en, it in SECTIONS],
        "front": [s["id"] for s in front],
        "stories": stories,
        "articles": len(pool), "outlets": len({i["source"] for i in pool}), "newest": newest,
        "numbers": numbers(data, now),
    }

def numbers(data, now):
    """The "by the numbers" box: figures the dashboard already computes, never new estimates."""
    day = (now - dt.timedelta(hours=24)).isoformat()[:19]
    week = (now - dt.timedelta(days=7)).isoformat()[:19]
    out = {"victims24": sum(1 for v in data.get("ransomware", []) if (v.get("date") or "")[:19] >= day),
           "groups7": len({v.get("group") for v in data.get("ransomware", []) if (v.get("date") or "")[:19] >= week and v.get("group")}),
           "kev7": sum(1 for k in data.get("kev", []) if (k.get("date") or "")[:19] >= week)}
    isc = data.get("isc") or {}
    if isc.get("infocon"):
        out["infocon"] = isc["infocon"]
    f = ((data.get("forecast") or {}).get("ransomware") or {})
    if f.get("lo80") is not None and f.get("hi80") is not None:
        out["forecast"] = {"lo": f["lo80"], "hi": f["hi80"], "mean": f.get("mean"), "reliability": f.get("reliability")}
    tr = (data.get("trending") or [])[:1]
    if tr:
        out["trending"] = {"cve": tr[0]["cve"], "nickname": (tr[0].get("nicknames") or [""])[0], "sources": tr[0].get("source_count")}
    return out
