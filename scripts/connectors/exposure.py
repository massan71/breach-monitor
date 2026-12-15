"""Internet exposure: how many systems on the Internet are vulnerable to each CVE, where they are, and how
many sources attack it, cross-checked with what scanning organisations and articles report.

1. The Shadowserver Foundation public dashboard (https://dashboard.shadowserver.org), "General statistics"
   (daily scans for vulnerable devices, tagged by CVE) and "Attack statistics: Vulnerabilities" (honeypots: IPs
   that tried to exploit a CVE). Red Pill reads the same JSON the dashboard's own pages load (?json=1), with no
   key and no login: aggregate counts of unique IP addresses per CVE and per country, never an IP address.
   The dashboard is published "to the wider community" for situational awareness; Red Pill shows the figures
   with attribution and a link to the matching dashboard view, for free and non-commercial use.
   Politeness: the data changes once a day, so it is cached for the UTC day in data/exposure_cache.json (on the
   data branch): about 8 requests a day plus 2 per CVE whose country map is shown (at most MAX_MAPS a day),
   one request per second, and any refusal (HTTP 401/403/429) stops every dashboard call for the day.
2. Public posts of Internet-scanning organisations on Bluesky (public AppView API, no key): Shadowserver,
   ONYPHE, GreyNoise, Censys. Only posts that name a CVE and a count of exposed, vulnerable or compromised
   systems are kept, as "reported" figures with a link to the post.
3. exposure_counts(text) finds the same kind of figure in article text; campaigns.py stores it for the pages
   it reads, so counts measured by others (Censys, Shodan, watchTowr...) quoted in articles are cross-checked too.

Python standard library only.
"""
import json, re, sys, time, datetime as dt, urllib.error, urllib.parse
from .core import get, source, NOW, UA, CVE_RE

DASH = "https://dashboard.shadowserver.org"
CACHE = "data/exposure_cache.json"
PAUSE = 1.0
MAX_MAPS = 16          # CVEs per day with a country map (2 requests each)
KEEP_DAYS = 60
RETRY_HOURS = 6     # after a failed day fetch
# Scan sources whose tags carry CVE IDs (IPv4; the IPv6 twins add little and double the work).
SCAN_SOURCES = ("http_vulnerable", "exchange", "isakmp_vulnerable", "ssh", "rdp", "smtp_vulnerable", "ics")
BSKY = "https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed"
SCANNERS = {"shadowserver.bsky.social": "Shadowserver", "onyphe.io": "ONYPHE", "greynoise.io": "GreyNoise",
            "censys.bsky.social": "Censys"}
_UA = f"{UA} exposure-stats (aggregate counts only, cached daily)"

# ISO 3166-1 alpha-2 -> the country names used by site/world.json and the rest of Red Pill.
_ISO_TXT = """AD=Andorra|AE=UAE|AF=Afghanistan|AG=Antigua and Barbuda|AL=Albania|AM=Armenia|AO=Angola|AR=Argentina|AT=Austria|
AU=Australia|AZ=Azerbaijan|BA=Bosnia and Herzegovina|BB=Barbados|BD=Bangladesh|BE=Belgium|BF=Burkina Faso|BG=Bulgaria|
BH=Bahrain|BI=Burundi|BJ=Benin|BM=Bermuda|BN=Brunei|BO=Bolivia|BR=Brazil|BS=Bahamas|BT=Bhutan|BW=Botswana|BY=Belarus|
BZ=Belize|CA=Canada|CD=DR Congo|CF=Central African Republic|CG=Congo|CH=Switzerland|CI=Côte d'Ivoire|CL=Chile|CM=Cameroon|
CN=China|CO=Colombia|CR=Costa Rica|CU=Cuba|CV=Cape Verde|CY=Cyprus|CZ=Czechia|DE=Germany|DJ=Djibouti|DK=Denmark|
DM=Dominica|DO=Dominican Republic|DZ=Algeria|EC=Ecuador|EE=Estonia|EG=Egypt|EH=Western Sahara|ER=Eritrea|ES=Spain|
ET=Ethiopia|FI=Finland|FJ=Fiji|FK=Falkland Islands|FR=France|GA=Gabon|GB=United Kingdom|GD=Grenada|GE=Georgia|GH=Ghana|
GL=Greenland|GM=Gambia|GN=Guinea|GQ=Equatorial Guinea|GR=Greece|GT=Guatemala|GW=Guinea-Bissau|GY=Guyana|HK=Hong Kong|
HN=Honduras|HR=Croatia|HT=Haiti|HU=Hungary|ID=Indonesia|IE=Ireland|IL=Israel|IN=India|IQ=Iraq|IR=Iran|IS=Iceland|IT=Italy|
JM=Jamaica|JO=Jordan|JP=Japan|KE=Kenya|KG=Kyrgyzstan|KH=Cambodia|KP=North Korea|KR=South Korea|KW=Kuwait|KY=Cayman Islands|
KZ=Kazakhstan|LA=Laos|LB=Lebanon|LI=Liechtenstein|LK=Sri Lanka|LR=Liberia|LS=Lesotho|LT=Lithuania|LU=Luxembourg|LV=Latvia|
LY=Libya|MA=Morocco|MC=Monaco|MD=Moldova|ME=Montenegro|MG=Madagascar|MK=North Macedonia|ML=Mali|MM=Myanmar|MN=Mongolia|
MO=Macau|MR=Mauritania|MT=Malta|MU=Mauritius|MV=Maldives|MW=Malawi|MX=Mexico|MY=Malaysia|MZ=Mozambique|NA=Namibia|
NC=New Caledonia|NE=Niger|NG=Nigeria|NI=Nicaragua|NL=Netherlands|NO=Norway|NP=Nepal|NZ=New Zealand|OM=Oman|PA=Panama|PE=Peru|
PG=Papua New Guinea|PH=Philippines|PK=Pakistan|PL=Poland|PR=Puerto Rico|PS=Palestine|PT=Portugal|PY=Paraguay|QA=Qatar|
RO=Romania|RS=Serbia|RU=Russia|RW=Rwanda|SA=Saudi Arabia|SB=Solomon Islands|SC=Seychelles|SD=Sudan|SE=Sweden|SG=Singapore|
SI=Slovenia|SK=Slovakia|SL=Sierra Leone|SN=Senegal|SO=Somalia|SR=Suriname|SS=South Sudan|SV=El Salvador|SY=Syria|SZ=Eswatini|
TD=Chad|TG=Togo|TH=Thailand|TJ=Tajikistan|TL=Timor-Leste|TM=Turkmenistan|TN=Tunisia|TR=Turkey|TT=Trinidad and Tobago|
TW=Taiwan|TZ=Tanzania|UA=Ukraine|UG=Uganda|US=United States|UY=Uruguay|UZ=Uzbekistan|VE=Venezuela|VN=Vietnam|VU=Vanuatu|
XK=Kosovo|YE=Yemen|ZA=South Africa|ZM=Zambia|ZW=Zimbabwe"""
ISO2 = dict(p.strip().split("=", 1) for p in _ISO_TXT.replace("\n", "").split("|") if "=" in p)

def country_name(code):
    c = (code or "").upper()
    return ISO2.get(c, c)

class Refused(Exception):
    pass

_STOP = {"why": ""}

def _dash(path, params):
    """One dashboard JSON call. Lists in params become repeated keys (source=a&source=b)."""
    if _STOP["why"]:
        raise Refused(_STOP["why"])
    q = urllib.parse.urlencode([(k, x) for k, v in params.items() for x in (v if isinstance(v, (list, tuple)) else [v])])
    try:
        body = get(f"{DASH}{path}?json=1&{q}", timeout=25, headers={"User-Agent": _UA, "Accept": "application/json"},
                   max_bytes=20_000_000)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403, 429):
            _STOP["why"] = f"HTTP {e.code}: stopped for today"
            raise Refused(_STOP["why"])
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        # the dashboard does not answer from some networks (e.g. cloud CI runners): don't wait again this run
        _STOP["why"] = f"unreachable ({getattr(e, 'reason', e)})"
        raise Refused(_STOP["why"])
    finally:
        time.sleep(PAUSE)
    js = json.loads(body)
    if isinstance(js, dict) and js.get("errors"):
        raise ValueError(f"dashboard refused the query: {list(js['errors'])}")
    return js

def _cve(k):
    m = CVE_RE.fullmatch((k or "").strip().rstrip("+"))
    return m.group(0).upper() if m else None

def _words(js):
    """{CVE: count} from a 'visualisation' answer ({"words": {tag: n}})."""
    out = {}
    for k, v in ((js or {}).get("words") or {}).items():
        c = _cve(k)
        if c and isinstance(v, (int, float)):
            out[c] = max(out.get(c, 0), int(v))
    return out

def _series(js):
    """(days, {CVE: [n per day]}) from a 'time-series' answer (c3.js columns)."""
    cols = (((js or {}).get("data") or {}).get("columns")) or []
    days = [str(d)[:10] for d in (cols[0][1:] if cols and cols[0] and cols[0][0] == "x" else [])]
    out = {}
    for col in cols[1:]:
        c = _cve(str(col[0]))
        if c:
            out[c] = [int(x or 0) for x in col[1:]]
    return days, out

def _geo(js):
    """{country name: count} from a 'map' answer, biggest first."""
    g = ((js or {}).get("geo_data") or {})
    rows = sorted(((country_name(k), int((v or {}).get("count") or 0)) for k, v in g.items()), key=lambda x: -x[1])
    return {k: n for k, n in rows if n > 0}

VIS = {"date_range": 1, "dataset": "unique_ips", "limit": 1000, "count_as": "avg", "style": "bubble_diagram"}
TS = {"date_range": 30, "dataset": "unique_ips", "limit": 100, "stacking": "stacked"}

@source("Shadowserver: vulnerable systems", kind="vulnerabilities", url=f"{DASH}/statistics/combined/map/", reliability="B",
        license="© The Shadowserver Foundation, aggregate statistics with attribution")
def scan_stats(countries=("IT",)):
    """Unique IPs vulnerable to each CVE seen in Shadowserver's daily scans: worldwide and per chosen country,
    30-day series of the 100 biggest, and all CVE-tagged vulnerable IPs per country."""
    base = {"source": list(SCAN_SOURCES)}
    world = _words(_dash("/statistics/combined/visualisation/", dict(base, group_by="tag", **VIS)))
    per = {}
    for cc in countries:
        per[cc] = _words(_dash("/statistics/combined/visualisation/", dict(base, group_by="tag", geo=cc, **VIS)))
    days, series = _series(_dash("/statistics/combined/time-series/", dict(base, tag="cve-*", group_by="tag", **TS)))
    geo = _geo(_dash("/statistics/combined/map/", dict(base, tag="cve-*", date_range=1, map_type="std", data_set="count")))
    if not world:
        raise ValueError("no CVE counts in the answer")
    return {"world": world, "countries": per, "days": days, "series": series, "geo": geo}

@source("Shadowserver: honeypot attacks", kind="exploits", url=f"{DASH}/statistics/honeypot/vulnerability/map/", reliability="B",
        license="© The Shadowserver Foundation, aggregate statistics with attribution")
def honeypot_stats(countries=("IT",)):
    """Unique source IPs that tried to exploit each CVE against Shadowserver's honeypots (attackers), worldwide,
    from each chosen country, 30-day series of the 100 biggest, and attacking IPs per country (all CVEs)."""
    base = {"host_type": "src"}
    world = _words(_dash("/statistics/honeypot/vulnerability/visualisation/", dict(base, group_by="vulnerability", **VIS)))
    per = {}
    for cc in countries:
        per[cc] = _words(_dash("/statistics/honeypot/vulnerability/visualisation/", dict(base, group_by="vulnerability", geo=cc, **VIS)))
    days, series = _series(_dash("/statistics/honeypot/vulnerability/time-series/", dict(base, group_by="vulnerability", **TS)))
    geo = _geo(_dash("/statistics/honeypot/vulnerability/map/", dict(base, date_range=1)))
    if not world:
        raise ValueError("no CVE counts in the answer")
    return {"world": world, "countries": per, "days": days, "series": series, "geo": geo}

def cve_maps(cve, scanned, attacked):
    """Per-country counts for one CVE: vulnerable IPs (scans) and attacking IPs (honeypots)."""
    out = {}
    if scanned:
        out["scan"] = _geo(_dash("/statistics/combined/map/", {"source": list(SCAN_SOURCES), "tag": cve.lower() + "+",
                                                               "date_range": 1, "map_type": "std", "data_set": "count"}))
    if attacked:
        out["attack"] = _geo(_dash("/statistics/honeypot/vulnerability/map/", {"host_type": "src", "vulnerability": cve.lower(),
                                                                                "date_range": 1}))
    return out

def dashboard_link(cve, kind="scan"):
    """The matching view on Shadowserver's dashboard (shown next to each figure)."""
    if kind == "attack":
        return f"{DASH}/statistics/honeypot/vulnerability/map/?" + urllib.parse.urlencode(
            {"date_range": 1, "host_type": "src", "vulnerability": cve.lower()})
    return f"{DASH}/statistics/combined/map/?" + urllib.parse.urlencode(
        [("date_range", 1), ("map_type", "std")] + [("source", s) for s in SCAN_SOURCES] + [("tag", cve.lower() + "+"), ("data_set", "count")])

# ---------- reported counts in text ("34,836 vulnerable instances", "over 1,500 exposed servers") ----------
_NUM = r"(?P<q>over|more than|nearly|almost|about|around|roughly|approximately|at least|some|~|>)?\s*(?P<n>\d{1,3}(?:[,   ]\d{3})+|\d+(?:\.\d+)?\s?[kKmM](?![a-zA-Z])|\d+)"
_ADJ = r"(?:(?:unique|internet[- ]facing|internet[- ]exposed|publicly[- ]exposed|public(?:ly)?[- ]accessible|exposed|vulnerable|unpatched|compromised|backdoored|infected|hacked|potentially vulnerable|likely vulnerable|online|reachable)\s+)*"
_UNIT = r"(?P<u>IPs?\b|IP addresses|instances|hosts|servers|devices|systems|appliances|endpoints|firewalls|gateways|websites|sites|installations|deployments|routers|controllers)"
COUNT_RE = re.compile(_NUM + r"\s*\+?\s*" + _ADJ + r"(?:[A-Z][\w.-]*\s+){0,3}" + _UNIT, re.I)
STATUS = re.compile(r"expos|vulnerab|unpatched|internet[- ]facing|reachable|accessible|online|still|found|seen|track|"
                    r"compromis|backdoor|infect|hacked|exploit|attack|scan", re.I)
COMPROMISED = re.compile(r"compromis|backdoor(?:ed)?|infected|hacked|web ?shells? (?:on|found)", re.I)
ATTACKING = re.compile(r"(?:IPs?|addresses|sources)\s+(?:\w+\s+){0,3}(?:attempting|trying|exploiting|scanning|attacking|probing)|"
                       r"exploitation attempts from|attacking IPs|malicious IPs", re.I)
# Organisations that measure exposure themselves (vendors and agencies named in a sentence are usually its subject)
MEASURER = re.compile(r"\b(Shadowserver|Censys|Shodan|ONYPHE|GreyNoise|watchTowr|LeakIX|Driftnet|FOFA|ZoomEye|Hunter\.how|Modat|"
                      r"Netlas|BinaryEdge|Rapid7|Macnica|Validin|Criminal ?IP|Bitsight|runZero|Hadrian|CERT Polska|CERT-AGID|CSIRT Italia)\b", re.I)
SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"“])|\n+")
YEARS = re.compile(r"^(?:19|20)\d\d$")

def _num(s):
    s = s.strip().replace(" ", "").replace(" ", "")
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s?([kKmM])", s)
    if m:
        return int(round(float(m.group(1)) * (1000 if m.group(2).lower() == "k" else 1_000_000)))
    return int(re.sub(r"[,\s]", "", s))

def exposure_counts(text, cves=None, cap=20):
    """[{n, approx, kind, cves, by, text}] for each sentence that gives a count of exposed / vulnerable /
    compromised / attacking systems. A sentence that names no CVE refers to the CVEs of the whole text (or of
    `cves`) only when there are one or two of them. With several CVEs in a sentence, a count is bound to the
    nearest CVE written after it ("1,000 instances vulnerable to CVE-A and 11,300 to CVE-B"), else before it."""
    out = []
    pool = sorted({c.upper() for c in (cves if cves is not None else CVE_RE.findall(text or ""))})
    default = pool if 1 <= len(pool) <= 2 else []
    for s in SENT.split(text or ""):
        if len(s) > 600 or not STATUS.search(s):
            continue
        marks = [(m.start(), m.group(0).upper()) for m in CVE_RE.finditer(s)]
        own = sorted({c for _, c in marks})
        if not (own or default):
            continue
        done = set()
        for m in COUNT_RE.finditer(s):
            raw = m.group("n")
            st = m.start("n")
            if YEARS.match(raw.strip()) or (st and (s[st - 1] in "-/.:" or s[st - 1].isdigit())):
                continue  # a year, a CVE number, a version or a port is not a count
            if re.search(r"port\s*$|version\s*$|v$", s[max(0, st - 9):st], re.I) or \
                    re.search(r"(?:out of|of (?:the )?(?:around|about|some)?)\s*$", s[max(0, m.start() - 16):m.start()], re.I):
                continue  # "out of around 39K instances": the whole population, not the vulnerable part
            try:
                n = _num(raw)
            except ValueError:
                continue
            if n < 1 or n > 500_000_000:
                continue
            if len(own) > 1:
                after = [(p - m.end(), c) for p, c in marks if p >= m.end() and p - m.end() <= 120]
                before = [(m.start() - p, c) for p, c in marks if p < m.start()]
                near = min(after)[1] if after else min(before)[1] if before else None
                # "CVE-A/CVE-B vulnerable instances, with 332 IPs": one product, both CVEs
                ids = [near] if after or len(set(c for _, c in before)) == 1 else own
                if not after and before and re.search(r"CVE-\d{4}-\d+\s*(?:/|and|&|,)\s*CVE-", s[:m.start()], re.I):
                    ids = own
            else:
                ids = own or default
            key = tuple(ids)
            if key in done:
                continue  # first count per CVE: the next ones are usually per-country breakdowns
            done.add(key)
            kind = "compromised" if COMPROMISED.search(s) else "attacking" if ATTACKING.search(s) else "exposed"
            by = MEASURER.search(s)
            out.append({"n": n, "approx": bool(m.group("q")), "kind": kind, "cves": list(ids),
                        "by": by.group(1) if by else "", "text": re.sub(r"\s+", " ", s).strip()[:280]})
        if len(out) >= cap:
            break
    return out

@source("Scanner posts (Bluesky)", kind="intel", url="https://bsky.app/profile/shadowserver.bsky.social", reliability="B")
def scanner_posts(days=45, accounts=SCANNERS):
    """Posts of Internet-scanning organisations that give a count of vulnerable / exposed / compromised systems
    for a CVE. Public Bluesky AppView API, no key; one request per account."""
    cut = (NOW - dt.timedelta(days=days)).isoformat()
    out = []
    for handle, org in accounts.items():
        try:
            js = json.loads(get(f"{BSKY}?" + urllib.parse.urlencode({"actor": handle, "limit": 60, "filter": "posts_no_replies"}),
                                timeout=30, headers={"Accept": "application/json"}))
        except Exception as e:
            print(f"[warn] Bluesky {handle}: {e}", file=sys.stderr)
            continue
        for f in js.get("feed") or []:
            p = f.get("post") or {}
            rec = p.get("record") or {}
            if (p.get("author") or {}).get("handle") != handle:   # reposts of other accounts
                continue
            when = rec.get("createdAt") or ""
            if when < cut:
                continue
            txt = rec.get("text") or ""
            day = re.search(r"\b(20\d\d-\d\d-\d\d)\b", txt)  # "found on 2026-12-08": the day the count refers to
            url = f"https://bsky.app/profile/{handle}/post/{(p.get('uri') or '').rsplit('/', 1)[-1]}"
            for c in exposure_counts(txt):
                out.append(dict(c, by=org, source=org, url=url, date=when[:19] + "Z" if len(when) >= 19 else when,
                                day=day.group(1) if day else when[:10],
                                exploited=bool(re.search(r"exploit\w* in the wild|exploitation attempts|honeypot|KEV", txt, re.I))))
        time.sleep(0.5)
    return out

# ---------- daily cache ----------
def _load():
    try:
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}

def _save(c):
    import os
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(c, f, separators=(",", ":"))

def exposure_raw(focus=(), countries=("IT",), describe=None):
    """Everything the Exposure page needs from outside, cached for the UTC day.
    focus: CVEs (most important first) that get a per-country map today. describe(cve) -> one-line description
    for CVEs Red Pill knows nothing else about (cached for KEEP_DAYS)."""
    today = NOW.date().isoformat()
    c = _load()
    last_fail = c.get("last_fail") or ""
    retry = not last_fail or last_fail < (NOW - dt.timedelta(hours=RETRY_HOURS)).isoformat()[:19]
    if (c.get("day") != today or not c.get("scan")) and retry:
        _STOP["why"] = ""
        scan = scan_stats(countries)
        hp = honeypot_stats(countries)
        if scan or hp:
            hist = c.get("history") or {}
            for kind, d in (("scan", scan), ("attack", hp)):
                for cve, n in (d or {}).get("world", {}).items():
                    hist.setdefault(cve, {}).setdefault(kind, {})[today] = n
            cut = (NOW - dt.timedelta(days=KEEP_DAYS)).date().isoformat()
            for cve in list(hist):
                for kind in list(hist[cve]):
                    hist[cve][kind] = {d: n for d, n in hist[cve][kind].items() if d >= cut}
            c = {"day": today, "fetched": NOW.isoformat()[:19] + "Z", "countries": list(countries),
                 "scan": scan or c.get("scan") or {}, "honeypot": hp or c.get("honeypot") or {}, "maps": {},
                 "history": hist, "desc": c.get("desc") or {}}
        else:
            c["last_fail"] = NOW.isoformat()[:19]  # try again in RETRY_HOURS, not at every hourly run
        _save(c)
    elif not retry:
        _STOP["why"] = f"unreachable at {last_fail}Z, next try after {RETRY_HOURS} h"
    # per-CVE country maps: only for CVEs Shadowserver has data on, MAX_MAPS a day
    sw, hw = (c.get("scan") or {}).get("world", {}), (c.get("honeypot") or {}).get("world", {})
    # the CVEs Red Pill already follows first, then the most exposed ones that are also being attacked
    top = sorted(sw, key=lambda x: (-(x in hw), -sw[x]))[:6]
    want = [x for x in dict.fromkeys(list(focus)[:MAX_MAPS - 4] + top + list(focus)) if x in sw or x in hw][:MAX_MAPS]
    maps = c.setdefault("maps", {})
    new = 0
    for cve in want:
        if cve in maps or _STOP["why"]:
            continue
        try:
            maps[cve] = cve_maps(cve, cve in sw, cve in hw)
            new += 1
        except Refused:
            break
        except Exception as e:
            print(f"[warn] Shadowserver map {cve}: {e}", file=sys.stderr)
            maps[cve] = {}
    if describe:
        desc = c.setdefault("desc", {})
        todo = [x for x in want if x not in desc][:10]
        for cve in todo:
            desc[cve] = {"t": today, "text": describe(cve) or ""}
    if new or describe:
        _save(c)
    print(f"[ok] Exposure: {len(sw)} CVEs scanned, {len(hw)} attacked, {len(maps)} maps ({new} new today)"
          + (f", dashboard {_STOP['why']}" if _STOP["why"] else ""), file=sys.stderr)
    return c
