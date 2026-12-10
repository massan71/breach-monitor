"""Red Pill connectors: shared HTTP helpers and the connector registry.

Every data source is a *connector*: a function decorated with @source(...). The decorator
registers it (name, kind, homepage, API key it needs), runs it with error isolation (one
broken source never stops the update), records its status for the Sources page, and honours
connectors.json (disable a connector without touching code).

A connector with output="<list>" is a drop-in plugin: put the file in scripts/connectors/
and fetch.py runs it and appends its rows to data["<list>"]. See scripts/connectors/README.md.
Python standard library only.
"""
import ipaddress, json, os, re, socket, sys, time, datetime as dt, urllib.error, urllib.request, urllib.parse
from email.utils import parsedate_to_datetime

UA = "red-pill/1.0 (+https://github.com)"
NOW = dt.datetime.now(dt.timezone.utc)
DAYS = 7  # window shown on the dashboard
errors = []
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

MAX_BYTES = 300_000_000  # no source is anywhere near this; it only stops a runaway download

def _public_host(url):
    """True when url is http(s) and its host resolves only to public internet addresses."""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80))}
    except OSError:
        return False
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)

class _PublicRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to a public http(s) address (pages listed by third parties)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _public_host(newurl):
            raise urllib.error.URLError("redirect to a non-public address refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

_public_opener = urllib.request.build_opener(_PublicRedirects)

def get(url, timeout=60, headers=None, data=None, max_bytes=MAX_BYTES, public_only=False):
    """GET (or POST with data) a URL. public_only: for URLs that come from third-party data, refuse
    anything that is not http(s) to a public address, redirects included."""
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, data=data)
    if public_only and not _public_host(url):
        raise urllib.error.URLError("non-public address refused")
    with (_public_opener.open if public_only else urllib.request.urlopen)(req, timeout=timeout) as r:
        body = r.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError(f"response larger than {max_bytes} bytes")
    return body

# Links shown on the site and in the exports must be web links: a feed could carry javascript: or data: URLs.
LINK_KEYS = {"url", "report", "screenshot", "sigma", "yara", "repo", "link", "href", "reference", "website", "homepage"}
WEB_LINK = re.compile(r"https?://[^\x00-\x1f\"<>`]+\Z", re.I)

def clean_links(obj):
    """Blank (in place) every link field whose value is not a plain http(s) URL; drop such entries from link lists."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                if v and (k in LINK_KEYS or k.endswith("_url")) and not WEB_LINK.match(v.strip()):
                    obj[k] = ""
            elif k == "press" and isinstance(v, list):
                obj[k] = [x for x in v if isinstance(x, str) and WEB_LINK.match(x.strip())]
            else:
                clean_links(v)
    elif isinstance(obj, list):
        for x in obj:
            clean_links(x)
    return obj

def get_json(url):
    return json.loads(get(url))

def iso(s):
    """Normalise a date to ISO 8601 UTC, or None."""
    if not s:
        return None
    s = str(s).strip()
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            d = None
    if d is None:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
                    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = dt.datetime.strptime(s.replace("Z", "").split("+")[0], fmt); break
            except ValueError:
                pass
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")

def pick(d, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None

# ---------- Registry ----------
REGISTRY = {}   # name -> metadata and status of the last run
PLUGINS = []     # connectors with an output list, run automatically by fetch.py
KINDS = ("ransomware", "vulnerabilities", "exploits", "advisories", "phishing", "iocs", "breaches",
         "certificates", "intel", "news", "ai", "enrichment")

def _load_config(path=os.environ.get("REDPILL_CONNECTORS", "connectors.json")):
    try:
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
    except (FileNotFoundError, ValueError):
        return {"disabled": [], "tlp": {}, "reliability": {}}
    return {"disabled": [str(x).lower() for x in c.get("disabled") or []],
            "tlp": {str(k).lower(): str(v).lower().replace("tlp:", "") for k, v in (c.get("tlp") or {}).items()},
            "reliability": {str(k).lower(): str(v).upper()[:1] for k, v in (c.get("reliability") or {}).items()}}

CONFIG = _load_config()

# Source reliability (Admiralty scale A-F) by kind, when a connector does not set its own.
# A = authoritative (agency, vendor PSIRT, official catalogue), B = usually reliable (established
# research team or tracker), C = fairly reliable (aggregators, press), D = not usually reliable
# (unvetted community content), F = cannot be judged.
KIND_RELIABILITY = {"vulnerabilities": "A", "advisories": "A", "exploits": "C", "iocs": "B", "phishing": "B",
                    "breaches": "C", "certificates": "A", "intel": "B", "news": "C", "ai": "C", "ransomware": "C",
                    "enrichment": "B"}
TLP_LEVELS = ("clear", "green", "amber", "amber+strict", "red")

def source(name, kind=None, url=None, key_env=None, output=None, license=None, reliability=None, tlp=None):
    """Register a connector. kind: one of KINDS. url: homepage shown on the Sources page.
    key_env: environment variable with the API key; without it the connector is skipped ("no key").
    output: name of the data list a plugin appends to (only for drop-in plugins).
    reliability: Admiralty letter A-F (default by kind). tlp: marking of its data (default "clear";
    connectors.json can override it). Only TLP:CLEAR data is published on the public site."""
    meta = REGISTRY.setdefault(name, {"name": name})
    for k, v in (("kind", kind), ("url", url), ("key_env", key_env), ("output", output), ("license", license),
                 ("reliability", reliability), ("tlp", tlp)):
        if v:
            meta[k] = v
    def wrap(fn):
        meta.setdefault("module", getattr(fn, "__module__", "").rsplit(".", 1)[-1])
        def run(*a, **kw):
            m = REGISTRY[name]
            if name.lower() in CONFIG["disabled"]:
                m.update(status="disabled", count=0)
                print(f"[skip] {name}: disabled in connectors.json", file=sys.stderr)
                return []
            if key_env and not os.environ.get(key_env, "").strip():
                m.update(status="no key", count=0)
                return []
            t0 = time.time()
            try:
                out = fn(*a, **kw)
                m.update(status="ok", count=len(out) if hasattr(out, "__len__") else None, seconds=round(time.time() - t0, 1))
                print(f"[ok] {name}: {len(out)}", file=sys.stderr)
                return out
            except Exception as e:
                errors.append(f"{name}: {e}")
                m.update(status="error", count=0, seconds=round(time.time() - t0, 1))
                print(f"[error] {name}: {e}", file=sys.stderr)
                return []
        run.connector = name
        run.__name__ = getattr(fn, "__name__", "connector")
        if output and run not in PLUGINS:
            PLUGINS.append(run)
        return run
    return wrap

def meta_of(name):
    """Reliability letter and TLP of a source, by connector name (connectors.json overrides first)."""
    m = REGISTRY.get(name or "", {})
    rel = CONFIG["reliability"].get((name or "").lower()) or m.get("reliability") or KIND_RELIABILITY.get(m.get("kind"), "F")
    tlp = CONFIG["tlp"].get((name or "").lower()) or m.get("tlp") or "clear"
    return rel, (tlp if tlp in TLP_LEVELS else "amber")

def record(name, kind, url, ok, count=None):
    """Status of a source that is not a plain @source function (enrichment done inside fetch.py)."""
    m = REGISTRY.setdefault(name, {"name": name})
    m.update(kind=kind, url=url, module="fetch", status="ok" if ok else "error", count=count)

STATE = "data/connectors.json"  # run history, kept on the data branch with the victim history

def write_status(outdir, generated, keep=28):
    """api/connectors.json for the Sources page, plus the run history (last `keep` runs, i.e. 7 days)."""
    try:
        with open(STATE, encoding="utf-8") as f:
            state = json.load(f)
    except (FileNotFoundError, ValueError):
        state = {}
    out = []
    for name, m in sorted(REGISTRY.items(), key=lambda x: (x[1].get("kind") or "zz", x[0].lower())):
        if "status" not in m:
            continue  # registered but not run in this update
        st = state.get(name, {})
        runs = (st.get("runs") or [])[-(keep - 1):] + [[generated, m["status"], m.get("count")]]
        last_ok = generated if m["status"] == "ok" else st.get("last_ok")
        state[name] = {"runs": runs, "last_ok": last_ok}
        ok = [r for r in runs if r[1] == "ok"]
        out.append({k: v for k, v in {
            "name": name, "kind": m.get("kind") or "other", "url": m.get("url"), "license": m.get("license"), "module": m.get("module"),
            "key_env": m.get("key_env"), "plugin": bool(m.get("output")) or None, "reliability": meta_of(name)[0], "tlp": meta_of(name)[1], "status": m["status"], "count": m.get("count"),
            "seconds": m.get("seconds"), "last_ok": last_ok, "uptime": round(len(ok) / len(runs) * 100) if runs else None,
            "runs": [r[1][0] for r in runs]}.items() if v not in (None, "")})
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(state, f, separators=(",", ":"))
    os.makedirs(os.path.join(outdir, "api"), exist_ok=True)
    with open(os.path.join(outdir, "api", "connectors.json"), "w", encoding="utf-8") as f:
        json.dump({"generated": generated, "count": len(out), "data": out}, f, ensure_ascii=False, separators=(",", ":"))
    print(f"[ok] Connectors: {len(out)} ({sum(1 for c in out if c['status'] == 'ok')} ok)", file=sys.stderr)
    return out

def recent(items, days=DAYS):
    cutoff = (NOW - dt.timedelta(days=days)).isoformat().replace("+00:00", "Z")
    return [i for i in items if (i.get("date") or "") >= cutoff]

def load_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    except FileNotFoundError:
        return []
