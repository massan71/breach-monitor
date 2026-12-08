"""AI-related threat sources: offensive.agency, OpenAttacks.ai, MITRE ATLAS, AI misuse reports."""
import json, os, re, sys, time, gzip, io, csv, datetime as dt, urllib.parse
import xml.etree.ElementTree as ET
from .core import get, get_json, iso, pick, source, recent, load_lines, errors, NOW, DAYS, CVE_RE

# ---------- offensive.agency: exposed offensive AI agent consoles (data by ONYPHE, CC BY 4.0) ----------
@source("offensive.agency", kind="ai", url="https://www.offensive.agency/", license="CC BY 4.0 (ONYPHE)", reliability="B")
def offensive_agency():
    rows = get_json("https://www.offensive.agency/api/hosts.json")
    rows = rows if isinstance(rows, list) else rows.get("hosts", [])
    since = (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    return [r for r in rows if isinstance(r, dict) and r.get("ip") and str(r.get("last_seen") or "") >= since]

def offensive_iocs(hosts):
    out = []
    for h in hosts:
        tools = h.get("tools") or {}
        fams = sorted(tools) or sorted(h.get("families") or {})
        if not fams:
            continue
        conf = "confirmed" if "confirmed" in json.dumps(tools) else "probable"
        label = "AI agent console: " + ", ".join(fams[:3]) + f" ({conf})"
        base = {"malware": label, "date": iso(h.get("last_seen")), "country": h.get("country") or "", "status": conf,
                "source": "offensive.agency", "url": "https://www.offensive.agency/", "ai_sig": fams[0]}
        out.append(dict(base, type="ip", ioc=h["ip"]))
        for d in (h.get("domains") or [])[:5]:
            if isinstance(d, str) and "." in d:
                out.append(dict(base, type="domain", ioc=d.lower()))
    out.sort(key=lambda x: (x["status"] != "confirmed", x["date"] or ""))
    return out[:3000]

def _fwkey(x):
    return re.sub(r"[^a-z0-9]", "", (x or "").lower())


# ---------- AI attack sources: MITRE ATLAS, AI-stack vulns, misuse reports, AIID, GreyNoise ----------
ATLAS_BASE = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/"

@source("OpenAttacks.ai", kind="ai", url="https://openattacks.ai", reliability="C")
def openattacks():
    """Curated database of AI-enabled attacks and attacks on AI, each with sources, ATLAS techniques and IoCs."""
    d = get_json("https://openattacks.ai/api/attacks.json")
    return [a for a in (d if isinstance(d, list) else d.get("attacks", [])) if isinstance(a, dict) and a.get("id")]

def _refang(x):
    return (x or "").replace("[.]", ".").replace("hxxp", "http").replace("[:]", ":").strip()

def openattacks_iocs(attacks):
    out, kinds = [], {"ips": "ip", "domains": "domain", "urls": "url", "hashes": "sha256"}
    for a in attacks:
        for k, t in kinds.items():
            for x in ((a.get("iocs") or {}).get(k) or []):
                x = _refang(x)
                if not x:
                    continue
                tt = t if t != "sha256" else {32: "md5", 40: "sha1"}.get(len(x), "sha256")
                out.append({"type": tt, "ioc": x, "malware": "AI-enabled attack: " + (a.get("name") or "")[:80],
                            "date": iso(a.get("date_reported")), "country": "", "status": "", "source": "OpenAttacks.ai",
                            "url": ((a.get("sources") or [{}])[0].get("url")) or "https://openattacks.ai", "ai_sig": "OpenAttacks.ai"})
    return out

def _md_plain(s):
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s or "")
    return re.sub(r"\[\[[^\]]+\]\]", "", s).strip()

@source("MITRE ATLAS", kind="ai", url="https://atlas.mitre.org", reliability="A")
def atlas():
    import posixpath
    import yaml  # installed by the workflow (pip install pyyaml)
    path = "ATLAS-latest.yaml"
    for _ in range(5):  # the "latest" files are git symlinks; raw.githubusercontent serves their target path
        raw = get(ATLAS_BASE + path, timeout=120)
        if len(raw) < 300 and raw.strip().endswith(b".yaml"):
            path = posixpath.normpath(posixpath.join(posixpath.dirname(path), raw.decode().strip()))
            continue
        break
    d = yaml.safe_load(raw)
    techs = {k: v["name"] for k, v in d["techniques"].items()}
    ents = {k: v["name"] for k, v in (d.get("entities") or {}).items()}
    rel = d.get("relationships") or {}
    cases = []
    for k, v in d["case-studies"].items():
        steps = [e for e in (rel.get(k) or {}).get("employs", []) if e.get("target") in techs]
        tids = list(dict.fromkeys(e["target"] for e in steps))
        ref = next((r.get("url") for r in (v.get("references") or []) if r.get("url")), None)
        actor = v.get("actor") or next((ents[e] for e in re.findall(r"/entities/(AML\.E\d+)", v.get("description", "")) if e in ents), "")
        cases.append({"id": k, "name": v["name"], "type": v.get("type", ""), "actor": actor, "target": v.get("target", ""),
                      "reporter": v.get("reporter", ""), "date": str(v.get("start-date") or v.get("created-date") or ""),
                      "added": str(v.get("created-date") or ""), "url": f"https://atlas.mitre.org/studies/{k}", "ref": ref,
                      "desc": _md_plain(v.get("description"))[:700],
                      "techniques": [[t, techs[t]] for t in tids]})
    cases.sort(key=lambda c: (c["added"], c["date"]), reverse=True)
    coll = d.get("collection") or {}
    print(f"[ok] ATLAS {coll.get('version')}: {len(techs)} techniques, {len(cases)} case studies", file=sys.stderr)
    return {"version": coll.get("version"), "modified": str(coll.get("modified-date") or ""), "techniques": len(techs),
            "tactics": len(d.get("tactics") or {}), "software": [v["name"] for v in (d.get("software") or {}).values()],
            "cases": cases, "names": techs}

# Keyword -> ATLAS technique (shown as a keyword match, never as a confirmed mapping)
@source("Anthropic Threat Intelligence", kind="ai", url="https://www.anthropic.com/threat-intelligence", reliability="B")
def anthropic_reports():
    t = get("https://www.anthropic.com/threat-intelligence").decode("utf-8", "replace").replace('\\"', '"')
    out, seen = [], set()
    def obj(pos):  # the JSON object that holds this title (field order differs between page blocks)
        depth, i = 0, pos
        while i > 0 and pos - i < 6000:
            i -= 1
            if t[i] == "}": depth += 1
            elif t[i] == "{":
                if depth == 0: break
                depth -= 1
        depth, j = 0, pos
        while j < len(t) and j - pos < 6000:
            if t[j] == "{": depth += 1
            elif t[j] == "}":
                if depth == 0: break
                depth -= 1
            j += 1
        return t[i:j + 1]
    def near(pat, pos):
        m2 = re.search(pat, obj(pos))
        return m2.group(1) if m2 else None
    for m in re.finditer(r'"title":"([^"]{10,160})"', t):
        title = m.group(1).strip().replace("\\u0026", "&")
        if title in seen or not re.search(r"misuse|malicious|threat|espionage|distillation|ATT&CK|cyber|fraud|abuse|influence", title, re.I):
            continue
        date = near(r'"(?:publishedOn|date)":"(\d{4}-\d\d-\d\d)', m.start())
        if not date:
            continue
        seen.add(title)
        href = near(r'"slug":\{"current":"([^"]+)"', m.start())
        href = "/news/" + href if href else near(r'"href":"(/[^"]+)"', m.start())
        out.append({"title": title, "date": iso(date), "source": "Anthropic",
                    "url": "https://www.anthropic.com" + (href or "/threat-intelligence")})
    return out
