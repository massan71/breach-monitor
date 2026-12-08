"""Example drop-in plugin: data breach reports listed by Breachsense.

A plugin is a module in scripts/connectors/ with one or more @source(..., output="<list>") functions.
fetch.py imports it, runs it and appends what it returns to data["<list>"] (here "breaches").
Disabled by default in connectors.json (it reads an HTML page, not an API): remove it from
"disabled" to turn it on.
"""
import re, datetime as dt
from .core import get, source

@source("Breachsense", kind="breaches", url="https://www.breachsense.com/breaches/", output="breaches", reliability="C")
def breachsense():
    html = get("https://www.breachsense.com/breaches/").decode("utf-8", errors="ignore")
    out, seen = [], set()
    for m in re.finditer(r"""href=["'](?:https?://(?:www\.)?breachsense\.com)?(/breaches/([a-z0-9-]+?)-data-breach/?)["']""", html, re.I):
        url, slug = "https://www.breachsense.com" + m.group(1), m.group(2)
        if url in seen:
            continue
        seen.add(url)
        chunk = html[m.end():m.end() + 3000]
        t = re.search(r">\s*([^<>]{2,150}?) Data Breach Report\s*<", chunk)
        dm = re.search(r"([A-Z][a-z]{2} \d{2}, \d{4})", chunk)
        actor = re.search(r"Threat Actor\s*(?:<[^>]+>\s*)*([^<>]{2,60})<", chunk)
        date = None
        if dm:
            try:
                date = dt.datetime.strptime(dm.group(1), "%b %d, %Y").replace(tzinfo=dt.timezone.utc).isoformat().replace("+00:00", "Z")
            except ValueError:
                pass
        name = (t.group(1).strip() if t else slug.replace("-", " ").title())
        title = name + (f" ({actor.group(1).strip()})" if actor else "")
        # same shape as the other rows of data["breaches"]
        out.append({"title": title, "name": title, "domain": "", "breach_date": "", "count": None, "data": [],
                    "url": url, "date": date, "source": "Breachsense"})
    return out
