# Red Pill connectors

Every data source is a **connector**: one Python function decorated with `@source(...)`.
The decorator registers it, runs it with error isolation (a failing source returns `[]` and the
update goes on), records its status for the [Sources page](../../site/sources.html) and honours
`connectors.json`. Standard library only.

| Module | Sources |
|---|---|
| `core.py` | HTTP helpers (`get`, `get_json`, `iso`, `pick`, `recent`) and the registry |
| `ransomware.py` | ransomware.live, Ransomfeed, RansomLook, eCrime.ch |
| `vulns.py` | CISA KEV, VulnCheck KEV, NVD, EPSS, GitHub Advisories, OSV, Exploit-DB, GitHub PoCs, CIRCL sightings |
| `feeds.py` | RSS/Atom: news, national agencies, vendor advisories (incl. Siemens, Schneider Electric, Android, Chrome, Mozilla), threat research; AlienVault OTX; Hacker News |
| `iocs.py` | abuse.ch (Feodo, ThreatFox, URLhaus, MalwareBazaar, SSLBL), C2IntelFeeds, Spamhaus DROP, OpenPhish, PhishTank, Tor exits |
| `breaches.py` | Have I Been Pwned, crt.sh |
| `isc.py` | SANS Internet Storm Center / DShield: Infocon, top ports, top source IPs, daily summary (CC BY-NC-SA 4.0, cached per day) |
| `patchday.py` | Microsoft Patch Tuesday from the MSRC CVRF API (exploited / disclosed / more-likely flags, out-of-band fixes, KBs; cached per release) and the patch-day calendar of other vendors |
| `exposure.py` | Internet exposure: Shadowserver public dashboard statistics (vulnerable IPs and honeypot attackers per CVE and per country, aggregate counts only, cached per day), scanner posts on Bluesky (Shadowserver, ONYPHE, GreyNoise, Censys) and exposure figures quoted in articles |
| `campaigns.py` | pages about vulnerabilities exploited at scale ("Trending now"): nickname, payload types, ATT&CK IDs, defanged IoCs (cached per page) |
| `supplychain.py` | OpenSSF Malicious Packages via OSV.dev (MAL-* records of npm, PyPI, RubyGems, crates.io, Go, NuGet, Maven, Packagist, VS Code; cached per record), GitHub reviewed advisories with CWE-506 (hijacked legitimate packages and Actions), supply-chain research feeds (Socket, Aikido, StepSecurity, ReversingLabs, SafeDep, JFrog, Checkmarx, Snyk, OpenSSF) |
| `ai.py` | offensive.agency, OpenAttacks.ai, MITRE ATLAS, Anthropic threat reports |
| `breachsense.py` | example drop-in plugin (disabled by default) |

Enrichment (MITRE ATT&CK, Malpedia, RansomLook group profiles) and all correlation stay in
`scripts/fetch.py`, which calls the connectors and merges what they return.

## Switch a source off

Add its name, as shown on the Sources page, to `disabled` in `connectors.json` at the repository root.

## Add a source (drop-in plugin)

Create `scripts/connectors/<name>.py`:

```python
"""My feed: what it is and its licence."""
from .core import get_json, iso, source

@source("My feed", kind="iocs", url="https://example.org", output="iocs", key_env=None)
def my_feed():
    rows = get_json("https://example.org/api/recent.json")
    return [{"type": "url", "ioc": r["url"], "malware": r.get("family") or "", "date": iso(r.get("seen")),
             "status": "", "country": "", "source": "My feed", "url": "https://example.org"} for r in rows]
```

- `output` is the list of `site/data.json` the rows are appended to (`iocs`, `news`, `intel`,
  `advisories`, `breaches`, `phishing`, `exploits`...). Return rows with the same fields as the
  other rows of that list, and a `date` in ISO 8601.
- `key_env`: environment variable with an API key. Without it the connector is skipped and shown as
  "no API key". Add the secret in the workflow `env:` block.
- `kind` groups it on the Sources page: ransomware, vulnerabilities, exploits, advisories,
  phishing, iocs, breaches, certificates, intel, news, ai, enrichment.

Rules of the project: public APIs and feeds only (no dark web or leak-site scraping), respect each
source's licence and rate limits, and never guess masked victim names.
