# Red Pill

> *"You take the red pill… and I show you how deep the rabbit hole goes."*

**Red Pill** is a free, open-source threat monitoring dashboard. Every hour it collects public data on ransomware victims, vulnerabilities, exploits, agency bulletins, phishing, indicators of compromise and threat research, and puts each event in context: who the group is, how it operates, which CVEs it exploits, and what else is happening around it.

**Live dashboard:** https://massan71.github.io/breach-monitor/ (English / Italian)

No server, no accounts, no tracking: a GitHub Action rebuilds a static site every hour.

**On your phone:** open the dashboard in Chrome on Android and choose *Add to Home screen* (or *Install app*). Red Pill installs like an app and shows the last data it loaded when you are offline.

## What it shows

**Next 24 hours: forecast** (dashboard, under *Today at a glance*): how many ransomware victims to expect in the next 24 hours (with a likely and an almost-sure range), the trend, the chance of a spike, the groups, countries and sectors most likely to be hit, the chance that CISA adds exploited CVEs to KEV, the CVEs most likely to be exploited (EPSS converted to 24 hours) and new groups to watch. Built only from the collected data with an ensemble of statistical methods (seasonal naive, moving mean and median, EWMA, damped Holt, weekday-adjusted EWMA, Bayesian Gamma-Poisson, negative binomial ranges with a Monte Carlo cross-check, Beta-Binomial and Markov chain probabilities, Mann-Kendall and Poisson trend tests). Every part shows a **reliability %** measured on past data (backtest), and every hourly forecast is saved in `data/forecast_log.json` and scored after 24 hours. Also at `api/forecast.json`.

**Trending now** (dashboard, under *Today at a glance*): the 5 vulnerabilities most reported as exploited in the last 30 days (for example *NemesIIS*, CVE-2026-142748 in ASP.NET/IIS), ranked by independent sources (CISA/VulnCheck KEV, vendor research, agencies, news). For each one: the nickname the reports give it, what attackers install with it (cryptominers, infostealers, DDoS botnets, web shells, ransomware, EDR killers...), ATT&CK techniques, defanged indicators printed in the reports, detection rules and public PoCs, each with its sources. Also at `api/trending.json`.

**Patch Tuesday** (dashboard, under *Trending now*): Microsoft's latest monthly release read from the official [MSRC CVRF API](https://api.msrc.microsoft.com/cvrf/v3.0/updates): every Microsoft CVE with Microsoft's own flags (exploited, publicly disclosed, exploitation more likely), an alert for out-of-band fixes and CVEs re-flagged as exploited after release, a patch priority (Patch now / This week / Normal cycle) crossing those flags with KEV, EPSS, public PoCs, groups linked to the CVE, Trending now and the 24-hour forecast, a view by product (Windows, Exchange, SharePoint, IIS/.NET, Entra/Azure, Office, SQL Server...) and the patch-day calendar of other vendors (Adobe, SAP, Siemens, Schneider Electric, Fortinet, Ivanti, Android, Oracle). Also at `api/patch-tuesday.json` (all CVEs of the release).

**Top 5 most used CVEs** (dashboard, under *Trending now*): the vulnerabilities that the most threat groups are reported to exploit (MITRE ATT&CK, Malpedia, RansomLook, agency and vendor reports), then the most mentioned in recent news, intel, advisories, exploits and leak posts, each with a short description from CISA KEV or the CVE record ([cve.org](https://www.cve.org)).

| Tab | Content |
|---|---|
| **Ransomware** | New victims from [ransomware.live](https://www.ransomware.live), [Ransomfeed](https://ransomfeed.it) (CC BY 4.0) and [RansomLook](https://www.ransomlook.io), merged into one row per victim, with a reliability score and a "context" panel |
| **New CVEs** | Published on [NVD](https://nvd.nist.gov) in the last 48 hours, sorted by CVSS, with [EPSS](https://www.first.org/epss/) exploit probability |
| **Exploited (KEV)** | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and VulnCheck KEV additions in the last 30 days |
| **Exploits & PoCs** | Exploit-DB, public proof-of-concept repositories on GitHub, CIRCL Vulnerability-Lookup sightings |
| **Agencies & advisories** | CSIRT Italia/ACN, CISA (incl. ICS, #StopRansomware filter), FBI IC3 (PSA, FLASH, PIN), NCSC UK, CERT-FR, CERT-Bund, CERT-EU, NCSC NL, CERT Polska, NCSC-FI, CCCS, JPCERT, NCSC NZ, KrCERT, HKCERT, Europol; vendor advisories (Microsoft incl. the MSRC CVRF API, Fortinet, Cisco, Palo Alto, Ivanti, Oracle, SonicWall, Citrix, VMware/Broadcom, Atlassian, SAP, Apple, Adobe, Siemens, Schneider Electric, Android, Chrome, Mozilla, Juniper, F5, Progress, SolarWinds, Zyxel, Veeam), Zero Day Initiative, GitHub Advisories, OSV |
| **Phishing** | CERT-AGID and Cofense campaigns, OpenPhish and PhishTank URLs |
| **IoCs** | abuse.ch Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar, SSLBL (C2 certificates); C2IntelFeeds (Cobalt Strike, Sliver, Metasploit and other C2 servers); Spamhaus DROP; the [Red Pill trap](https://github.com/massan71/redpill-trap), addresses that attacked an EzyOpn honeypot; Tor exit nodes tagged |
| **Data breaches** | [Have I Been Pwned](https://haveibeenpwned.com) and DataBreaches.net |
| **Certificates** | New certificates on crt.sh for the domains in `domains.txt` |
| **Threat groups** | MITRE ATT&CK, Malpedia and RansomLook profiles of active ransomware groups, plus techniques, tools and exploited CVEs taken from public reports about each group (CISA #StopRansomware, vendor research, the [Ransomware Tool Matrix](https://github.com/BushidoUK/Ransomware-Tool-Matrix) and [Ransomware Vulnerability Matrix](https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix)); every link keeps its reports, with confidence and Admiralty code |
| **AI threats** | Reported AI-enabled attacks, plus a check, at every update, of collected IoCs and victim domains against published signatures of agentic attack frameworks (ARTEX, CAIRN, PentAGI, HexStrike, CyberStrikeAI and others) from [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections). Also: [MITRE ATLAS](https://atlas.mitre.org) case studies and technique tags, vulnerabilities in AI software (LangChain, Ollama, vLLM, Open WebUI, ComfyUI, n8n, MCP servers…), misuse reports from Anthropic, OpenAI and Google GTIG, cyber incidents from the [AI Incident Database](https://incidentdatabase.ai), GreyNoise research on attacks against AI infrastructure, and curated cases with IoCs from [OpenAttacks.ai](https://openattacks.ai), and exposed offensive AI agent consoles from [offensive.agency](https://www.offensive.agency/) (data by ONYPHE, CC BY 4.0) |
| **Threat intel** | Cisco Talos, Unit 42, Check Point Research, SentinelLabs, Microsoft, Google Threat Intelligence (Mandiant), Recorded Future, Zscaler ThreatLabz, Elastic Security Labs, FortiGuard Labs, watchTowr Labs, Securelist, ESET, The DFIR Report, Sophos X-Ops, Huntress, Red Canary, CrowdStrike, Proofpoint, Kaspersky ICS-CERT, Rapid7, Volexity, Sekoia, Project Zero, Shadowserver, GreyNoise, AlienVault OTX |
| **News** | BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, SANS ISC, Schneier on Security, The Record, Dark Reading, Cybersecurity360, Hacker News (security stories with 100+ points) |
| **Insights** | Week-over-week trends by group, country and sector with spike alerts; "patch first" list of CVEs used by ransomware (CISA KEV crossed with active groups and their victims); takedowns, arrests and disruptions; Internet attack activity from the [SANS Internet Storm Center](https://isc.sans.edu) (Infocon level, most attacked ports week over week, most reported source IPs cross-checked with the IoC sources); exports |
| **Knowledge graph** (separate page) | STIX 2.1-style graph: group → *uses* → malware → *exploits* → CVE, group → *targets* → sector / country. Every link lists its sources. Click a node for its relationships |
| **Entity pages** | One page per group, malware, CVE, sector and country: relationships, 30-day timeline, victims with reliability flag, ATT&CK techniques, CVEs, IoCs and reports (`entity.html?id=intrusion-set--akira`, `?cve=CVE-2024-40766`, `?sector=Healthcare`) |
| **ATT&CK matrix** (separate page) | MITRE ATT&CK Enterprise techniques of the active groups by tactic, for all groups, one group, a sector or a country, with the mitigations that cover the most, and [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layers (`matrix.html?group=akira`, `?sector=Healthcare&w=v`) |
| **News (newspaper)** (separate page, `news.html`) | The news Red Pill already collects (news outlets, breach news, threat research, agency alerts), laid out as a daily newspaper: articles that tell the same story are grouped into one story with "also covered by"; front page ranked by independent coverage, freshness and links to what Red Pill tracks (CISA KEV, groups with victims, Trending now, watchlist); sections, search and a wire of everything else. Headlines and summaries are the publishers' own, linked to the original. Data: `news.json` |
| **Heatmap** (separate page) | World map of victims with a 1–48 hour slider, group × day and sector × country grids |
| **Internet exposure** (separate page) | How many systems on the Internet are vulnerable to each CVE and how many IPs attack it, worldwide and in Italy, with country maps and 30-day trends, from [The Shadowserver Foundation](https://dashboard.shadowserver.org) public dashboard (aggregate counts, read once a day, no key). Cross-checked with CISA KEV, Microsoft, EPSS, ransomware groups, Trending now and the figures published by scanning organisations (Shadowserver, ONYPHE, GreyNoise, Censys posts on Bluesky) and articles; `api/exposure.json`. Followed country: repository variable `REDPILL_EXPOSURE_COUNTRIES` (default `IT`) |
| **Statistics** | Charts by group, country, sector and day |

If a source is unavailable on a given day, the dashboard shows a short notice naming it and displays everything else. Each source is a separate connector in `scripts/connectors/`; the **Sources** page (`sources.html`, data in `api/connectors.json`) shows the status of every connector and its last 7 days. Switch a source off in `connectors.json`, add one as a drop-in plugin (see `scripts/connectors/README.md`).

Red Pill never scrapes leak sites or the dark web directly: it only uses public aggregators and feeds.

## Reliability score

Each ransomware claim gets an estimated reliability (5–98%): 30 base points, +15 for each independent tracker (up to 3), +15 press coverage, +10 data already published, +5 each for identified domain, detailed claim, infostealer exposure and established group, −25 if the victim is not named. It measures how well corroborated a claim is, not whether the attack happened. Details on the [About page](https://massan71.github.io/breach-monitor/about.html).

## Confidence and TLP

Every item gets a confidence from 0 to 100 (same green / yellow / red bands as the victim flag): reliability of the best source on the Admiralty scale (A 90, B 75, C 60, D 40), +10 for each other independent source, plus a few signals; an Admiralty code such as `B2` is shown next to it. Each source has a TLP marking; only TLP:CLEAR data is published. Details on the About page; per-source reliability and TLP on the Sources page and in `connectors.json`.

## How it works

A GitHub Action (`.github/workflows/update.yml`) runs every hour. GitHub often delays or skips scheduled runs, so it is scheduled twice an hour (:13 and :43) and only updates when the current hour has no successful run yet. It executes `scripts/fetch.py` (Python standard library only), which writes `site/data.json`, and publishes the `site/` folder to GitHub Pages.

The ransomware APIs only return the latest ~100 victims, so the script keeps a 30-day history in `data/victims.json`, committed by the Action itself.

**Run your own copy:** fork the repository, then Settings → Pages → Source: **GitHub Actions**. To refresh manually: Actions → "Update every hour" → Run workflow.

**Run locally:** `python3 scripts/fetch.py site/data.json && python3 -m http.server -d site`

## Watchlist and alerts

**Personal watchlist (no setup):** on the dashboard, open the Watchlist panel, click **edit**, enter one term per line (vendors, products, your company, suppliers) and save. The list is stored only in your browser and is never sent anywhere.

**Email or Telegram alerts (for your own copy):** edit `watchlist.txt` (one term per line) and add these secrets under Settings → Secrets and variables → Actions. Only **new** matches are sent.

| Secret | Example |
|---|---|
| `SMTP_HOST` | `smtp.gmail.com` |
| `SMTP_PORT` | `587` (optional) |
| `SMTP_USER` | your address |
| `SMTP_PASS` | app password (Gmail: myaccount.google.com/apppasswords) |
| `ALERT_EMAIL_TO` | recipient |
| `SMTP_FROM` | sender (optional) |

Telegram instead: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.

## Exports and API

Every update also publishes, next to the dashboard:

- `iocs.csv` and `iocs.stix.json` (STIX 2.1 bundle of indicators)
- `graph.json` and `api/graph.stix.json`: the knowledge graph (groups, malware, CVEs, sectors, countries and their relationships) as JSON and as a STIX 2.1 bundle
- `attack.json` and `api/attack/<group>.json`: ATT&CK matrix data and one ATT&CK Navigator layer per group (`api/attack/active-groups.json` for all of them); each technique carries its sources (MITRE ATT&CK or the reports that print it)
- `misp/`: MISP feed (`manifest.json`, one event per day for IoCs, ransomware claims, KEV additions and addresses seen by the honeypot (`ip-src`), `hashes.csv`), with TLP and Admiralty tags. Add it in MISP as a *MISP Feed* from the network
- `api/domains.txt`: malware domains for a DNS filter (ThreatFox, last 7 days, confidence 75 or more, no shared platforms), one `*.domain` per line. Needs `ABUSECH_AUTH_KEY`
- `api/trap.txt`: addresses that attacked an [EzyOpn](https://github.com/massan71/ezyopn) honeypot in the last 30 days (exploit attempts, password guessing, AI agents; port scans and Tor exits left out), one per line, for a firewall alias
- `feed.xml`: RSS of new ransomware victims, new KEV entries and spikes
- `api/index.json`: JSON API index (`victims`, `cves`, `kev`, `iocs`, `advisories`, `patch-first`, `trends`, `groups`, `takedowns`, `top-cves`, `trending`, `forecast`, `patch-tuesday`)

## Firewalla integration (FirewallaDock)

Red Pill's indicators can be checked against a Firewalla network with [FirewallaDock](https://github.com/massan71/FirewallaDock), a free macOS app by the same author. Its **Red Pill** section downloads `api/iocs.json` and `graph.json` and matches them, locally on the Mac, against the remote IPs and domains of Firewalla alarms and flows, showing the threat, confidence, Admiralty code, TLP, sources and the linked groups and CVEs. Nothing about the network is sent to Red Pill and nothing is blocked automatically.

You need:

- **FirewallaDock** installed (`brew install --cask massan71/tap/firewalladock`)
- **A Firewalla box** managed through Firewalla MSP, with an MSP API token (Read Only is enough)
- **A Mac** with macOS 14 or later, where FirewallaDock runs

See the [FirewallaDock README](https://github.com/massan71/FirewallaDock#red-pill-integration) for details.

## Optional API keys (all free)

| Secret | Enables | Where to get it |
|---|---|---|
| `ABUSECH_AUTH_KEY` | ThreatFox, URLhaus, MalwareBazaar | https://auth.abuse.ch/ |
| `VULNCHECK_API_TOKEN` | VulnCheck KEV | https://vulncheck.com/ (community account) |
| `ECRIME_API_KEY` | eCrime.ch leak-site events (extra victim source, merged with the others) | free on request at https://ecrime.ch |
| `OTX_API_KEY` | AlienVault OTX (pulses from sources you follow) | https://otx.alienvault.com/ |
| `PHISHTANK_APP_KEY` | PhishTank | https://phishtank.org/ |
| `SHODAN_API_KEY` | Exposure counts per CVE in "Patch first" (aggregate totals only; the `vuln:` filter needs a paid or academic Shodan plan) | https://account.shodan.io/ |

Without keys these sources are skipped and everything else works.

SANS Internet Storm Center needs no key, but asks API users to put contact details in the User-Agent. To send yours, add a repository **variable** (Settings → Secrets and variables → Actions → Variables) named `ISC_CONTACT` with an email address or URL. Without it a generic Red Pill agent is sent. ISC data is fetched once a day (cached in `data/isc_cache.json`), plus the Infocon level once per run.

## Certificate monitoring

Put your domains in `domains.txt` (one per line). The Certificates tab shows certificates issued in the last 7 days for those domains and their subdomains, useful to spot phishing look-alikes or exposed services.

## Contributing

Issues and pull requests are welcome: new public sources, better parsing, translations. Please keep to public feeds and APIs, and respect each source's terms.

## License and sources

The code is released under the [MIT License](LICENSE). The data belongs to the respective sources, each with its own license and terms (for example Ransomfeed and Have I Been Pwned under CC BY 4.0, Malpedia under CC BY-SA 4.0, SANS Internet Storm Center data under CC BY-NC-SA 4.0 (non-commercial), the Ransomware Tool and Vulnerability Matrices under CC BY 4.0, MITRE ATT&CK® under its terms of use). The full list, the method and the reliability scoring are on the [About page](https://massan71.github.io/breach-monitor/about.html).

Red Pill is provided as is, without warranty. Verify important findings at the source before acting on them.
