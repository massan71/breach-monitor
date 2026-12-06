# Breach Monitor

Dashboard che si aggiorna ogni giorno con:

- **Ransomware**: nuove vittime da [ransomware.live](https://www.ransomware.live) e [Ransomfeed](https://ransomfeed.it) (CC BY 4.0), ultimi 7 giorni
- **Nuove CVE**: pubblicate su [NVD](https://nvd.nist.gov) nelle ultime 48 ore, ordinate per CVSS
- **CVE sfruttate**: aggiunte al catalogo [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) negli ultimi 30 giorni
- **Threat intel**: blog di ricerca (Cisco Talos, Unit 42, Check Point Research, SentinelLabs, Microsoft, Google Threat Intelligence, Securelist, ESET, The DFIR Report, Sophos X-Ops), ultimi 30 giorni
- **Notizie**: BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, CISA Advisories

## Come funziona

Le API ransomware restituiscono solo le ultime ~100 vittime, quindi lo script tiene uno storico di 30 giorni in `data/victims.json`, aggiornato e salvato dalla Action stessa.

Una GitHub Action (`.github/workflows/update.yml`) gira ogni mattina alle 06:00 ora italiana, esegue `scripts/fetch.py` (solo libreria standard Python) che scrive `site/data.json`, e pubblica la cartella `site/` su GitHub Pages.

Attivazione: Settings → Pages → Source: **GitHub Actions**. Per un aggiornamento manuale: Actions → "Aggiornamento giornaliero" → Run workflow.

In locale: `python3 scripts/fetch.py site/data.json && python3 -m http.server -d site`
