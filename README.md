# Red Pill

Dashboard che si aggiorna ogni giorno con:

- **Ransomware**: nuove vittime da [ransomware.live](https://www.ransomware.live) e [Ransomfeed](https://ransomfeed.it) (CC BY 4.0), ultimi 7 giorni
- **Nuove CVE**: pubblicate su [NVD](https://nvd.nist.gov) nelle ultime 48 ore, ordinate per CVSS
- **CVE sfruttate**: aggiunte al catalogo [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) negli ultimi 30 giorni
- **Threat intel**: blog di ricerca (Cisco Talos, Unit 42, Check Point Research, SentinelLabs, Microsoft, Google Threat Intelligence, Securelist, ESET, The DFIR Report, Sophos X-Ops, Huntress, Red Canary, CrowdStrike, Proofpoint, Trend Micro, Kaspersky ICS-CERT, Rapid7, Volexity, Sekoia, Project Zero), ultimi 30 giorni
- **Notizie**: BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, SANS ISC, Schneier, The Record, Dark Reading, Red Hot Cyber, Cybersecurity360, blog Ransomfeed, r/netsec, Hacker News (post sulla sicurezza con almeno 100 punti)
- **AI threats**: notizie e report su attacchi che usano l'AI, più il confronto quotidiano degli IoC raccolti e dei domini delle vittime con le firme dei framework di attacco ad agenti AI (ARTEX, CAIRN, PentAGI, HexStrike, CyberStrikeAI e altri) pubblicate da [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections). Una corrispondenza indica una sovrapposizione esatta di indicatori, non la prova che l'attacco sia stato eseguito da un'AI.

## Come funziona

Le API ransomware restituiscono solo le ultime ~100 vittime, quindi lo script tiene uno storico di 30 giorni in `data/victims.json`, aggiornato e salvato dalla Action stessa.

Una GitHub Action (`.github/workflows/update.yml`) gira ogni mattina alle 06:00 ora italiana, esegue `scripts/fetch.py` (solo libreria standard Python) che scrive `site/data.json`, e pubblica la cartella `site/` su GitHub Pages.

Attivazione: Settings → Pages → Source: **GitHub Actions**. Per un aggiornamento manuale: Actions → "Aggiornamento giornaliero" → Run workflow.

In locale: `python3 scripts/fetch.py site/data.json && python3 -m http.server -d site`

## Sezioni

Ransomware, Nuove CVE (con punteggio EPSS), CVE sfruttate (KEV, con EPSS), Advisory (CSIRT Italia/ACN, Microsoft, Fortinet, Cisco, Palo Alto, Ivanti), IoC (Feodo Tracker; ThreatFox e URLhaus con chiave), Data breach (Have I Been Pwned), Threat intel, Notizie, Statistiche.

## Watchlist e alert email

Modifica `watchlist.txt` (un termine per riga). Le corrispondenze appaiono in alto nella dashboard.

Per ricevere un'email solo con le **nuove** corrispondenze, aggiungi in Settings → Secrets and variables → Actions:

| Secret | Esempio |
|---|---|
| `SMTP_HOST` | `smtp.gmail.com` |
| `SMTP_PORT` | `587` (facoltativo) |
| `SMTP_USER` | il tuo indirizzo |
| `SMTP_PASS` | password per app (per Gmail: myaccount.google.com/apppasswords) |
| `ALERT_EMAIL_TO` | destinatario |
| `SMTP_FROM` | mittente (facoltativo) |

In alternativa Telegram: `TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_ID`.

## Chiavi facoltative (tutte gratuite)

| Secret | Attiva | Dove si ottiene |
|---|---|---|
| `ABUSECH_AUTH_KEY` | ThreatFox, URLhaus, MalwareBazaar | https://auth.abuse.ch/ |
| `VULNCHECK_API_TOKEN` | VulnCheck KEV | https://vulncheck.com/ (account community) |
| `OTX_API_KEY` | AlienVault OTX (pulse delle fonti che segui) | https://otx.alienvault.com/ |
| `PHISHTANK_APP_KEY` | PhishTank più affidabile | https://phishtank.org/ |

Senza chiavi queste fonti vengono saltate e il resto funziona.

## Certificati (crt.sh)

Metti i tuoi domini in `domains.txt` (uno per riga): la scheda Certificates mostra i certificati emessi negli ultimi 7 giorni per quei domini e sottodomini, utile per scoprire domini di phishing o servizi esposti.

## IoC abuse.ch

ThreatFox e URLhaus richiedono una chiave gratuita da https://auth.abuse.ch/ : salvala come secret `ABUSECH_AUTH_KEY`.

## Watchlist personale

Chiunque usi la dashboard può crearsi una watchlist propria: nel pannello Watchlist clicca **edit**, scrivi un termine per riga (vendor, prodotti, la tua azienda, i fornitori) e salva. La lista resta solo nel browser e non viene inviata da nessuna parte. Gli alert email e Telegram usano invece `watchlist.txt` del repository: per averli sui propri termini basta fare un fork.

## Licenza e fonti

Il codice è rilasciato con licenza [MIT](LICENSE). I dati restano delle rispettive fonti, ognuna con la propria licenza e i propri termini (per esempio Ransomfeed e Have I Been Pwned in CC BY 4.0, Malpedia in CC BY-SA 4.0, MITRE ATT&CK secondo i suoi termini d'uso). L'elenco completo, il metodo e il calcolo dell'attendibilità sono nella pagina [About](https://massan71.github.io/breach-monitor/about.html).
