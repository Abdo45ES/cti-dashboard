# CTI Dashboard

A self-hosted cyber threat intelligence dashboard. The backend pulls malicious IP addresses from AbuseIPDB and abuse.ch Feodo Tracker, classifies and geolocates them, and keeps a copy of the CISA Known Exploited Vulnerabilities catalog. The React front end shows the results and gives an analyst tools to look up, block and report on indicators. New detections reach the browser over Socket.IO, so the page updates without a refresh.

Stack: Node.js, Express, Socket.IO, MongoDB (optional), React 18, Vite, Recharts and d3-geo. It was built and tested for Kali Linux and runs on any Linux or macOS machine with Node.js 18 or newer.

![Overview page](docs/screenshots/overview.png)

<sub>The screenshots use sample data. All IP addresses in them come from the RFC 5737 documentation ranges.</sub>

## Features

- An overview page with counts of tracked, critical and blocked hosts and exploited CVEs, a 24-hour activity chart, and breakdowns by activity type, hosting country, severity, feed and network.
- An indicators table with search, filters for severity, source and status, sortable columns and a detail panel for each address.
- A blocklist. Any indicator can be marked as blocked, and the list downloads as a plain text file for a firewall or SIEM.
- A live event log of feed pulls, detections, lookups and blocklist changes, with pause and filtering.
- A world map of where the listed hosts are hosted, coloured by severity.
- IP reputation lookups that query AbuseIPDB, VirusTotal and geolocation together and return a verdict.
- WHOIS lookups for IP addresses and domains through RDAP.
- A bulk scanner for up to 10 addresses at a time, with CSV export.
- A vulnerabilities page for the CISA KEV catalog, with search and a filter for CVEs linked to ransomware.
- Threat pulses from your AlienVault OTX subscriptions.
- Alerts when a feed lists a new critical host.
- A PDF report and a CSV export of all indicators.
- A sources page with the status, last error and API usage of each feed.

## Data sources

| Source | Used for | API key | Free tier limits |
|---|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com) | Blacklist of reported IPs, per-IP checks, activity categories | Yes, free | 1,000 checks a day; blacklist downloads are limited to a few a day |
| [Feodo Tracker](https://feodotracker.abuse.ch) (abuse.ch) | Botnet command-and-control servers | No | |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities with confirmed exploitation | No | |
| [VirusTotal](https://www.virustotal.com) | Multi-engine verdicts in IP lookups | Yes, free | 4 requests a minute, 500 a day |
| [AlienVault OTX](https://otx.alienvault.com) | Community threat pulses | Yes, free | |
| [ip-api.com](https://ip-api.com) | Geolocation and ISP data | No | Non-commercial use, HTTP only |
| [RDAP](https://about.rdap.org) via rdap.org | Registration data for WHOIS lookups | No | |

The dashboard works without any keys. In that case it shows the Feodo Tracker and CISA KEV data, and the pages that need a key say which one is missing.

## How it works

```mermaid
flowchart LR
    A[AbuseIPDB blacklist] --> S
    F[Feodo Tracker] --> S
    K[CISA KEV] --> S
    S[Express backend] <--> DB[(MongoDB or JSON files)]
    S -- REST and Socket.IO --> UI[React dashboard]
    UI -- lookups, WHOIS, bulk scans --> S
    S -- on demand --> X[VirusTotal, OTX, RDAP, ip-api.com]
```

The backend polls the feeds on a schedule that fits inside the free API quotas:

| Job | Interval |
|---|---|
| Feodo Tracker C2 list | every 30 minutes |
| CISA KEV catalog | every 12 hours |
| AbuseIPDB blacklist (100 hosts) | every 6 hours, and the time of the last pull survives restarts |
| Classification of new AbuseIPDB hosts | 30 at start-up, then 5 every 5 minutes |
| Geolocation of new hosts | batches of up to 100, checked every 5 seconds |

Each host gets a risk score from 0 to 100. Hosts from AbuseIPDB use its abuse confidence score. Feodo Tracker C2 servers score 95 while online and 75 once offline. The severity bands are Critical (90 to 100), High (70 to 89), Medium (40 to 69) and Low (below 40).

The activity type comes from the categories in the host's AbuseIPDB reports from the last 30 days. The most frequent category wins, and the generic "Hacking" and "Brute-Force" categories count for less because reporters add them to almost everything. Hosts that have not been checked yet show as "Pending classification".

The front end never calls the backend across origins. Vite proxies `/api` and `/socket.io` to the backend, so there is no CORS setup.

## Getting started

You need Node.js 18 or newer, npm and git. MongoDB is optional.

```bash
git clone https://github.com/Abdo45ES/cti-dashboard.git
cd cti-dashboard
bash setup.sh            # installs packages and creates backend/.env
nano backend/.env        # paste your API keys
bash start.sh
```

`start.sh` starts the backend on port 5000 and the dashboard on http://localhost:5173, then opens the dashboard in your browser. Ctrl+C stops both. If the packages or `backend/.env` are missing, `start.sh` runs `setup.sh` first.

Free API keys:

- AbuseIPDB: https://www.abuseipdb.com/account/api
- VirusTotal: https://www.virustotal.com/gui/my-apikey
- AlienVault OTX: https://otx.alienvault.com/api

### Storage

If MongoDB is running (`sudo systemctl start mongod`), indicators and alerts go to the `pro_threats` and `pro_alerts` collections of the `cti_dashboard` database. If it isn't, the backend prints a warning and keeps the same data in `backend/data/*.json`. Set `STORAGE=file` in `backend/.env` to skip MongoDB on purpose.

## Configuration

All settings live in `backend/.env`. `backend/.env.example` lists them with comments.

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `5000` | Backend port |
| `HOST` | `127.0.0.1` | Address the backend listens on |
| `MONGODB_URI` | | MongoDB connection string; leave empty for JSON storage |
| `ABUSEIPDB_KEY` | | AbuseIPDB API key |
| `VIRUSTOTAL_KEY` | | VirusTotal API key |
| `ALIENVAULT_KEY` | | AlienVault OTX API key |
| `AUTO_BLOCK_SCORE` | `0` (off) | Add new hosts at or above this score to the blocklist automatically |
| `BLACKLIST_LIMIT` | `100` | Hosts taken from each AbuseIPDB blacklist pull |
| `BLACKLIST_HOURS` | `6` | Hours between blacklist pulls |
| `ENRICH_DAILY_CAP` | `450` | AbuseIPDB checks a day spent on classification |
| `CHECK_DAILY_CAP` | `900` | AbuseIPDB checks a day in total, lookups included |
| `MAX_THREATS` | `2000` | Oldest unblocked indicators are dropped past this number |
| `STORAGE` | | Set to `file` to skip MongoDB |

## API

The backend serves JSON under `/api`.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Feed status, storage type and API budget |
| GET | `/api/stats` | Counts and breakdowns used by the overview page |
| GET | `/api/threats` | All tracked indicators, newest first |
| POST | `/api/threats/:ip/block` | Add an indicator to the blocklist |
| POST | `/api/threats/:ip/unblock` | Remove an indicator from the blocklist |
| DELETE | `/api/threats/:ip` | Stop tracking an indicator |
| GET | `/api/alerts` | Recent alerts |
| POST | `/api/alerts/ack` | Acknowledge one alert (`{"id": "..."}`) or all of them |
| GET | `/api/log` | Recent events |
| POST | `/api/lookup` | Reputation lookup for `{"ip": "..."}` |
| POST | `/api/lookup/track` | Look up an IP and add it to the tracked indicators |
| POST | `/api/bulk` | Scan `{"ips": [...]}`, up to 10 addresses |
| GET | `/api/whois/:target` | RDAP lookup for an IP address or domain |
| GET | `/api/kev?q=&ransomware=1` | Search the CISA KEV catalog |
| GET | `/api/pulses` | AlienVault OTX pulses |
| POST | `/api/refresh` | Pull the feeds now (the blacklist still respects its interval) |
| GET | `/api/export/threats.csv` | All indicators as CSV |
| GET | `/api/export/blocklist.txt` | Blocked addresses, one per line |
| GET | `/api/report.pdf` | PDF report |

Socket.IO events: `changed` when indicators change, `alert` for new alerts and `log` for new events.

## Project structure

```
cti-dashboard/
├── backend/
│   ├── server.js          API, feed polling, storage, alerts and the PDF report
│   ├── package.json
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── App.jsx        all dashboard pages
│   │   ├── index.css
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js     dev server and proxy to the backend
├── docs/screenshots/
├── setup.sh
└── start.sh
```

## Screenshots

Indicators table:

![Indicators](docs/screenshots/indicators.png)

Threat map:

![Threat map](docs/screenshots/threat-map.png)

IP reputation lookup:

![IP lookup](docs/screenshots/ip-lookup.png)

## Limitations

- Blocking only adds the address to the dashboard's blocklist and its export. Nothing is pushed to a firewall.
- The country shown for a host is where the server is hosted. It does not tell you who operates it.
- The free AbuseIPDB blacklist only returns hosts with a confidence score of 100, so most AbuseIPDB indicators come in as Critical.
- The free API quotas limit how many hosts get classified each day.
- The backend has no login and listens on 127.0.0.1 by default. It is meant for one analyst machine and should not be exposed to a network as it is.

## Author

Abdelrahman Elsayed Ahmed ([@Abdo45ES](https://github.com/Abdo45ES))
