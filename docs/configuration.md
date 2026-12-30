# Configuration

All settings are environment variables. Sources, rules, users and alert channels are managed in the web
interface.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SNAPHOUND_LISTEN` | `:8484` | address of the web interface |
| `SNAPHOUND_DATA_DIR` | `/var/lib/snaphound` | database, key, tool caches |
| `SNAPHOUND_RUN_DIR` | `/run/snaphound`, in the image `/run/snaphound/work` | files under scan and credentials that a tool needs as a file; use volatile storage. Its contents are deleted on start |
| `SNAPHOUND_ALLOWED_ROOTS` | `/backups` | directories local repositories may be in, separated by `:` |
| `SNAPHOUND_MASTER_KEY` | | base64 key that encrypts stored credentials; replaces the key file |
| `SNAPHOUND_MASTER_KEY_FILE` | `<data>/master.key` | key file, created on first start |
| `SNAPHOUND_PUBLIC_URL` | | external address; used in alerts and accepted as origin. Without it the address for alerts is set in the web interface |
| `SNAPHOUND_SECURE_COOKIES` | on with HTTPS | mark the session cookie `Secure` |
| `SNAPHOUND_TRUSTED_PROXIES` | | comma-separated networks whose `X-Forwarded-For` is believed |
| `SNAPHOUND_TLS_CERT`, `SNAPHOUND_TLS_KEY` | | serve HTTPS directly |
| `SNAPHOUND_SCAN_WORKERS` | `1` | machines scanned at the same time, from 2 to 16. `1` leaves the number to Snaphound: two on a server with at least four cores and 2 GB of memory, otherwise one. A number chosen under *Scans* wins, there 1 is really one |
| `SNAPHOUND_PBS_READERS` | `4` | chunks fetched at the same time from a Proxmox Backup Server for one scan, up to 8; `1` is gentler on the server |
| `SNAPHOUND_SCAN_TIMEOUT` | `12h` | limit for one snapshot |
| `SNAPHOUND_MAX_FILE_SIZE` | `4G` | larger files are not read |
| `SNAPHOUND_ENGINE_MAX_SIZE` | `64M` | larger files are analysed but not passed to YARA and ClamAV |
| `SNAPHOUND_SENSITIVE_DATA` | `true` | look for keys, tokens, IBANs and card numbers |
| `SNAPHOUND_CLAMD` | | `host:port` or socket path of a clamd of your own. Empty means the one of the compose file, `clamav:3310`. Whether ClamAV is used is a switch under *Protection* |
| `SNAPHOUND_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

`compose.yaml` adds `SNAPHOUND_BACKUPS`, `SNAPHOUND_BIND`, `SNAPHOUND_PORT`, `SNAPHOUND_UID`, `SNAPHOUND_GID`
and `SNAPHOUND_RUN_SIZE`; see `.env.example`.

## API

The web interface uses a REST API under `/api/v1`. Create a token under Settings and send it as
`Authorization: Bearer shd_…`. A token has at most the rights its creator has at the moment and stops working when
that account is disabled or deleted. `/api/v1/metrics` serves Prometheus metrics to any token, `/healthz` answers
without one.

| Request | Role | Answer |
| --- | --- | --- |
| `GET /api/v1/scans` | any | the schedule, what is scanned, what waits and why, and the last checks; see [detection.md](detection.md#scans-and-checks-on-request) |
| `PUT /api/v1/scans/window` with `{"window": {"days": [1, 2, 3], "from": "22:00", "to": "06:00", "zone": "Europe/Berlin"}}` | admin | the hours of the automatic scans, 0 is Sunday; `{"window": null}` for any time |
| `POST /api/v1/scans/parallel` with `{"machines": 3}` | admin | how many machines are scanned at the same time, up to 16; 0 leaves it to Snaphound |
| `POST /api/v1/scans/pause` with `{"hours": 4}`, `POST /api/v1/scans/resume` | admin | pauses the automatic scans, 0 until they are resumed |
| `POST /api/v1/scans/now`, `/workloads/{id}/scan`, `/snapshots/{id}/scan` | admin | scans what waits now: all, one machine or one backup |
| `POST /api/v1/snapshots/{id}/stop` | admin | stops the scan of a backup |
| `POST /api/v1/checks`, `/workloads/{id}/check`, `/snapshots/{id}/check` with `{"yara": true, "clamav": true, "all": false}` | admin | checks scanned backups again; `all` takes every backup and not only the newest |
| `POST /api/v1/checks/{id}/stop`, `POST /api/v1/checks/stop` | admin | stops one check or all of them |
| `PUT /api/v1/workloads/{id}` with `{"auto": false}` | admin | leaves a machine out of the automatic scans |
| `POST /api/v1/sources/{id}/gate` | any | whether the newest backups are clean, by status; see [offsite.md](offsite.md) |
| `PUT /api/v1/heartbeat` with `{"url": "…"}` | admin | sets the address of the regular signal, an empty one turns it off; see [notifications.md](notifications.md#if-snaphound-itself-stops) |
| `POST /api/v1/reported` with `{"machine": "…", "since": "2026-01-31T22:00:00Z", "note": "…"}` | admin | reports a machine as compromised from that time on and answers with the last clean backup of every machine of that name; `DELETE /api/v1/workloads/{id}/reported` withdraws it; see [detection.md](detection.md#a-machine-reported-from-outside) |
| `GET /api/v1/workloads/{id}/incident-report` | any | what is known about the trouble of a machine, as a text file; see [detection.md](detection.md#the-incident-report) |
| `GET /api/v1/workloads/{id}/canaries`, `PUT` with `{"paths": ["…"]}` | any, admin | the canary files of a machine; see [detection.md](detection.md#canary-files) |
| `GET /api/v1/expected`, `PUT` with `{"names": ["…"]}` | any, admin | the machines that should have a backup and whether one exists; see [detection.md](detection.md#machines-without-any-backup) |
| `PUT /api/v1/guide/link` with `{"url": "…"}` | admin | the address that messages lead to, an empty one leaves the link out |
| `PUT /api/v1/channels/{id}/arrived` with `{"arrived": true}` | admin | records that a message of the channel was seen to arrive |
| `GET /api/v1/practice`, `POST` with `{"workload_id": 1, "path": "…", "ok": true}` | admin | a file to restore for practice, and how it went; see [detection.md](detection.md#practising-a-restore) |
| `GET /api/v1/known-files`, `PUT` with `{"body": "…"}` | any, admin | the list of known files; the text is one SHA-256 per line with an optional label and replaces the list; see [detection.md](detection.md#known-files) |

Alert channels are described in [notifications.md](notifications.md).

A webhook with a signing secret carries `X-Snaphound-Signature`: the hex HMAC-SHA256 of the request body.
