<p align="center"><img src="brand/logo.svg" alt="Snaphound" width="420"></p>

<p align="center"><b>Know which backup is clean.</b><br>
Self-hosted inspection of Proxmox Backup Server, restic, Kopia, Borg and snapshot directories.</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="https://bifrost0x.github.io/snaphound/">Website</a> ·
  <a href="docs/install.md">Install</a> ·
  <a href="docs/detection.md">How it detects</a> ·
  <a href="https://github.com/bifrost0x/snaphound/discussions">Discussions</a>
</p>

<p align="center">
  <a href="https://github.com/bifrost0x/snaphound/releases"><img src="https://img.shields.io/github/v/release/bifrost0x/snaphound?display_name=tag&sort=semver" alt="Latest release"></a>
  <a href="https://github.com/bifrost0x/snaphound/actions/workflows/ci.yml"><img src="https://github.com/bifrost0x/snaphound/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2ea44f" alt="Apache 2.0 license"></a>
  <a href="https://github.com/bifrost0x/snaphound/pkgs/container/snaphound"><img src="https://img.shields.io/badge/container-GHCR-2496ED?logo=docker&logoColor=white" alt="Image on the GitHub Container Registry"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/bifrost0x/snaphound?logo=go&logoColor=white" alt="Go version from go.mod"></a>
  <img src="https://img.shields.io/badge/telemetry-none-2ea44f" alt="No telemetry">
</p>

A backup that runs every night also backs up the night the ransomware ran. Snaphound reads the backups you
already have, snapshot by snapshot, and answers the question that matters on that day: which one is the last
clean one?

![The start page after an alarm](docs/screenshots/overview.png)

The backups of a machine are a trail of paw prints, one per day with a backup and the newest on the right. The hound
stands at the last clean one, marked green, and points when something bad comes after it. Drag the ring along the trail
to go back further; the page shows what a restore would bring and what you would lose.

## What it does

- **Finds encryption events.** Compares each snapshot with the one before it: how much changed, which files lost
  their structure and turned into random data, which were mass-renamed, whether ransom notes appeared.
- **Looks into virtual machines.** Reads the files inside VM backups on Proxmox Backup Server without mounting them, also
  if they were encrypted on the client.
- **Notices deleted files.** An empty or half-empty backup raises an alarm instead of counting as clean.
- **Finds known malware in old backups.** Scans file contents with YARA rules, ClamAV and SHA-256 lists. About 5,000
  public YARA rules can be switched on with one click. A hash list added today is matched against every snapshot
  already indexed, without reading the backups again. A harmless file that a rule keeps matching goes on a list of
  known files once, by its hash, and is settled in every machine.
- **Hunts.** Searches all indexed snapshots for a hash, a file name or a YARA rule and shows first and last
  occurrence.
- **Names the last clean snapshot** per machine, lets you download files from it and shows the native command to restore
  all of it.
- **Points out sensitive files**, such as private keys, access tokens, IBANs and card numbers. The kind, the
  count and a short excerpt of the place are stored, with the value and all digits around it masked.
- **Notices missing and incomplete backups.** Learns how often each machine is backed up and tells you when the next one
  does not arrive, or when files in it cannot be read.
- **Reads backups back.** Once a week it compares random files of the newest backup with what the scan saw.
- **Tests itself.** Once a week it simulates an attack on the index of every clean machine and shows from how many
  encrypted files on an alarm is raised, and where none would be.
- **Helps on the day.** After a finding the page of the machine shows where it began, which newer files a restore would
  lose, and what to do in which order.
- **Warns before the last clean backup goes.** Learns how long your backup program keeps backups.
- **Guards the copy elsewhere.** One line in your script lets a copy start only after the newest backups were found clean.
  See [docs/offsite.md](docs/offsite.md).
- **Reports its own failure.** Sends a regular signal to a monitor of your choice and stops when it does not do its work.
- **Alerts** through ntfy, Gotify, Telegram, WhatsApp, a signed webhook or e-mail, and sends a weekly or monthly
  report. See [docs/notifications.md](docs/notifications.md).

![Help after a finding](docs/screenshots/workload.png)

It never writes to a repository. It does not create or prune backups, and it does not restore whole machines.

## Supported sources

| Source | Access |
| --- | --- |
| Proxmox Backup Server | API with a read-only token; containers, hosts and virtual machines |
| restic | local, REST server, S3, B2, SFTP; Azure, Google Cloud Storage and Swift with limits, see the docs |
| Kopia | local, S3, B2, SFTP |
| BorgBackup 1.x | local, SSH |
| Snapshot directories | rsnapshot, `rsync --link-dest`, ZFS `.zfs/snapshot`, Btrfs, Snapper |

[docs/sources.md](docs/sources.md) describes the setup of each one and what has been tested.

## Quick start

Docker Compose on Linux, `amd64` or `arm64`:

```sh
mkdir snaphound && cd snaphound
curl -fsSLO https://raw.githubusercontent.com/bifrost0x/snaphound/main/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/bifrost0x/snaphound/main/.env.example
# set SNAPHOUND_BACKUPS in .env to the directory with your repositories
docker compose up -d
docker compose exec snaphound snaphound setup-code
```

Open <http://127.0.0.1:8484>, enter the setup code and create the administrator. The last command needs the folder of
`compose.yaml`; the page shows one that runs from anywhere on the Docker host. The port is bound to the
loopback address until you change `SNAPHOUND_BIND`.

*Connect a backup* lists what was found in the folder from `SNAPHOUND_BACKUPS`; the rest asks for an address and a
password or token. To look for known malware from the first scan on, turn that on under *Protection* before. For ClamAV
set `SNAPHOUND_CLAMD=clamav:3310` in `.env` and start with `docker compose --profile clamav up -d`.

The image is `ghcr.io/bifrost0x/snaphound`; `latest` follows the newest release. To build it yourself, clone the
repository, run `make image` and set `SNAPHOUND_IMAGE=snaphound:local` in `.env`. Dockhand can deploy the same file
straight from Git; see [Install](docs/install.md#dockhand).

On Proxmox VE, `deploy/proxmox-lxc.sh` creates an unprivileged LXC container; `deploy/install.sh` installs a
hardened systemd service on Debian 13. See [docs/install.md](docs/install.md).

## Verdicts

| Verdict | Meaning |
| --- | --- |
| Clean | every file within the size limit was read, and nothing was found |
| Suspicious | the changes look like an encryption event, or its files are still in the snapshot |
| Infected | a file matches a signature or a hash list |
| Incomplete | nothing was found, but some files could not be read or checked |

"Clean" is only as good as the rules you load: without YARA rules, ClamAV or hash lists there is no malware
detection, only change analysis. Inside virtual machines not every file system can be read; what cannot is never called
clean.
[docs/detection.md](docs/detection.md) explains the method and its limits, [docs/measurements.md](docs/measurements.md)
how it did on real systems and simulated attacks.

## Documentation

[Install](docs/install.md) ·
[Configuration](docs/configuration.md) ·
[Sources](docs/sources.md) ·
[Detection](docs/detection.md) ·
[Copy elsewhere](docs/offsite.md) ·
[Measurements](docs/measurements.md) ·
[Architecture](docs/architecture.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
