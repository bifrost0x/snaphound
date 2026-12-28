<p align="center"><img src="brand/logo.svg" alt="Snaphound" width="420"></p>

<p align="center"><b>Notices when your backups go bad.</b><br>
Self-hosted inspection of Proxmox Backup Server, Proxmox VE dumps, restic, Kopia, Borg and snapshot directories.</p>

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

Backups fail quietly: a drive was not mounted, a folder was deleted, a file can no longer be read, or something encrypted your data.
Snaphound reads the backups you already have, tells you when one goes bad, and names the last good one.

![The page of a machine after an alarm](docs/screenshots/workload.png)

The backups of a machine are a trail of paw prints, one per day with a backup and the newest on the right. The last
clean one is marked green, and the hound barks as long as something bad comes after it. Drag the ring along the trail
to go back further; the page shows what a restore would bring and what you would lose.

## What it does

**Is the backup there, complete and readable?**

- **Notices missing backups.** Learns how often each machine is backed up and tells you when the next one does not
  arrive. With a list of the machines that should have a backup, it also names those that never had one.
- **Notices deleted and emptied files.** An empty or half-empty backup raises an alarm instead of counting as clean, and
  so does one whose files hold nothing but zeros, or one of an unusual size.
- **Notices dumps that broke off.** A database dump, SQLite file or archive that ends early is a finding.
- **Notices unreadable files.** A backup with files that cannot be read is incomplete, never clean. Once a week it
  compares random files of the newest backup with what the scan saw.
- **Reads the backup server's own check.** A backup that Proxmox Backup Server verified and found damaged is not
  called clean, and you are told when no verification runs at all.
- **Warns before the storage is full.** Estimates from daily readings when a datastore or disk runs out of room.

**Which one is the last good one, and how do you get back to it?**

- **Names the last clean backup** of each machine, lets you download files from it and shows the native command to
  restore all of it.
- **Helps on the day.** After a finding the page of the machine shows where it began, which newer files a restore would
  lose, and what to do in which order. An incident report holds the same as a text file.
- **Has you practise.** Picks a file from a clean backup for you to download and open, and reminds you after half a year.

**Are you told in time?**

- **Alerts** through ntfy, Gotify, Telegram, WhatsApp, a signed webhook, syslog or e-mail, and sends a weekly or monthly
  report. A message names the last clean backup and leads to the page of the machine.
  See [docs/notifications.md](docs/notifications.md).
- **Makes sure that they arrive.** Setting up a channel ends with a test message and the question whether you got it. As
  long as nobody would hear of an alarm, every page says so.
- **Warns before the last clean backup goes.** Learns how long your backup program keeps backups.
- **Reports its own failure.** Sends a regular signal to a monitor of your choice and stops when it does not do its work.
- **Guards the copy elsewhere.** One line in your script lets a copy start only after the newest backups were found clean.
  See [docs/offsite.md](docs/offsite.md).

**Signs of encryption**

- **Finds encryption events.** Compares each backup with the one before it: how much changed, which files lost
  their structure and turned into random data, which were mass-renamed, whether ransom notes appeared.
  Measured on sets of 1,000 documents: an attack is noticed from 50 encrypted files in one night on, fewer in a single night mostly not, and one that was there before the first backup never.
  See [docs/measurements.md](docs/measurements.md).
- **Watches canary files.** A file of your choice that nobody has a reason to change raises the alarm when it does.
- **Looks into virtual machines.** Reads the files inside VM backups on Proxmox Backup Server without mounting them, also
  if they were encrypted on the client.
- **Tests itself.** Once a week it simulates an attack on the index of every clean machine and shows from how many
  encrypted files on an alarm is raised, and where none would be.

**Known malware and search**

- **Finds known malware in old backups.** Scans file contents with YARA rules, ClamAV and SHA-256 lists. About 5,000
  public YARA rules and ClamAV can each be switched on with one click, also later: the newest backup of each machine is
  then checked in full. A hash list added today is matched against every backup already indexed, without reading it
  again. A harmless file that a rule keeps matching goes on a list of
  known files once, by its hash, and is settled in every machine.
- **Asks for a second opinion.** With a key of your own, a finding can be compared with VirusTotal. Off by default; only
  the SHA-256 is sent, never a file.
- **Hunts.** Searches all indexed backups for a hash, a file name or a YARA rule and shows first and last
  occurrence.
- **Points out sensitive data** in the files people write, Office and PDF documents included: private keys, access
  tokens, IBANs and card numbers. The kind, the count and a short excerpt of the place are stored, with the value and all digits around it masked.

![Home with the state of all machines](docs/screenshots/overview.png)

**Under your control**

- **Scans when it suits you.** At any time, or only on certain days and hours. A pause for an hour, a week or until you
  end it is shown on every page. A single machine can be left out of the automatic scans.
- **Scans and checks on request.** One backup, one machine or everything, also during a pause. *Check again* has YARA,
  ClamAV or both look at every file once more, in the newest backup, in all of them or in one that was never scanned.
  Whatever runs can be stopped.

## What it is not

- **Not a boot test.** It does not test whether a system boots from a backup or whether the tables in a database are the
  right ones. It reads files; it does not start machines.
- **Not a guarantee.** A clean verdict means that nothing was found, with the rules loaded and within the measured
  limits.
- **Not a backup program.** It never writes to a repository. It does not create or prune backups, and it does not
  restore whole machines.
- **Not an antivirus for running systems.** It sees what reached a backup, after the backup was made.

## Supported sources

| Source | Access |
| --- | --- |
| Proxmox Backup Server | API with a read-only token; containers, hosts and virtual machines |
| Proxmox VE without a backup server | the `dump` directory of a storage; containers file by file, virtual machines listed |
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

Open `http://<address of the server>:8484`, enter the setup code and create the administrator. The last command needs the
folder of `compose.yaml`; the page shows one that runs from anywhere on the Docker host. The port is open on
every address of the host, without encryption. Behind a reverse proxy on the same host, set
`SNAPHOUND_BIND=127.0.0.1` in `.env`.

The setup then asks one question at a time: where your backups are, how messages reach you, whether to look for known
malware, whether every machine is there, who notices when Snaphound stops, and whether you get a file back. Backups in the
folder from `SNAPHOUND_BACKUPS` are found by themselves; the rest asks for an address and a password or token. Every step
can be left out and done later; *Home* shows what is still open.

![The setup asks how messages reach you](docs/screenshots/setup.png)

The image is `ghcr.io/bifrost0x/snaphound`; `latest` follows the main branch, a version number such as `0.1.1` stays on that release. To build it yourself, clone the
repository, run `make image` and set `SNAPHOUND_IMAGE=snaphound:local` in `.env`. Dockhand can deploy the same file
straight from Git; see [Install](docs/install.md#dockhand).

On Proxmox VE, one block of commands [creates an unprivileged LXC container](docs/install.md#proxmox-ve); `deploy/install.sh` installs a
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
[Notifications](docs/notifications.md) ·
[Copy elsewhere](docs/offsite.md) ·
[Measurements](docs/measurements.md) ·
[Architecture](docs/architecture.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

## Guides

They help without Snaphound too:
[Alert when a Proxmox backup did not run](https://bifrost0x.github.io/snaphound/guides/proxmox-backup-server-missing-backup-alert.html) ·
[Detect encrypted files in restic, Borg and Kopia backups](https://bifrost0x.github.io/snaphound/guides/detect-encrypted-files-in-backups.html) ·
[Find the last clean backup after ransomware](https://bifrost0x.github.io/snaphound/guides/find-last-clean-backup.html) ·
[Notice a half-empty backup](https://bifrost0x.github.io/snaphound/guides/half-empty-backup.html) ·
[What a PBS verify job checks](https://bifrost0x.github.io/snaphound/guides/proxmox-backup-server-verify.html)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
