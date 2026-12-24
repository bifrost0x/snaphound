<p align="center"><img src="brand/logo.svg" alt="Snaphound" width="420"></p>

<p align="center"><b>Know which backup is clean.</b><br>
Self-hosted inspection of Proxmox Backup Server, restic, Kopia, Borg and snapshot directories.</p>

A backup that runs every night also backs up the night the ransomware ran. Snaphound reads the backups you
already have, snapshot by snapshot, and answers the question that matters on that day: which one is the last
clean one?

![Overview](docs/screenshots/overview.png)

Each workload is a hound that grows with its backups: one stripe per day with a backup, the newest at the head, wider
the more changed. The green collar sits on the last clean one, charred stripes look encrypted, crimson ones hold
malware. Go back in time with the slider to see how many files a backup holds and how many days a restore from it
would lose.

## What it does

- **Finds encryption events.** Compares each snapshot with the one before it: how much changed, which files lost
  their structure and turned into random data, which were mass-renamed, whether ransom notes appeared.
- **Finds known malware in old backups.** Scans file contents with your YARA rules, ClamAV and SHA-256 lists. A
  hash list added today is matched against every snapshot already indexed, without reading the backups again.
- **Hunts.** Searches all indexed snapshots for a hash, a file name or a YARA rule and shows first and last
  occurrence.
- **Names the last clean snapshot** per workload and shows the native command to restore from it.
- **Points out sensitive files**, such as private keys, access tokens, IBANs and card numbers. Only the kind and
  the count are stored, never the value.
- **Notices missing backups.** Learns how often each workload is backed up and tells you when the next one does not
  arrive.
- **Tests itself.** Once a week it simulates an attack on the index of every clean workload and shows from how many
  encrypted files on an alarm is raised, and where none would be.
- **Helps on the day.** After a finding the workload page shows where it began, which newer files a restore would
  lose, and what to do in which order.
- **Alerts** through ntfy, Gotify, Telegram, WhatsApp, a signed webhook or e-mail, and sends a weekly or monthly
  report. See [docs/notifications.md](docs/notifications.md).

![Help after a finding](docs/screenshots/workload.png)

It never writes to a repository. It does not create, prune or restore backups.

## Supported sources

| Source | Access |
| --- | --- |
| Proxmox Backup Server | API with a read-only token; containers, hosts and VM disks |
| restic | local, REST server, S3, B2, SFTP; Azure, Google Cloud Storage and Swift with limits, see the docs |
| Kopia | local, S3, B2, SFTP |
| BorgBackup 1.x | local, SSH |
| Snapshot directories | rsnapshot, `rsync --link-dest`, ZFS `.zfs/snapshot`, Btrfs, Snapper |

[docs/sources.md](docs/sources.md) describes the setup of each one and what has been tested.

## Quick start

```sh
git clone https://github.com/bifrost0x/snaphound && cd snaphound
cp .env.example .env            # set SNAPHOUND_BACKUPS to your repository directory
docker compose up -d --build
docker compose exec snaphound snaphound setup-code
```

Open <http://127.0.0.1:8484>, enter the setup code and create the administrator. The port is bound to the
loopback address until you change `SNAPHOUND_BIND`.

For ClamAV as a second engine set `SNAPHOUND_CLAMD=clamav:3310` in `.env` and start with
`docker compose --profile clamav up -d`.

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
detection, only change analysis. VM disks are checked for encryption patterns only.
[docs/detection.md](docs/detection.md) explains the method and its limits.

## Documentation

[Install](docs/install.md) ·
[Configuration](docs/configuration.md) ·
[Sources](docs/sources.md) ·
[Detection](docs/detection.md) ·
[Architecture](docs/architecture.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
