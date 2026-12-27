# Get an alert when a Proxmox backup did not run

Proxmox Backup Server reports jobs that ran and failed. A backup that never started leaves nothing on the server to report. To notice it, ask the opposite question: how old is the newest backup of each machine?

A backup stays away without an error when the job was switched off, when a new guest was never added to it, when the host was down at that hour, or when a client's own timer stopped.

## Ask the server for the newest backups

Create a user that may only see the list of backups. On the Proxmox Backup Server, for the datastore `main`:

```sh
proxmox-backup-manager user create monitor@pbs --password 'a long password'
proxmox-backup-manager acl update /datastore/main DatastoreAudit --auth-id monitor@pbs
proxmox-backup-manager cert info | grep Fingerprint
```

On any machine with `proxmox-backup-client` and `jq`, this prints every machine whose newest backup is older than 36 hours, and nothing if all is well:

```sh
export PBS_REPOSITORY='monitor@pbs@pbs.lan:main'
export PBS_PASSWORD='a long password'
export PBS_FINGERPRINT='the fingerprint from above'

proxmox-backup-client snapshot list --output-format json |
  jq -r --argjson hours 36 '
    group_by([."backup-type", ."backup-id"])[]
    | max_by(."backup-time")
    | select(."backup-time" < now - $hours * 3600)
    | "\(."backup-type")/\(."backup-id"): last backup \(."backup-time" | todate)"'
```

Backups in a namespace need `--ns NAME`, one call for each.

## Three traps

- **The check itself can stop.** Let the script report to a monitor that expects a regular signal, such as Healthchecks or Uptime Kuma, and signal only when the command worked and printed nothing. Set `pipefail` in the script, or a failed login looks like good news.
- **A machine without any backup is not in the list.** Compare the list with the guests you have.
- **One limit does not fit all.** A machine that is backed up on weekdays only is overdue every Sunday.

## What a recent backup does not tell

That a backup exists says nothing about what is in it. It can be [half empty](half-empty-backup.md) or hold files that were [encrypted the day before](detect-encrypted-files-in-backups.md).

## With Snaphound

Snaphound reads the same list with a read-only token and learns the usual interval of every machine, including a pause at weekends, so there is no limit to set. It needs four backups before it knows the interval. Machines that should have a backup and have none can be [listed by name](../../docs/detection.md#machines-without-any-backup). It also reads what is inside the backups. It is free, open source and at an early version: [install it](../../docs/install.md) or read [how it decides](../../docs/detection.md#missing-backups).
