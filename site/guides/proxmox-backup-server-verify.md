# What a verify job on Proxmox Backup Server checks, and what not

A verify job reads the chunks of a backup and compares them with their checksums. It finds data that was damaged on the storage of the backup server. It does not know whether the data was any good when it arrived.

## Set one up

In the interface: *Datastore → Verify Jobs → Add*. Or on the command line, for the datastore `main`, every Saturday, checking each backup again after 30 days:

```sh
proxmox-backup-manager verify-job create weekly --store main --schedule 'sat 03:00' --outdated-after 30
proxmox-backup-manager verify-job list
```

Without a repeat a backup is checked once and never again, although disks fail later.

## What it covers

| Question | Verify job |
| --- | --- |
| Is the stored data still what the client sent? | yes |
| Are all chunks there? | yes |
| Did last night's backup run at all? | no |
| Was a drive missing during the backup? | no |
| Were the files encrypted by ransomware before the backup? | no |
| Does the machine boot from it? | no |

Files that were encrypted before the backup pass every check: they are stored exactly as they were sent.

## Close the gaps

- **Did it run?** Ask for the [age of the newest backup](proxmox-backup-server-missing-backup-alert.md).
- **Is everything in it?** Watch for a [sudden drop](half-empty-backup.md).
- **Is the content good?** Compare each backup [with the one before it](detect-encrypted-files-in-backups.md).
- **Does it boot?** Only a test restore tells. Do one now and then, on a network of its own.

## With Snaphound

Snaphound takes over the first three. It reads the result of the verify job as well: a backup that failed it does not count as clean, and you are told when no job is set up. It does not run test restores, so keep doing those.

It uses a [read-only token](../../docs/sources.md#proxmox-backup-server). It is free, open source and at an early version: [install it](../../docs/install.md) or read [what it detects](../../docs/detection.md).
