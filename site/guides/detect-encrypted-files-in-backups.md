# Detect encrypted files in restic, Borg and Kopia backups

A backup program saves what it finds. If ransomware encrypted the files in the afternoon, the backup of that night runs without an error and holds the encrypted files. The signs are in the difference between two backups.

## Compare two backups by hand

With restic, take the IDs from `restic snapshots`:

```sh
restic snapshots
restic diff 37a929ca edd85eb2 | tail -n 9
```

With Borg and Kopia:

```sh
borg diff /path/to/repo::monday tuesday
kopia snapshot list
kopia diff OLDER-ID NEWER-ID
```

This is what 120 encrypted files among 200 look like in restic:

```
Files:         121 new,   120 removed,     0 changed
```

## What to look for

- **As many files gone as new ones appeared.** They were renamed, often with one extension added to all of them.
- **Far more changes than usual.** Compare with an ordinary day; a system upgrade changes many files too.
- **The same new file in many directories**, with a name such as `HOW_TO_DECRYPT.txt`.
- **The backup grew more than the data.** Encrypted data cannot be compressed or deduplicated.

`restic find` searches all backups for a name and shows in which ones it occurs:

```sh
restic find '*.lockbit'
restic find 'HOW_TO_*'
```

## Why names are not enough

Some programs encrypt files in place and leave their names alone. The difference then only lists changed files. To tell, look at the content: a text file that is random data today was encrypted. Compressed formats such as JPEG, ZIP and Office files look nearly random to begin with, so for those you have to check whether the file still has its header.

## With Snaphound

Snaphound does this comparison after every backup, for restic, Borg, Kopia, Proxmox Backup Server and snapshot directories. It opens repositories read-only.

In our [measurements](../../docs/measurements.md#attacks) with 1,000 documents most variants of an attack raised an alarm from 50 encrypted files in one night on. 5, 10 and 20 files in a single night mostly went unnoticed, and an attack from before the first backup always did. Those attacks were scripts, not real ransomware. A [canary file](../../docs/detection.md#canary-files) helps against small ones.

It is free, open source and at an early version: [install it](../../docs/install.md) or read [how it detects](../../docs/detection.md#change-analysis).
