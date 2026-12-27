# Notice when a backup is suddenly half empty

A common way to lose a backup makes no noise: the drive was not mounted, so the job saved an empty directory and reported success. The good backups before it are then cleaned up on schedule.

## Refuse to start without the data

Check before the backup that the drive is there:

```sh
mountpoint -q /mnt/data || { echo "/mnt/data is not mounted" >&2; exit 1; }
restic backup /mnt/data
```

For a network share that is mounted but empty, test for a file that is always there:

```sh
test -f /mnt/data/.backup-marker || { echo "the data is not there" >&2; exit 1; }
```

## Do not ignore the exit code

restic ends with 3 when it created a backup but could not read some of the files. A script that only looks for a new backup misses that.

```sh
restic backup /mnt/data
case $? in
  0) ;;
  3) echo "backup is incomplete" >&2; exit 3 ;;
  *) echo "backup failed" >&2; exit 1 ;;
esac
```

## Compare the size with the days before

`restic snapshots` has a column with the size and `kopia snapshot list` shows size and number of files. For Borg, `borg info /path/to/repo::archive` names both. On Proxmox Backup Server the size is in the content list of the datastore.

A sudden drop is worth a look. A machine disk hides it, though: the image of a virtual machine keeps its size when the files inside are deleted.

## With Snaphound

Snaphound compares every backup with the one before it. One with at least 20 files that lost 30 % of them raises an alarm, and so does one that is empty or less than half the usual size. Files that could not be read make a backup *Incomplete*, never clean. Inside virtual machines on Proxmox Backup Server it counts the files too, as far as it can [read the file system](../../docs/sources.md#files-in-virtual-machines).

A deletion spread over many days, or of fewer files, raises no alarm. It is free, open source and at an early version: [install it](../../docs/install.md) or read [how it decides](../../docs/detection.md#files-that-disappear).
