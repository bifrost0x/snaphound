# Sources

Use credentials that can only read. Snaphound opens repositories without locks, but a read-only credential is
what guarantees it.

*Connect a backup* searches the folders in `SNAPHOUND_ALLOWED_ROOTS`, four levels deep, and lists the repositories and
snapshot directories in them. Links are not followed. The search only reads names and, for Borg, its
configuration file. Everything else is asked for step by step; what is rarely needed is under *More options*.

Choosing a kind instead asks, for a backup in a folder, which folder it is. Snaphound lists the folders below
`SNAPHOUND_ALLOWED_ROOTS` one level at a time and says for each whether it holds backups or a repository; only the
names of folders are read for this. A folder it does not recognise can still be taken, and a path can be entered by
hand. With Docker the folders are those below `SNAPHOUND_BACKUPS`.

*Machines → Connected backups* tells whether Snaphound's own access could delete backups. It is known for Proxmox
Backup Server, from the rights of the token, and for local directories. For everything else it cannot be told without trying, so the page
says that. It does not tell what other users of the storage may do.

The first sync queues the newest snapshots of each machine up to the backfill you choose; older ones are listed
as skipped. The first scan reads everything, later ones only what changed.

## Proxmox Backup Server

The interface has the commands ready to copy: *Connect a backup → Proxmox Backup Server → No read-only token yet?* They
find the datastore themselves and ask which one if there are several, create the user `snaphound@pbs` and the token
`read`, give both read access to that one datastore and print the token ID and the secret. A token never
has more rights than its user, so **both** need the role. Running them again is safe; the secret of a token that exists
is not shown a second time.

By hand it is the same. The name of the datastore, here `main`, is the only thing to change; with a name that does not
exist Proxmox Backup Server accepts the rights without a word and the token then reads nothing:

```sh
proxmox-backup-manager datastore show main
proxmox-backup-manager user create snaphound@pbs
proxmox-backup-manager user generate-token snaphound@pbs read
proxmox-backup-manager acl update /datastore/main DatastoreReader --auth-id 'snaphound@pbs'
proxmox-backup-manager acl update /datastore/main DatastoreReader --auth-id 'snaphound@pbs!read'
proxmox-backup-manager acl update /system/tasks Audit --auth-id 'snaphound@pbs'
proxmox-backup-manager acl update /system/tasks Audit --auth-id 'snaphound@pbs!read'
proxmox-backup-manager cert info | grep Fingerprint
```

The two lines with `/system/tasks` are optional and read-only as well. With them Snaphound sees the tasks of the server
and reports a backup, prune, sync, verify or garbage collection that failed. Without them it reports none, and nothing
else changes. A token set up with an earlier version lacks this right; run the two lines once to add it.

The address and the token are all you enter. Snaphound fetches the certificate and shows its fingerprint, which you
compare with the one from the last command or from *Dashboard → Show Fingerprint*. The token is sent only after that. The
datastores the token may read are then offered in a list.

- A machine is listed with its ID and, behind it, its name: `vm/121 · webserver`. The name is the first line of the
  notes of the group or, without those, of the newest backup, where Proxmox VE writes the name of the guest. The gate
  for copies accepts the ID alone as before.
- Container and host backups are read file by file, in both archive formats.
- A virtual machine is read in two ways. One compares the disks by block and reads block contents only when an unusual
  share of them changed. The other holds the files inside the disks; see below. *Home* and *Machines* list it once,
  with the worse result of the two, and its page links to the comparison of the disks. Both halves go by the name of
  the machine, and *Findings* lists what either of them found under it.
- Host backups that hold file archives and disk images are read for the files only. Those with nothing but disk
  images are listed as a machine of their own.
- Hard links are listed once, under the name that holds the data.
- Client-side encrypted backups are read if the source has their key, and skipped otherwise. The key is stored
  encrypted like the other credentials. Whoever takes over Snaphound can then read those backups; without the key
  that is not possible. Backups encrypted with another key are skipped.
- While Snaphound reads a virtual machine or an encrypted backup, the server does not prune that snapshot.

### Files in virtual machines

Read are ext2, ext3, ext4, XFS, NTFS and FAT, on partitions, whole disks and plain LVM volumes. Nothing is mounted and
no helper machine is started. The disks come from the guests, so a separate process without credentials parses them. On
kernels with Landlock it cannot open files (Linux 5.13) or TCP connections (6.7) either.

- LUKS, BitLocker, Btrfs, ZFS, exFAT, software RAID and thin LVM volumes cannot be read. If a machine has such a volume
  next to readable ones, its snapshots are *Incomplete*; if it has nothing else, they are skipped with the reason.
- A file system that was in use during the backup is read as it is on disk, without replaying its journal. Files written
  in the last seconds may be missing or damaged. The QEMU guest agent avoids that.
- On NTFS, files that are only a pointer to their content (deduplicated, compressed with CompactOS, kept in the cloud)
  and alternate data streams are not listed. EFS-encrypted files count as unread.
- The first scan reads all files, which takes long for large machines. Later ones read the directory of each file system
  and the files that changed.

Sources from before this option compare blocks only. Change *Virtual machines* in the source to read the files too.

## Proxmox VE without a backup server

Backups that Proxmox VE writes itself, with *Datacenter → Backup* or `vzdump`, are files in the `dump` directory of a
storage. Snaphound reads it on this server, where the search finds it by the names of the files, or over SFTP straight
from the Proxmox host, where the default storage keeps it in `/var/lib/vz/dump`. See
[Folders on another machine](#folders-on-another-machine). Every container and every virtual machine becomes a machine, `ct/101` or
`vm/200`, with the name from the log vzdump writes beside the archive.

| Archive | What Snaphound does |
| --- | --- |
| Container, `.tar`, `.tar.gz`, `.tar.zst` | reads it file by file, like any other backup of files |
| Container, `.tar.lzo` | lists it; lzo is not read. Choose zstd or gzip in the backup job |
| Virtual machine, `.vma` in any packing | lists it. The disks inside are not read |

A listed backup counts for the checks that need no content: a backup that is missing when one was due, a backup of
less than half or more than twice the usual size, and the list of machines that should have a backup. It gets no
verdict, and the page says that it was not read. To have the disks of virtual machines checked, back them up to a
Proxmox Backup Server.

An archive is one packed stream, so every scan unpacks it once to list the files and a second time to read the ones
that changed. Plan for the time `zstd -d` needs for the archive, twice. A container archive that ends early cannot be
listed; its scan fails and raises the alert for a backup that could not be scanned. The time of a backup is when its
file was last written, which is when vzdump finished it. A file that was copied without its time counts by the time in
its name, read in the time zone of Snaphound.

## restic

The location is what you would pass to `restic -r`, for example `/backups/restic`, `rest:https://nas:8000/host/`,
`s3:https://s3.example.com/bucket` or `sftp:user@nas:/srv/restic`. User names and passwords have their own fields.

Azure, Google Cloud Storage and Swift locations are accepted, but the interface has no fields for their
credentials. They work only where the tool finds credentials without environment variables.

## Kopia

Snaphound connects read-only and under its own name, so it never becomes the maintenance owner. For an S3
endpoint without TLS write `http://host:port`. A Kopia repository server is not supported; connect to the storage.

## BorgBackup

Borg 1.x. Archives are grouped into machines by their name without the trailing date. For SSH restrict the key
on the server:

```
command="borg serve --append-only --restrict-to-repository /srv/borg/nas",restrict ssh-ed25519 AAAA… snaphound
```

Hard links are read and listed once, under the name that holds the data.

## Snapshot directories

Every direct subdirectory is one snapshot. The time comes from the name (`daily-2026-11-01`) or, failing that,
from the modification time. Symbolic links are not followed. Names that start with a dot or `_delete.` are ignored.

Snapshots are recognised by the modification time of their directory, because names such as rsnapshot's `daily.0` or
a number per weekday are handed on. If the newest snapshot is written again under the same dated name, it is scanned
again; an older one is reported as not scanned. A backup that leaves the directory's own time alone goes unnoticed,
so do not write to finished snapshots. Snapper snapshots are recognised by their number. rsnapshot sets it after every backup. Plain `rsync -a` copies it from the source instead, so two
snapshots can end up with the same time; the source then reports an error rather than guess. Use names with a date,
or run `touch` on the directory after each backup.

An empty root is reported as an error, because a missing mount looks the same.

## Folders on another machine

Snapshot directories and Proxmox VE dumps can be on a NAS or another server. Choose *On another machine (SFTP)*, compare
the fingerprint of the machine with the one it prints itself, sign in and pick the folder from the list. Nothing is
installed there and nothing has to be mounted; the machine needs SSH with SFTP, as every Linux server and most NAS
systems have.

A login that can only read is enough. With OpenSSH, put the public key of an SSH key made for Snaphound into the
`authorized_keys` of a user who may read the backups, with this in front:

```
restrict,command="internal-sftp -R" ssh-ed25519 AAAA… snaphound
```

- The host key is stored with the source. If the machine shows another one, the login is not sent.
- The SSH key must not have a passphrase. A password works as well, also where the system asks for it in a dialogue.
- SFTP does not tell when a file was last changed in secret. A file whose content was replaced while size and
  modification time stayed the same is noticed on this server, but not over SFTP. The same goes for whether Snaphound
  could delete the backups.
- If the snapshots are rotated while one is read, its scan ends with an error and is repeated.
- Every new or changed file travels over the network once. For large backups over a slow line, run Snaphound where the
  backups are.

A share that is mounted on the host with NFS or SMB is a folder on this server; hand it to the container like any other.

## Unreachable sources

When a source cannot be read, one alert of severity high goes out and its scans wait. It is tried again every five
minutes until it answers. Meanwhile nobody knows whether backups are missing there, so none are reported.

## SSH host keys

SSH and SFTP sources need the server's host keys. Paste **all** lines that `ssh-keyscan nas` prints and compare
the fingerprints with the server's own. Unknown or changed keys are refused. restic, Borg
and Kopia all connect with the `ssh` of the system, which also verifies post-quantum host keys (`ssh-mldsa44-ed25519`).
Folders on another machine show the fingerprint while you connect them, so nothing has to be pasted.

## What has been tested

`test/e2e` runs against real repositories in containers:

| Source | Automated test |
| --- | --- |
| PBS | container and host archives in both formats, VM disks by block and by file (ext4), backups encrypted with a key and with a password-protected key, wrong token and fingerprint |
| restic | local, REST server with a private CA, S3 gateway, SFTP |
| Kopia | local, S3 gateway, SFTP |
| Borg | local, SSH |
| Directories | local, SFTP with a key that may only read |
| Proxmox VE dump directory | not in `test/e2e`; unit tests with archives made in the test, in all three packings, and over SFTP |

The other file systems are tested with images made by the systems' own tools (`hack/diskimages.sh`), not with backups of real
machines. Not tested: B2, Azure, Google Cloud Storage, Swift, PBS namespaces against a real server.
