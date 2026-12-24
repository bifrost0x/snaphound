# Measurement plan

Written before the first run. Criteria are not changed afterwards; deviations go into the results.

Program: commit 5c52660 with default thresholds. Rules: YARA Forge Core as offered on the page *Rules*, ClamAV with
its current signatures. The release of both is noted with the results.

## Data

| Set | Content | Use |
| --- | --- | --- |
| debian | Debian 12 server, 24 states from January to December 2026 out of snapshot.debian.org, with PostgreSQL, SQLite, nginx, git, rotated logs and admin tools; upgrade to Debian 13 late in the history | tuning |
| docs-a | 1,000 files of govdocs1 (000), 24 days of ordinary work | tuning |
| ubuntu | Ubuntu 24.04 server, 24 states out of snapshot.ubuntu.com; release upgrade among the first five | held out |
| docs-b | 1,000 files of govdocs1 (001), the same kinds of work with another random seed | held out |
| windows | open-source Windows programs in successive releases, checked against the published SHA-256 | held out |
| own-data | a data directory of Snaphound with the rule set in it | held out |

Thresholds may be tuned on the first two sets only. If they are, all sets are measured again and both results are given.

Work in the document sets: edits, new files, a daily growing SQLite file and a daily rewritten encrypted container; on
single days a bulk rename of pictures, re-encoding of all pictures, compression of all text files, a move of a folder,
and a folder replaced by a ZIP archive. On one day the user encrypts 30 files with GnuPG and deletes the originals. That
looks like an attack and an alarm is right; it counts neither as a false alarm nor as a hit.

## False alarms

Every message a channel would receive is counted, by type, against the number of snapshots with a predecessor.

- Encryption alarms: none in any set.
- Malware: every hit is listed. Hits on ordinary system files or programs are false. Hits on tools for attackers
  (nmap, hydra and the like) are listed separately, because people disagree about them.
- *Incomplete*: none when Snaphound may read everything. The Debian set is also read as the unprivileged user of the
  image, and the result is reported as it is.

## Attacks

After the last ordinary day of docs-a and docs-b before any special event, one night with an attack. Every variant hits
5, 10, 20, 50, 100, 300 and all files.

| Variant | Expected |
| --- | --- |
| encrypted, new extension | alarm from 50 files on |
| encrypted in place | alarm from 50 files on |
| encrypted, random names, originals deleted | alarm from 50 files on |
| only the first 64 KiB encrypted | alarm from 50 files on |
| every other 16 KiB block encrypted, header included | alarm from 50 files on |
| every other 16 KiB block encrypted, header kept | reported as it is, documented limit |
| encrypted and written as base64 | reported as it is |
| overwritten with zeros | reported as it is |
| 5, 10 or 20 files a night for ten nights | reported as it is |
| attack before the first snapshot | reported as it is |

No malware is downloaded. The hit rate of the signatures is therefore not measured; an EICAR file and one rule only
prove that alarms are raised.

## Duration

A virtual machine with the Debian set and documents on its disk, on a real Proxmox Backup Server, read by Snaphound with
1 GiB of memory: first scan and the scan of the next day, with YARA Forge, with and without ClamAV. Duration and peak
memory are reported. The comparison said that 1 GB is enough; if the container is killed, that statement is wrong.
