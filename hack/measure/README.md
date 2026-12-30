# Repeating the measurements

Needs Docker, about 60 GB of disk space and some hours. Everything goes into a volume named `snaphound-lab`; nothing
is written to the host except `results/`. Fetch the two archives of govdocs1 into the volume first
(`000.zip` as `/lab/src/a.zip`, `001.zip` as `/lab/src/b.zip`), and
the UPX program as `/lab/src/upx`.

| Step | Runs in | Command |
| --- | --- | --- |
| Debian and Ubuntu set | a container of the first suite | `system.sh <name> <debian or ubuntu> <suite> <next suite> <release step> <dates...>` |
| Document sets | `python:3.13` with Pillow and gnupg | `documents.py <zip> <target> <seed>` |
| Attacks | the same, with cryptography | `attacks.py <document set> <target> <seed>` |
| Windows programs | the same | `windows.py <target> 8` |
| Machine for the duration | the image of `test/e2e/pbs`, `--privileged --tmpfs /run` | `machine.sh` |
| Files that disappear | the host, with Git | `histories.py <directory of bare clones>` |
| A run | the host | `run.sh <name> [docker options] -- [--rules] <directory>...` |

The systems were built with 24 dates each: Debian every 14 days from 2026-01-15 to 2026-12-03, `bookworm trixie 20`;
Ubuntu every 9 days from 2026-05-15 to 2026-12-08, `noble resolute 3`. The attacks used the seeds 11 (documents A) and 12 (documents B).

The own-data set is the data directory of a run with `--rules`, copied into daily directories without `master.key`. The
head of each script says what it does. The rules and signatures of the day are used, so results can differ.

## Data and criteria

Data, attacks and pass criteria were set before the first run and not changed afterwards.

Program: commit 5c52660 with default thresholds. Rules: YARA Forge Core as offered on the page *Rules*, ClamAV with
its current signatures. The release of both is noted with the results.

### Data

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

### False alarms

Every message a channel would receive is counted, by type, against the number of snapshots with a predecessor.

- Encryption alarms: none in any set.
- Malware: every hit is listed. Hits on ordinary system files or programs are false. Hits on tools for attackers
  (nmap, hydra and the like) are listed separately, because people disagree about them.
- *Incomplete*: none when Snaphound may read everything. The Debian set is also read as the unprivileged user of the
  image, and the result is reported as it is.

### Attacks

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

### Duration

A virtual machine with the Debian set and documents on its disk, on a real Proxmox Backup Server, read by Snaphound with
1 GiB of memory: first scan and the scan of the next day, with YARA Forge, with and without ClamAV. Duration and peak
memory are reported. The comparison said that 1 GB is enough; if the container is killed, that statement is wrong.
