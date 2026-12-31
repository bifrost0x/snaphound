# Measurements

Taken in December 2026 with the scripts in [hack/measure](../hack/measure) (`run.sh` starts a run). The
[data, the attacks and the pass criteria](../hack/measure/README.md#data-and-criteria) were set before the first run. The first run found weaknesses, they were
fixed, and every set was measured again. Both results are given.

Rules: YARA Forge Core 0.9.1 of 2026-12-20, 5,088 rules. ClamAV 1.5.5, database 28221. Default settings, 1 GiB memory
limit for the container.

## False alarms

Counted are messages that a channel would have received, not entries in a table.

| Set | Daily changes | Before | After |
| --- | --- | --- | --- |
| Debian server, 12 to 13, up to 47,000 files | 23 | every snapshot infected: `socat`, `nping` | none |
| Ubuntu server, 24.04 to 26.04, up to 39,000 files | 23 | every snapshot infected: `socat`, `nping` | none |
| Documents A, 1,000 files | 23 | 1 encryption alarm: text files compressed | none |
| Documents B, 1,000 files | 23 | 1 encryption alarm: text files compressed | none |
| Windows programs, 4,600 to 6,500 files | 7 | 4 of 8 snapshots infected: a file of VSCodium | none |
| Data directory of Snaphound, 6 copies | 5 | every snapshot infected: its own rules | none |

"After" was measured with the rules alone on the final version, and with ClamAV on the version before the checks were made
faster. The messages were the same. A first version of the
fix raised a false alarm of its own on the Debian upgrade and was changed.

On 2026-12-27 the rules alone, YARA Forge Core of that day with 5,091 rules, were run once over files of common
software: the file systems of 34 container images (Debian, Ubuntu, Alpine, Rocky Linux, Arch Linux, Kali, Nextcloud,
Home Assistant, Paperless-ngx, Jellyfin, databases, web servers and others; 509,000 files) and 12,500 files of Windows
programs from their makers (Sysinternals, PuTTY, 7-Zip, Notepad++, WinSCP, Git, PowerShell, VLC, KeePass and others)
and of Wine 5, 8, 10 and 12. Every run held one file of Mimikatz to prove that it worked.

| Match | Files | Now |
| --- | --- | --- |
| `secur32.dll`, `msv1_0.dll`, `kerberos.dll` and `lsass.exe` of Wine 10 and 12 as Mimikatz | 23 | weak match |
| `nssm.exe` as NSSM | 2 | weak match |
| `socat`, Process Hacker as themselves | 4 | weak match, as before |
| `handle.exe` of Sysinternals as RisePro | 1 | malware; see [detection](detection.md) |

Nothing else matched.

In both document sets the user encrypts 30 files with GnuPG on one day. That raises an alarm, which is right and not
counted above.

No alarm in 104 daily changes does not mean that there will never be one. If they were independent, it would only say
that the rate is probably below 3 %. The sets are few and similar to each other.

The rule hits that are gone from the alerts are still in the list of findings, as indicators. Part of the improvement is
therefore a decision about what deserves an alert, not a better recognition. [Detection](detection.md) names the rules.

The Debian set was also read without root, as the user of the image. 44 to 60 files such as `/etc/shadow` were out of
reach. That gave one message about an incomplete backup, and no snapshot was called clean.

## Files that disappear

Private file collections with a long history are not public. As a stand-in the rule was applied to the file counts of 15
public Git repositories over six years, among them Linux, WordPress, Nextcloud and Django
([histories.py](../hack/measure/histories.py)): one snapshot for each day with a change on the main line.

| Step | Compared | Alarms |
| --- | --- | --- |
| each day with changes | 22,490 | 1 |
| at least a week apart | 4,093 | 1 |

Both are the same event: Home Assistant went from 30,531 to 12,525 files in February 2023. That is the kind of event the
rule is for. Projects delete less at once than somebody who tidies up a home directory, so expect more on private files.

## Attacks

One night with an attack after ten ordinary days, in both document sets. The numbers are files hit in that night.

| Variant | Before: alarm from | After: alarm from |
| --- | --- | --- |
| encrypted, new extension | 50 | 50 |
| encrypted in place | 50 | 50 |
| only the first 64 KiB encrypted | 50 | 50 |
| every other 16 KiB block encrypted, header included | 50 | 50 |
| encrypted, random names, originals deleted | never, not even with all files | 50 (A), 20 (B) |
| overwritten with zeros | never | 50 |
| encrypted and written as base64 | never | 50 |
| every other 16 KiB block encrypted, header kept | never | 100 |
| 5 files a night | never in ten nights | 7th night (A), 6th night (B) |
| 10 files a night | never in ten nights | 4th night |
| 20 files a night | never in ten nights (A), 4th night (B) | 3rd night |
| attack before the first snapshot | never | never |

5, 10 and 20 files in a single night stay unnoticed in most variants. Tested were 5, 10, 20, 50, 100, 300 and all
files, nothing in between. With the header kept, only about one file in six is recognised even if all are hit: PDF, pictures
and Office files look the same before and after.

## Duration

A virtual machine on Proxmox Backup Server with 19 GB of data in 96,000 files, 12 GB of it pictures that do not
compress, read by file from a server on the same host (16 threads, SSD, no real network). The next two days changed
about 13,000 and 18,000 files with 2.0 and 2.4 GB.

| | First scan | Next day | Day after | Peak memory |
| --- | --- | --- | --- | --- |
| No rules, after | 2:30 min | 0:26 min | 0:30 min | 525 MB |
| YARA Forge, before | 8:24 min | 1:08 min | 1:23 min | 782 MB |
| YARA Forge, after | 2:40 min | 0:27 min | 0:32 min | 798 MB |
| YARA Forge and ClamAV, before | stopped unfinished after 22 min | | | |
| YARA Forge and ClamAV, after | 6:13 min | 0:44 min | 0:54 min | 804 MB |

Before, every batch of files compiled all rules again, files went to ClamAV one by one, and reading stood still while
the engines worked.

The memory is that of the whole container without the file cache, but with the files that wait for the engines in
memory. With 30 random files of 62 MB each it was 519 MB. ClamAV ran in a container of its own and needed another 1.1 GB.

### Reading faster

Reading was still the slowest part, but not because of the server: a single connection delivered 400 to 500 MB/s and
the scan used 120. Three things were changed.

- Chunks that follow each other are fetched ahead of time, four at once.
- File contents no longer pass through the confined process that parses the disk. It only says where they are.
- The search for passwords, keys and account numbers applies its expressions only where a match can begin.

The first machine was gone by then, so both versions were measured on a new one of the same kind: 16.4 GB in 100,000
files, 12 GB of it pictures, under the same limits.

| | First scan | Next day | Day after | Peak memory |
| --- | --- | --- | --- | --- |
| No rules, before | 3:15 min | 19 s | 19 s | 587 MB |
| No rules, after | 0:48 min | 8 s | 7 s | 376 MB |
| YARA Forge, before | 3:25 min | 19 s | 20 s | 711 MB |
| YARA Forge, after | 1:07 min | 8 s | 8 s | 690 MB |
| YARA Forge and ClamAV, after | 3:30 min | 9 s | 8 s | 682 MB |

Both versions stored the same digest, entropy, type and flags for all 152,131 indexed files. With one chunk at a time
the first scan took 1:14 min, with eight 0:48 min, as with four. The server used 37 seconds of processor time instead
of 27.

That is about 340 MB/s without rules, 245 MB/s with YARA and 80 MB/s with ClamAV. For 2 to 3 TB in use the first scan
would take about 2 to 3½ hours with YARA and 7 to 11 hours with ClamAV as well. This is extrapolated, not measured.
It holds for a server on the same machine with fast disks. A gigabit network carries no more than about 120 MB/s, and
hard disks, many small files or a small processor make it longer too. Files above 64 MB are not passed to the engines
and go faster. Every older snapshot that is included adds the time for what changed in it. These numbers are
for one machine after the other.

### All machines until the last one is done

Four machines with 3 GB in all, made of public container images and generated pictures, as folders on a fast local disk.
Every file is read and checked once. Snaphound and ClamAV shared the cores given; with two and four cores only two of
the machines were scanned.

| | Before | After |
| --- | --- | --- |
| 16 threads, YARA Forge and ClamAV | 149 s | 79 s |
| 16 threads, YARA Forge | 31 s | 12 s |
| 4 cores, YARA Forge and ClamAV | 54 s | 47 s |
| 4 cores, YARA Forge | 10 s | 11 s |
| 2 cores, YARA Forge and ClamAV | 86 s | 76 s |
| 2 cores, YARA Forge | 15 s | 16 s |
| Two machines with 500,000 small text files each, 16 threads, YARA Forge, 1 GB of memory | 505 s | 287 s |
| The same without a memory limit | not measured | 208 s |

*After* includes the new compose file, in which ClamAV uses mimalloc instead of the memory management of Alpine. That
alone raised it from about 480 to 880 small files a second. Verdicts, findings and counts were the same before and
after, also for a folder with 51 EICAR files, some of them in archives, and two damaged archives. The processor sets the
limit, so a server with two or four cores gains only with ClamAV; without it, the second or so more is the start of more
programs. The rows with two and four cores and YARA alone were measured before the last two changes, larger batches for
YARA and more cache for the database.

Peak memory with 16 threads rose from 370 to 830 MB. With a limit of 1 GB, fewer programs run at once: it stayed below
340 MB, and YARA alone took 23 s. ClamAV took up to 1.8 GB with 16 threads, where it was 1.1 GB, and up to 2.3 GB while
it loads new signatures. It spends about the same time on a file of 1 KB as on one of 100 KB, so with it the number of
files counts more than their size.

On 2026-12-30 the same data was scanned again, once with YARA 4 and once with YARA-X, which runs the rules since. The
rules were YARA Forge Core of 2026-12-27 and everything else was the same:

| | YARA 4 | YARA-X |
| --- | --- | --- |
| 16 threads, YARA Forge | 13 s | 9 s |
| 4 cores, YARA Forge | 10 s | 6 s |
| 2 cores, YARA Forge | 15 s | 10 s |
| 16 threads, YARA Forge, 1 GB of memory | 23 s | 15 s |
| Two machines with 500,000 small text files each, 16 threads, YARA Forge, 1 GB of memory | 273 s | 210 s |
| 16 threads, YARA Forge and ClamAV | 80 s | 75 s |
| 4 cores, YARA Forge and ClamAV | 46 s | 41 s |
| 2 cores, YARA Forge and ClamAV | 74 s | 69 s |

Verdicts, findings and counts were the same in every row. The two programs were also compared directly: on 206,000
files of a Linux workstation, and on 5,091 files made from the strings and file headers of the rules, one for each rule.
There 4,428 of the rules matched, and both programs reported the same 4,620 matches. With 16 threads the peak memory was
between 550 and 620 MB instead of 830 MB.

On 2026-12-31 the work in the database was reduced: verdicts of YARA are stored in larger lots, and several queries read
the list of files once instead of once for each file or each older backup. Before and after, both with YARA-X:

| YARA Forge, folders on a fast local disk | Before | After |
| --- | --- | --- |
| One machine with 500,000 small text files, two days, 16 threads | 80 s | 49 s |
| The same with 4 cores | 99 s | 73 s |
| The same with 2 cores | 130 s | 110 s |
| Two such machines, 16 threads, 1 GB of memory | 191 s | 155 s |
| One machine with 20,000 files and 120 daily backups, 200 files changed a day | 90 s | 48 s |

The first row was measured without a container. Verdicts, findings and counts were the same in the other rows. The four
machines with 3 GB took 9 s both times.

Repositories on the same disk, 16 threads:

| | Before | After |
| --- | --- | --- |
| Kopia, first scan of 40,000 small text files, YARA Forge | 271 s | 7 s |
| Kopia, 200 single files | 32 s | 10 s |
| restic, 200 single files | 106 s | 64 s |

About half of the first row was the database: its work grew with the square of the number of files in sources that give
each content an ID, which are Kopia and the disks of virtual machines. The rest was the cache of Kopia, which waited for the
disk after every file. A whole backup is now read without it. Single files are fetched when a large backup changed
little; four at a time with Kopia, two with restic, because each of its programs holds the index in memory. The same
40,000 files in restic and Borg took 4 and 5 s to scan for the first time.

What was not measured is storage behind a network and hard disks. Where they are the limit, the engines wait and
Snaphound gains less.

### Two million files

A directory with two million text files of about 170 bytes, no rules, the container without swap:

| | First scan | Peak memory |
| --- | --- | --- |
| Before, limit 1 GB | 3:47 min | 909 MB |
| Before, limit 700 MB | killed | |
| After, limit 700 MB | 4:34 min | 483 MB |

Before, intermediate results of the database were kept in memory, and the collector of unused memory did not know the
limit of the container. Three more snapshots with few changes took 1:01 to 2:21 min each (before the change, limit 1 GB).
The database had 0.5 GB and its write-ahead log 1.1 GB after the first scan. Killing the container in the middle of a
scan cost only that scan; it started again by itself.

## What this does not show

- **Hit rate for malware.** None was downloaded. An EICAR file and one rule in the end-to-end tests only prove that a
  hit raises an alarm.
- **Real Windows systems.** The set holds open-source programs, not an installation.
- **Independence.** The Debian set and documents A were used for tuning. The Windows set and the data directory were not
  meant to be, but their results led to the lower rank of weak rules and to the encoding of stored rules. Results on
  documents B were known when the detection was changed. No limit was tuned to them or to Ubuntu.
- **Attacks on a busy machine.** The attacks hit document folders with few other changes. On a day with a large system
  update, 50 encrypted files are a small share of all changes and may not raise an alarm.
- **Real ransomware.** The attacks are scripts that do to files what is known of such programs.
- **Your data.** Other programs, databases and habits can lead to other results.
