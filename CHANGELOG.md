# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The page *Scans* steers when backups are read: at any time or on certain days and hours, with a pause for hours or
  without an end. It shows what is scanned, what waits and why. A machine can be left out of the automatic scans under
  *Checks and settings*. Without a setting everything stays as it was.
- *Scan now* for a backup, a machine or everything, also outside the hours and during a pause, and *Stop* for a running
  scan.
- *Check again* for a backup, a machine or all machines: YARA, ClamAV or both read every file once more, in the newest
  backup or in all of them, or without an engine only to see whether everything is still readable and unchanged. A
  backup that was never scanned can be checked on its own.
- The simulated attack and the read test of a machine can be started before their first run.
- A guided setup. After the administrator is created it asks one question at a time: where the backups are, how messages
  reach you, whether to look for known malware, whether every machine is there, who notices when Snaphound stops, and
  whether you get a file back. Each step can be left out; *Home* shows the next one that is open. An existing
  installation finds it under *Protection → Go through the setup again*.
- A channel ends with a test message and the question whether it has arrived, with what to check if not. *Messages to you*
  counts as on only once somebody has confirmed it, **also for channels that exist already**.
- While nobody would hear of an alarm, every page says so to administrators.
- Practising a restore: Snaphound picks a file from a clean backup, you download and open it. *Protection* shows when
  that was, and asks again after half a year.
- Alerts can carry a link without `SNAPHOUND_PUBLIC_URL`: the address is offered when a channel is set up and can be changed
  under *Messages to you*.
- ntfy: a topic on the public server that nobody can guess, made up with a click.
- A finding with a hash has a link that opens the hash on virustotal.com.
- VirusTotal as a second source, off by default. With a key of your own under *Own rules → VirusTotal*, *Check again*
  asks VirusTotal about a file whose finding still matches and has only one source. Three or more scanners that flag
  it confirm the finding; a file known there for a month or more that no scanner flags rules it out. Only the SHA-256
  is sent, never a file.
- *Machines*, the list of backups of a machine and the page of a backup show whether YARA and ClamAV have checked it,
  and how many of its files if not all. *Protection* says on how many machines ClamAV has seen the newest backup.
- Files that are still in a backup but became empty or hold nothing but zeros, as after a wiper or a drive that failed
  during the copy, make it suspicious once they are at least 20 and 30 % of the machine. Backups scanned earlier are
  not judged again.
- YARA or ClamAV switched on after the first scan now also checks the files that were read before. They are read once
  more in the newest backup of each machine; until now only new and changed files were checked, so a file that never
  changes was never seen. After the update this happens once where an engine is on.
- Folders with snapshots and Proxmox VE dumps can be on another machine, such as a NAS or the Proxmox host. Snaphound
  reads them over SFTP: enter the address, compare the fingerprint, sign in with a password or an SSH key and choose the
  folder from the list. Nothing in the compose file changes, and connected folders stay as they are.
- The folder list finds the hidden snapshots of a ZFS dataset (`.zfs/snapshot`).

### Changed

- YARA rules run in YARA-X, the successor of YARA 4. In the measurements it found exactly the same and scans with
  YARA alone took about a third less time. Both YARA rules and ClamAV stay optional, each with its own switch.
  - Without the container **run `install.sh` of this release when you update**. It installs YARA-X; with only the program
    replaced, scans wait as long as YARA rules are on.
  - YARA-X is stricter than YARA 4 with a few rules. The public rules are not affected. An own rule it does not accept is
    named on *Home*, and scans wait until you correct it or switch it off.
- Scans take less time until all machines are done. On a server with 16 threads it was half the time with ClamAV and a
  third with YARA alone; small servers gain less. `docs/measurements.md` has the numbers.
  - YARA and ClamAV get as many files at once as the server can work on, shared by all scans. Small files are examined
    while the next ones are read. *Check again* and checking older files work the same way.
  - Two machines are scanned at the same time on a server with at least four cores and 2 GB of memory.
    `SNAPHOUND_SCAN_WORKERS=1` now leaves the number to Snaphound; choose 1 under *Scans → Machines at the same time*
    for one after the other. A higher value stays as it is.
  - In the compose file ClamAV checks small files almost twice as fast. Its container loads the package `mimalloc2` and
    the security updates of its system from cdn.alpinelinux.org when it is switched on, and starts without them if that
    fails. **Take over the new `compose.yaml` when you update** to get this; the old one keeps working.
  - A scan uses more of the processor and more memory, in the test up to 710 instead of 370 MB. How much
    goes by the memory limit of the container, or by the memory of the server if there is none.
  - Backups with very many small files and machines with many older backups gain once more, because the work in the
    database hardly grows with either any more.
  - The first scan of a Kopia repository with many small files takes seconds where it took minutes. Changed files in
    large Kopia and restic repositories are fetched several at a time.
- *Home* names machines on the list of those that should have a backup and have none, and is not green while there are any.
  Before, only the page *Machines* and one alert did.
- What was *Known malware* on *Protection* and *Home* and in the lists is now called *Malware rules*, and the lists name the
  program: *Malware rules (YARA)* and *Virus scanner (ClamAV)*. A check mark next to *Known malware* read as if some had been
  found.
- A backup that is being scanned no longer counts as waiting on the page of its machine. *Scan what waits now* is offered
  only while a backup waits. `GET /api/v1/workloads` has the new field `scanning`; `pending` still counts both.
- The alert about a bad backup says when the last clean one was taken and asks to keep it from being deleted. Its link leads
  to the page of the machine instead of the page of the backup, and its times are local ones instead of UTC.

- The compose file publishes the web interface on every address of the host, where it was only `127.0.0.1` before.
  **If a reverse proxy on the same host is in front, set `SNAPHOUND_BIND=127.0.0.1` in `.env` before you update**, or
  the port is reachable past it. An address that is set in `.env` stays as it is.

- Connecting a backup that lies in a folder no longer asks for a path. Snaphound shows the folders it can read, says
  which of them hold backups or a repository of the chosen program, and takes one with a click. This goes for
  folders and snapshots, Proxmox VE dumps, restic, Borg and Kopia; for a repository elsewhere it asks for the address
  and then the password.

- Sensitive data is looked for in the files people write, and only in those. New are Word, Excel, PowerPoint,
  OpenDocument and PDF files, whose text is unpacked for it; the documents of the newest backup of each machine are
  read once after the update. No longer looked at are fonts, drawings, logs and the resources of programs, which
  showed up with card numbers. A private key counts only with the key behind the line that announces it. Stored
  findings that no longer fit are removed at the first start; `docs/detection.md` has the list.

- The virus scanner is a switch under *Protection*, off by default. The compose file starts ClamAV without a profile
  and without a setting; it sleeps with next to no memory until the switch is on, and again once it is off. An
  installation that set `SNAPHOUND_CLAMD` before keeps scanning with ClamAV until somebody uses the switch.
  **When you update, take over the new `compose.yaml` as well**; the old one starts no ClamAV. Without a scanner to
  reach, the switch stays off and says why, so that scans do not wait for it.

- *Home* shows the state of all machines at once and no longer that of the machine chosen in the list below. A machine
  in the list opens its own page with its backups.
- A virtual machine from Proxmox Backup Server is one entry on *Home* and under *Machines*, with the worse result of
  its files and its disks, where it was two before. Both go by the name of the machine in findings and alerts; the
  addition *(files)* is gone after the next sync. *Findings* lists what either half found under the machine,
  the search counts both as one, and a hunt offers the machine once.
- A machine whose findings are all marked as seen no longer turns *Home* red. It is listed as *Infected, seen* or
  *Suspicious, seen*; its backups keep their result.

- The hound shows what Snaphound is doing: it sniffs along the ground during any work, such as looking for new backups,
  reading them, a hunt or a test restore, and *Home* says which. It barks at a finding, also at one that comes up while
  the page is open, keeps a calm watch when everything is clean and sits while it waits for the first source. It never
  stands still, and when the state changes it walks to its new place, also from one page to the next. With reduced
  motion it holds the pose and does not move.
- The hound is a Rottweiler, in the interface, on the website and in the logo. It stands in a landscape that every page
  ends with, and the sign-in page has it too. In the list of machines only the word *Suspicious* or *Infected* is red
  and no longer the whole row.

- A backup that was removed from its source is no longer listed, and its findings go with it once no backup that is
  left holds their file. A machine without any backup left goes too. Before, they stayed with the note *no longer in the
  repository*. If the backups come back, so do they; nothing is deleted from the database.

- On a phone the panel of a finding keeps its two options for a false positive behind one line, so that the details
  stay readable above the buttons.

### Fixed

- Proxmox Backup Server: the commands for a read-only token are shown at once instead of only after the name of the
  datastore was typed. They find the datastore themselves and ask which one if there are several.
- After the scan of a machine with very many files every page could stand still, with millions of files for minutes,
  until the result was stored.
- A hash list that is given another address no longer sends the stored request header there. The header has to be entered
  again, as with sources and channels.
- Viewers see only the server of a hash list's address, because the rest of it may carry a key.
- The restore command for a Proxmox Backup Server names the namespace of the backup. For a file inside a virtual machine
  the page points to the download and to File Restore instead of showing a command that cannot work.
- The restore command is right for a path that is typed without the slash at its front.
- Creating an API token with an API token is refused with a reason instead of an internal error.
- *Home* and *Protection* did not answer while YARA rules were being compiled or ClamAV was slow to reply.
- A Word, Excel or OpenDocument file made for it could keep a scan busy for hours. How much of a document is unpacked
  is limited now.
- With the memory for files under scan full, checking older files with a scanner that was switched on later could end
  the whole service.
- A damaged list of file records on an NTFS disk was not checked before use.
- A backup that neither YARA nor ClamAV has checked no longer says *No sign of malware*.
- One damaged or unreadable file no longer ends an expert search, the second check of findings or the reading of
  documents for all files after it.
- With a lost master key, a source or a channel answered with an internal error. It now says that the credentials
  have to be entered again, and takes them.
- `/metrics` counted a machine by a backup that was removed from its source; it now goes by the newest one present.
- Files with holes in archives of the old GNU tar format were left out of the scan of Proxmox VE dumps.
- The health check of the container failed when `SNAPHOUND_LISTEN` names an address other than the local one.
- The address of a Proxmox Backup Server can be typed with `https://`, not only pasted.
- A Kopia repository on another machine showed the disk usage and the access rights of a folder of the same name on this
  server, if there was one.
- With no folder handed to the container, choosing a folder offered the empty `/backups`. It now says what to do.
- While choosing the folder of a backup, one that cannot be read no longer leaves you without a way back.
- ntfy and webhooks say what to check when the name of the server cannot be resolved, as the other channels do.
- *Home* said *0 of 1 machines are clean* for a single machine whose findings have been seen.
- A notice on *Home* lay half behind the picture of the hound. It is below it now.
- A Kopia repository over SFTP could not be opened when the known hosts held a post-quantum host key, which newer
  SSH servers print. Kopia now connects with the `ssh` of the system, as restic and Borg do, and verifies such a key.
- The rule `DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz` of YARA Forge called three libraries of Wine malware and made the
  backups of a machine with Wine infected. A match that rests only on the two strings it shares with them is now a
  weak match; the files of Mimikatz itself are found as before. Stored findings follow when their file is read again.
- Rules for NSSM, Don't Sleep, HFS, Cheat Engine, PAExec and NSudo are weak rules, like the ones for `socat` and
  `nmap`: a program that an administrator installs no longer makes a backup infected. Rules for remote support
  software count in full as before.
- Downloading a single file from a large backup read the list of the whole backup first. For minutes the browser got
  no answer, a reverse proxy gave up, and the backup server was busy. Only the folders on the way to the file are
  read now, the download shows up at once, and Borg reads no other files for it. *Check again*, the read test, hunts
  and the search for sensitive data find their files the same way.

## [0.1.1] - 2026-12-27

### Added

- The result of the verification on Proxmox Backup Server is read with each sync. A backup whose check failed is
  incomplete instead of clean and raises an alert; the source says how many backups were checked.
- Storage of a source: how full the datastore or the local disk is, when it runs full at the pace of the last two
  weeks, and an alert when that is near.
- Canary files: files of a machine that nobody has a reason to change. A backup in which one of them changed or is
  gone is suspicious, even when too few files changed for the change analysis.
- A list of the machines that should have a backup, on the page *Machines*. One that no connected backup holds is
  shown there and raises an alert. The list is typed in; Snaphound does not read it from a hypervisor.
- Database dumps, SQLite databases and archives are checked for being whole while a backup is scanned: a dump of
  MySQL, MariaDB or PostgreSQL without its last line, an SQLite file shorter than its header says, and gzip, bzip2,
  zstd and zip files that end early or fail their checksum. Such a file is a finding; a dump or database also raises
  an alert. The verdict of the backup stays as it is.
- The size of the newest backup of each machine is compared with the ones before it. A backup of less than half or
  more than twice the usual size is shown and raises an alert.
- Proxmox Backup Server: an alert when a backup has another owner or key than the one before it or is not encrypted
  any more, when backups wait for the verification for more than two weeks, and when a backup, prune, sync, verify or
  garbage collection task failed. The last one needs the role `Audit` on `/system/tasks` for the token; the commands
  of the page set it.
- A new source for Proxmox VE without a backup server: the `dump` directory of a storage. Container archives
  (`.tar`, `.tar.gz`, `.tar.zst`) are read file by file. Archives of virtual machines are listed, so that a missing
  backup or one of an unusual size is noticed; their disks are not read.
- A second factor for the sign-in: a code from an authenticator app (TOTP), turned on by each user under
  *Settings → Account*. `snaphound reset-second-factor <user>` removes it for a lost phone. An administrator can
  require it of everybody under *Settings → Users*; a user without one then sets it up before anything else.
- A hash list can be loaded from an `https://` address instead of typed in, with a request header for addresses that
  want a key. It is fetched once a day and all backups are checked against it.
- A machine can be reported as compromised from a given time on, on its page or by a program through
  `POST /api/v1/reported`. No backup taken after that counts as clean, and the answer names the last clean one.
- Syslog as a channel for messages, over UDP, TCP or TLS, for a SIEM or a log server. Each event is one message of
  RFC 5424 with the event as JSON.
- The page of a machine compares it with its copies in other connected backups: how current each is, its verdict and
  whether it still holds a newer clean backup.
- An incident report for a machine as a text file: when the trouble began, the findings, the last clean backup, the
  command that restores it and the files a restore would not bring back.
- A list of known files. A harmless file that a YARA rule or ClamAV keeps matching is put on it once, by its SHA-256,
  from the finding or under *Own rules*. Its findings stay listed as false positives in every machine and in later
  backups. The path never excuses a file, and a hash on one of your hash lists is not excused.
- A second check of every finding of YARA, ClamAV and the hash lists. A finding says whether a second source confirms
  it: its hash on one of your hash lists, both engines, or unusual changes in the same backup. Its file is read from the
  backup again whenever the rules change; when no rule of today matches the same content any more, the finding is
  ruled out, and it is open again if a later rule set matches.
- The second check covers the findings that are already stored, also the ones of earlier versions. A finding of YARA
  takes the rank its rule has today, as a hint or as malware.
- *Findings → Ruled out* lists the findings that do not count, with the reason. The list of alerts holds the rest.
- A machine can be marked as holding malware on purpose, for a honeypot or a collection of samples. What YARA, ClamAV
  and the hash lists find there is ruled out; unusual changes and canary files count as before.
- Hash lists from public collections: the address of the list of signature-base can be filled in with one click, and
  lists with a date before the hash or with MD5 and SHA-1 lines next to the SHA-256 are read.
- Home leads a new administrator through the first steps: connect a backup, wait for the first scan, add a channel
  for messages.
- The setup page shows the command that prints the setup code, with the ID of the container, so that it runs from any
  directory on the Docker host.
- Home and the header of every page say when backups are being read, how far that is and which one it is now.
- Findings of sensitive data show the place in the file, with the value and all digits around it masked, so that a
  false alarm can be told from a real one. Older findings get it when their file is read again.
- Proxmox Backup Server: machines show the name of the guest next to the ID, taken from the notes of the backups.
- Proxmox Backup Server: the commands for a read-only token take the name of the datastore, check that it exists, can be
  run again and print the token ID and secret.
- `docs/install.md` says what to do when the installation is lost, with and without a copy of the data directory, and
  what does not come back. Tried with restic and a Proxmox Backup Server: the verdicts after a new installation were
  the same as before.
- Several findings can be chosen in the list and marked as seen or as false positive together.
- *Check again* reads the file of a finding from its backup at once and checks it with the rules of today, for one
  finding or for the chosen ones. A finding no rule matches any more is ruled out; one that still matches stays and
  is marked *Only one source* when nothing else speaks for it.

### Changed

- The interface says *backup* where it said *snapshot*, and *result* where it said *verdict*. *Acknowledge* is now
  *Mark as seen*, *Malware on purpose* is *Honeypot or malware lab*. The API keeps its names.
- The page of a machine shows the trail, what to do and the backups. Simulated attack, schedule, read test, canary
  files and the honeypot mark moved to the tab *Checks and settings*. Older clean backups in a row fold into one line.
- The scene on Home and on the page of a machine is about half as high. An alarm is brick red and a clean state
  deep green, both with light text, instead of orange and mint.
- Only Home and the page of a machine show the scene. The other pages have a short title; a line below the
  menu names the machine with an alarm and leads to its last clean backup.
- Home lists the machines in rows. Dates in lists read *Dec 23, 01:00*. Risk score and scan time of a backup are
  under *Technical details*.
- Matches of weak rules, such as the ones for `socat` or `nmap`, have a list of their own under *Findings → Weak
  matches*. They are no longer counted as open findings, also not in the metric `snaphound_open_findings`. They never
  changed a verdict or raised an alert.
- The image `latest` now follows the main branch: it is published after every merge once the tests passed. Releases
  publish their version numbers only. Pin `SNAPHOUND_IMAGE` to a version to stay on a release.
- README, site and sign-in page start with what goes wrong most often: a backup that is missing, half empty or
  unreadable. Protection lists *Missing backups*, *Messages to you* and *Snaphound itself* before *Ransomware*.
- The README says what Snaphound is not: it does not test whether a system boots from a backup.

### Fixed

- Malware that a hash list or a hunt finds in a backup scanned earlier raises an alert, once per machine. Before, the
  verdict changed without a message.
- Proxmox Backup Server: a token without rights for a datastore is reported as such, with the commands that grant
  them, instead of "Something went wrong".
- A failed test of a new backup shows the reason instead of "Something went wrong".
- The command for copying only clean backups no longer ends in a placeholder that fails when pasted.
- The container no longer restarts in a loop when `/run/snaphound` is a tmpfs without options, as in a compose file
  exported from a running container. The service keeps its volatile files in a private directory inside it.
- A data or run directory that the service user cannot write to is named in the error, with the user and the fix.

## [0.1.0] - 2026-12-26

### Added

- Read-only sources: Proxmox Backup Server, restic, Kopia, BorgBackup and snapshot directories.
- Detection of encryption events by comparing consecutive snapshots.
- Malware checks with YARA rules, ClamAV and SHA-256 lists, and hunts across all indexed snapshots.
- Web interface with roles, audit log and API tokens; alerts through ntfy, Gotify, Telegram, WhatsApp,
  webhook and e-mail.
- Alerts about missing backups, and a weekly or monthly report.
- A weekly simulated attack per machine that shows what the detection would notice.
- Step-by-step help on the page of a machine with a finding.
- Files inside virtual machines on Proxmox Backup Server, and backups encrypted on the client. Sources added before
  this keep comparing blocks only until *Virtual machines* is changed in their settings.
- An alarm when many files disappear from a backup. Such a backup no longer counts as clean.
- A warning before the backup program deletes the last clean backup of a machine with a finding.
- A regular signal to a monitor outside that stops when Snaphound does not do its work.
- An answer for scripts whether the newest backups are clean, so that a copy elsewhere can wait for it.
- A weekly read test that compares random files of the newest backup with the scan.
- Download of files and folders from a scanned snapshot.
- YARA Forge Core as an optional rule set that is updated weekly.
- Alerts about incomplete backups.
- Detection of files that were encrypted under random names, overwritten with zeros or encoded afterwards, and of
  attacks spread over several nights.
- Measurements of false alarms, detection and duration, with the scripts to repeat them.
- A note on each source whether its credentials could delete backups.
- Backups on the server are found by themselves and connected with a click. For Proxmox Backup Server the certificate
  and the datastores are fetched, so that only the address and a token have to be entered.
- A search that takes the file itself. Its hash is computed in the browser; the file is not uploaded.
- A start page that shows the backups of each machine as a trail of paw prints. The hound stands at the last clean one
  and points at what comes after it.
- Installation with Docker Compose, also from Git in Dockhand, as an LXC container on Proxmox VE and as a systemd service.

### Changed

- The interface has five pages: *Home*, *Machines*, *Findings*, *Search* and *Protection*. Sources are under *Machines*,
  hunts are the expert search under *Search*, and rules and alerts are under *Protection*. All old addresses still work.
- The colour of the start page shows the state of the backups: green for clean, orange for an alarm. The other pages have a head in the same colours. So does the project page.
- Matches of YARA Forge rules for suspicious content with a low score, and of its rules for a few common programs such
  as socat, are listed as indicators. They no longer mark a backup as infected and send no alert.
- Checks with YARA and ClamAV run beside the reading, with rules that are compiled once. In the measurements the first
  scan took a third of the time.
- Files inside virtual machines are read three to four times as fast where the network and the disks allow it. Up to
  four chunks are fetched at once; `SNAPHOUND_PBS_READERS` changes that.
- The search for sensitive data takes a fraction of the time for all sources, with the same results.

### Fixed

- Compressing many files, or renaming them without a change to their content, raised an encryption alarm.
- A backup of Snaphound's own database matched the YARA rules stored in it.
