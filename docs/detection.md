# Detection

## Change analysis

Snaphound keeps an index of every file version with size, hash, entropy and detected type. For each new snapshot
it asks two questions.

1. **Is the amount of change unusual?** The share of modified, renamed and removed files is compared with the
   median of the last snapshots, scaled by their usual spread. With fewer than five earlier snapshots a fixed
   threshold of 30 % applies.
2. **Do the changes look like encryption?** A file counts as encrypted or destroyed if
   - it had a recognisable structure before and is random data now;
   - it was of a known binary format and is of none now, for example overwritten with zeros;
   - it kept its beginning while the rest became much more random;
   - it is new and random although its extension promises something else;
   - it is new, random and of no known type, and files with a structure disappeared from the same directory.

   Added to that are mass renames that append one extension, extensions known from ransomware, and ransom note
   names. Compressing files, or renaming them without a change to their content, does not count.

Enough encrypted files raise an alarm even when the amount of change is normal. Fewer add up: 30 files on at least
three days among the last 15 snapshots, counted from the last alarm, raise one as well. The snapshots before it stay clean although they hold the first of
these files, and the alarm says so. A large but ordinary change, such
as a system upgrade, does not, unless it leaves far fewer files (see below). Later snapshots stay suspicious for as long as the encrypted files in them amount to at
least half of the first count. Touching, copying or encrypting them again does not change that.

Where VM disks are compared by block there are no files to look at. There, an alarm needs both an unusual share of changed blocks and nearly all of
them being random data.

## Canary files

The change analysis needs dozens of changed files before it speaks. A canary file closes that gap: a file that nobody
has a reason to change. Put a document on each share, with a name that sorts first, because many attacks work through
a directory in order, and name its path on the page of the machine under *Canary files*. From then on a backup in
which the content of one of them changed, or from which it is gone, is suspicious and raises a critical alert, even if
nothing else looks unusual. Later backups that still hold the changed file stay suspicious. Putting the file back as it
was when Snaphound first read it is no alarm. A file that was never in a backup cannot raise one; the page says so. A
canary that only disappeared alarms once, in the backup that first lacks it. If you change one on purpose, mark the
finding as a false positive. Canary files work for backups of files, not for disk images.

## Machines without any backup

Snaphound only knows the machines it finds in a backup. A machine whose backup job was never set up, or was removed
together with its backups, is in none, and no other check notices it. Name the machines you expect on the page
*Machines* under *Machines that should have a backup*, one per line. A name matches the whole name of a machine in a
backup, without regard to case; for a Proxmox machine the ID or the name alone will do, `vm/121` or `webserver`. A
name that no connected backup holds is shown on the page and raises an alert, once, and again if the machine had a
backup in between and lost it. Nothing is said while a source cannot be read, because then its machines only seem to
be missing. The list is typed in by hand: Snaphound does not ask a hypervisor which machines exist.

## Dumps and archives that are not whole

A backup can be flawless and still hold a database dump that stops in the middle, because the dump job ran out of
room or the backup started before it was done. While a backup is scanned, Snaphound checks the files it reads anyway:

| File | What is checked |
| --- | --- |
| `.sql` from mysqldump, mariadb-dump, pg_dump or pg_dumpall | the comment the program writes last is there |
| SQLite database (`.sqlite`, `.sqlite3`, `.db`, `.db3`) | the file is as long as its header counts pages |
| `.gz`, `.tgz`, `.bz2`, `.zst` | the packed data runs to its end and matches its checksum; a `.sql` inside is checked as above |
| `.zip` | the list of files at the end is there and points into the file |

A file that fails is a finding of the kind *Indicator* named *File is not whole*. A dump or a database also raises an
alert, once for the backup it was first found in; an archive of anything else is only listed. The verdict of the
backup does not change: the file is broken, not hostile.

The limits: only new and changed files are read, so a file is judged in the backup that first holds it. Files above
the size limit of the scan are not read. A dump written without comments has no last line to go by and is not judged.
The check tells that a dump is complete, not that it restores; whether the tables in it are the right ones, only a
test restore shows. An SQLite file copied while a program wrote to it can be of the right length and still be
inconsistent. Disk images are not looked into.

## Files that disappear

An empty backup holds nothing encrypted and nothing infected. Snaphound therefore raises an alarm of its own when a
snapshot has at least 20 files and 30 % fewer than the one before, or none at all. That happens when somebody deletes
the files, and also when a drive was not mounted during the backup. Replaced files and moved directories do not count,
because the number of files stays about the same. VM disks compared by block have no files to count, so there is no
such alarm for them.

Files that are still listed but have become empty, or hold nothing but zeros, are lost as well: a wiper leaves them
behind, and so does a drive that fails during the copy. The limits are the same, at least 20 files and 30 % of the
machine, so logs that are emptied every night raise nothing. The alarm lasts until most of them have content again.

The snapshots after it stay suspicious until half of the missing files are back at their old paths. If you deleted them
yourself, open the finding and press *This was intended*.

## When the last clean backup goes

Your backup program deletes old snapshots. Snaphound sees which ones disappear and learns from it how long they are
kept. While the newest backup of a machine is bad, the page shows when the last clean one will probably go, and an alert
goes out three days before. This is an estimate: it needs at least one removal, and it does not know the settings of
your backup program. Snaphound cannot stop the deletion.

A backup that is no longer in its source is no longer shown, and a finding leaves with the last backup that held its
file. A machine is then judged by the newest backup that is left. One that has none left disappears as well, from *Home*,
*Machines*, the search, hunts and the report; the alert that its next backup is overdue still goes out once. Nothing is
deleted from Snaphound's database: if the backups come back, because a datastore was only not mounted, the machine, its
backups and their findings are there again without a new scan. Unusual changes stay visible after their backup is gone
for as long as the next backup is not clean, because they explain why. A sync that fails removes nothing.

## Simulated attack

![Simulated attack](screenshots/self-test.png)

Once a week, and on request, Snaphound tests each machine whose newest snapshot is clean. It takes the files of that
snapshot from the index, replaces them on paper with random data and lets the same code judge the result that judges
real scans. It tries all files encrypted in place, all files encrypted and renamed, and then looks for the smallest
number of files that still raises an alarm. For images it does the same with blocks. Neither the repository nor the
index changes.

The result holds for an attack in one night on files like those in the snapshot. It does not cover an attacker who
encrypts a few files per night, or one who disguises the encrypted data. [Measurements](measurements.md) shows how
such attacks fared.

## Read test

Once a week, and on request, Snaphound reads up to 200 random files (256 MB) of the newest backup again and compares them
with the hashes from the scan. A file that cannot be read, or holds something else, raises an alert. So does a test that
fails twice in a row. This finds damaged repositories and disks. It does not start a machine or a database: whether a
system boots from the backup, only a full restore can tell.

## Downloads

Administrators can download a file, a folder or all files of a scanned snapshot as a ZIP archive, from the *Restore* tab.
Files flagged as infected or encrypted are left out. Each file is compared with the scan, and what is missing or
different is listed in `SNAPHOUND-INCOMPLETE.txt` in the archive. Owners, permissions and links are not kept; use the
command of the backup program for those. Every download is in the audit log.

## Practising a restore

*Protection → Restore* picks a document or picture at random from the newest clean backup of a machine. You download it,
open it and say whether it is what it should be. Snaphound cannot see that itself: the read test only shows that a file is
the same as at the scan. The answer is kept with its date, and after 180 days *Home* and *Protection* ask for another try.
Practise the restore of a whole machine as well, with the command on its page and onto a spare machine.

## The backup server's own check

Proxmox Backup Server can verify its backups: it reads every chunk and compares checksums. Snaphound reads the result
with each sync. A backup whose check failed is *Incomplete* instead of *Clean*, whatever Snaphound itself found, and
raises one alert. If a later check passes, the verdict follows. The source on *Machines → Connected backups* says how
many backups were checked, and tells you when none were, which means that no verify job is set up on the server.
Snaphound never starts a check itself. restic, Kopia and Borg keep no such result that could be read without writing
to the repository; for them the [read test](#read-test) is what there is.

## What else the backup server tells

Besides its check, a Proxmox Backup Server tells three more things with each sync. All three raise one alert of the
severity high and show on the page of the connected backup.

- **A backup that changed hands.** Each backup carries its owner and the fingerprint of the key it was encrypted with.
  A backup that is not encrypted after encrypted ones, that uses another key, or that belongs to another owner than
  the one before it, was not written by the job that wrote the others. That is what somebody does who got hold of the
  backup server, and also what a changed backup job does; the alert cannot tell the two apart. Changes older than a
  week are not reported.
- **Backups nobody checked.** Where the server has verified some backups, those that wait for their check for more
  than 14 days are counted. The verify job may have stopped or may not cover them.
- **Tasks that failed.** Backup, prune, sync, verify and garbage collection tasks about the datastore that ended with
  an error in the last 7 days. This needs the right to see tasks; see [sources.md](sources.md#proxmox-backup-server).

## Storage that runs full

A backup that finds no room fails or is cut short. With each sync Snaphound reads how full the storage of a source is:
the datastore of a Proxmox Backup Server, or the file system of a local repository or snapshot directory. One reading a
day is kept. From the readings of the last two weeks it estimates when the storage is full, once they span three days.
An alert goes out when less than a tenth is free or the storage will be full within two weeks, and again only after it
had room in between. For repositories at a cloud provider or behind SFTP nothing is read.

## A machine reported from outside

Some attacks are found elsewhere first: by an EDR, in a log, by a user. Snaphound cannot see that in the files, so
tell it. On the page of the machine choose *Report it* and give the time from which the machine was compromised, or
let a program do it:

```sh
curl -fsS -H "Authorization: Bearer $SNAPHOUND_TOKEN" -H 'Content-Type: application/json' \
  -d '{"machine": "web01", "since": "2026-01-31T22:00:00Z", "note": "EDR case 4711"}' \
  https://snaphound.example/api/v1/reported
```

No backup taken from that time on counts as clean, whatever the scan found, and the last clean backup is the newest one
before it. The answer names that backup for every machine with this name; the name is the one Snaphound shows, and a
machine that is backed up to two places is reported in both. Backups are scanned as before and real findings keep
their alerts. The report sends no alert of its own. An administrator withdraws it on the page of the machine, and the
verdicts are what the scans said again. The token needs the administrator role.

## The second copy

A machine that is backed up to two places, such as a local repository and one off site, appears once per connected
backup. If both carry the same name, the page of each shows the other under *Second copy*: whether it is as current,
whether its newest backup has the same verdict, and, while the backups here are bad, whether the copy still holds a
newer clean one. Upper and lower case of the name do not matter. A copy counts as behind when its newest backup is
older by more than the usual time between backups, at least a day. Missing backups of a copy are reported like those
of any machine.

## The incident report

While the newest backup of a machine is bad, its page offers *Download this as a report*: a text file with the state,
when the trouble began, the report from outside if there is one, the last clean backup with the command that restores
it, the files a restore would not bring back, the findings with their hashes, the last 60 backups and the copies in
other connected backups. It is meant for a ticket, an insurer or whoever restores. The same file comes from
`GET /api/v1/workloads/{id}/incident-report` for any machine. It holds file names from the backups; characters that
could change its layout are replaced by `?`.

## Backups of an unusual size

The page of a machine compares the size of its newest backup with the median of up to seven before it, once there are
at least three. A backup of less than half the usual size raises an alert of the severity high: a drive may not have
been mounted, or the job left something out. One of more than twice the size raises an alert of the severity medium.
Differences below 64 MiB do not count, and a backup that is suspicious already keeps its own alert. For repositories
that do not tell the size of a backup, Snaphound adds up the files when it scans, so the comparison starts with the
backups scanned from this version on.

## Missing backups

After four backups at different times Snaphound knows the usual interval. The next backup is overdue after twice that
time, but never sooner than six hours. If the schedule has a pause that comes back every week, such as nights or
weekends, the limit is a quarter more than that pause; the hour of the day is not taken into account. In the first
week, before a weekend has been seen, it is at least 90 hours. The check needs a
source that could be read since. Switch it off on the page of the machine for those that are no longer backed up.

## Signatures

Changed files are passed to YARA and ClamAV. Both are optional: the rules and the virus scanner each have a switch, and
without them the analysis of changes and the hash lists still work. YARA rules run in YARA-X, the successor of YARA 4. It
reads rules written for YARA 4, but is stricter in a few places. An own rule it does not accept is refused when you save
it. If one that is stored already is refused, *Home* names it and scans wait until you correct it or switch it off. Verdicts are cached by content and rule set, so identical files are
scanned once per rule set. No rules are included; public collections have licenses of their own. Changing the rules affects
snapshots scanned from then on. To check older ones use *Check again*, described below, or *Search → Expert search*
for a single rule.

A scan reads only what is new or changed, so an engine that is switched on later would never see the files that stay
as they are. Snaphound makes up for that: once YARA or ClamAV is switched on, it reads the files that engine has not
seen in the newest backup of each machine once more, one machine at a time and never while a new backup is scanned.
Older backups count as checked where they hold the same content. Which engine has seen how much is on the page
*Machines*, in the list of backups of a machine and, in numbers, on the page of a backup under *What was checked*.
Virtual machines whose disks are only compared by block have no files to check and show a dash. While a configured engine is
unavailable, scans wait instead of passing snapshots unchecked.

*Malware rules* on the page *Protection* turns on [YARA Forge Core](https://yarahq.github.io/), about 5,000 public rules. Nothing is downloaded
until an administrator asks for it. From then on the server fetches the package from github.com once a week, and sends
nothing but the request. A package that is damaged, too small or does not compile is refused and the old rules stay. The
rules are protected by HTTPS only, there is no signature. Many of them have no license, so do not pass the package on.

Not every match of these rules makes a backup *infected*. Two kinds only add an entry of the kind *Indicator* to the
findings and send no alert: rules that call a match suspicious and have a score below 75, and rules for socat, nping,
nmap, nbtscan, microsocks, chisel, gost, frp, ngrok, Process Hacker, AdvancedRun, NSSM, Don't Sleep, HFS, Cheat Engine,
PAExec and NSudo. Otherwise an ordinary `socat` would mark every backup of a server. Attackers use these programs too,
so have a look at the list now and then. Rules for tools made for attacks, such as Mimikatz, rules for remote support
software, which attackers install themselves, and your own rules count in full.

Rules are stored in encoded form, so that a backup of Snaphound's own database does not match them.

A hash list under *Own rules* is typed in or loaded from an address. Give it an `https://` address and the server
fetches the list when you save and once a day from then on, and checks the files of all backups against it, including
the ones scanned long ago. The list is plain text with one SHA-256 per line; text after the hash is its label and lines
starting with `#` are ignored. Columns before the hash, such as a date in a CSV export, are skipped, and so are lines
that hold an MD5 or SHA-1 instead. For an address that wants a key, enter the request header it asks for, such as
`Auth-Key: …`. It is stored encrypted, never shown again and sent to the server of that address only; a redirect to
another server is refused. With another address the header has to be entered again, and viewers see only the server of
the address. The request says nothing about your backups. A list that is empty, has a line that is no
hash or is larger than 256 MiB is refused and the hashes loaded before stay; the page says why, and the next try
follows six hours later.

More lists make the second check of a finding better: a file that a rule matched and whose hash a list knows is
confirmed. Two public ones:

| List | What it holds | How to add it |
|---|---|---|
| signature-base | Hashes of malware from published reports, more than a thousand SHA-256 | *Own rules → Add hash list → Fill in its address*. Snaphound then asks `raw.githubusercontent.com` for it once a day. |
| MalwareBazaar of abuse.ch | Samples of the last 48 hours, or all of them | Needs a free key from abuse.ch. Its export page names the address, with the key in it; paste that as the address. The address is stored and shown as it is. |

No list is loaded unless you add it.

## Scans and checks on request

The page *Scans* shows what is read now, what waits and why, and what came of it.

![The page Scans](screenshots/scans.png)

**When backups are read.** By default as soon as they are found. *Change hours* limits that to days and times of day, in
the time zone of the browser that sets them; hours that end before they begin last into the next morning. *Pause scans*
stops the automatic work for a while or until somebody resumes. Both also hold back the catching up after an engine was
switched on, the simulated attacks, the read tests and the second look at findings. A scan that has begun is finished.
A pause also holds back the scans that were asked for before it; what is started during the pause runs.
Snaphound goes on looking for new backups and reports missing ones, but **a bad backup is noticed later, namely when it
is read**. A pause is shown on every page, and after seven days without an end it stops the
[signal to an outside monitor](notifications.md#if-snaphound-itself-stops).

**Machines at the same time** is a number of its own on that page. *Automatic* means two on a server with at least four
cores and 2 GB of memory for Snaphound, otherwise one. All scans share the signature engines, which use the processor
fully with one machine already, so a higher number mostly helps when the storage or the network is slow. It also takes
more memory.

*Checks and settings → Automatic scans* on the page of a machine leaves that machine out until somebody asks.

**Scan now** on the page *Scans*, on a machine or on a backup looks for new backups and scans what waits, whatever the
schedule says. The older backups of the same machine that wait go first, because each is compared with the one before it.
A scan can be stopped; the backup then counts as failed and is scanned again when somebody asks for it.

**Check again** reads a backup that was scanned already once more, for one backup, the newest or all of a machine, or all
machines. YARA, ClamAV or both look at every file up to `SNAPHOUND_ENGINE_MAX_SIZE`, also at content they have seen
before, and each file is compared with what the scan saw; the result says how many were larger. The result of the backup stays until something new is found, so an alarm never disappears because of
a check. In the newest backup, files the scan could not read are tried again and judged. With neither engine the check
only shows whether everything can still be read and is unchanged. Machines whose disks are only compared by block have
no files to check; for a virtual machine with both, the files inside it are checked.

A backup that was left out, for example because it is older than the first scans go back, can be checked on its own. The
engines and hash lists look at it and a match is reported, but it does not join the history, and whether its files were
encrypted cannot be said. No message is sent about files on the list of known files, or for a machine that keeps malware
on purpose; the matches are listed all the same.

## Sensitive data

Snaphound points out files that hold private keys, access tokens, IBANs and card numbers, so that you know which
backups to guard. They are no alarm and do not change the result of a backup. It looks into the files that people
write and edit, and into nothing else:

- Text, in its first mebibyte: notes and tables (`txt`, `md`, `csv`, `rtf`, `html`), configuration and data (`json`,
  `yaml`, `toml`, `ini`, `conf`, `env`, `xml`, `sql`), key files (`pem`, `key`, `ppk`), scripts and source code.
- Documents up to 16 MiB: Word, Excel and PowerPoint (`docx`, `xlsx`, `pptx`, their templates and macro variants,
  and the older `doc`, `xls`, `ppt`), OpenDocument (`odt`, `ods`, `odp`) and PDF. Their text is unpacked in memory;
  no file is written and no other program is started.
- Files without an extension or with a name that begins with a dot, such as `id_ed25519`, `.env` and `.netrc`, for
  keys and tokens only.

Everything else that happens to be text is left out: fonts, drawings, logs, and the resources of programs and games.
Nobody writes into those, and their long runs of digits pass every check a card number has to pass. A private key
counts only if the key follows the line that announces it; the line alone also stands in lists of file types.

The rule holds for what is stored as well. Findings under the earlier rule that no longer fit are removed with the
first start of a version that has this rule. The documents of the newest backup of each machine are read once in the
background, so that they do not wait until somebody changes them; a machine whose source does not answer is tried
again every five minutes.

Not everything in a document can be read. A PDF that is a scan holds pictures and no text, an encrypted document
shows nothing, and a PDF whose fonts come without the table that names their letters stays closed. In a
spreadsheet a card number typed as a number and not as text is stored in a form that is not recognised.

## Incomplete snapshots

A snapshot is shown as *incomplete* instead of clean when a file could not be read to the end, when an engine
failed on it or ran out of time, or when two files share a name that differs only in undecodable bytes. The next
scan tries those files again; the verdict of the earlier snapshot stays, because nobody saw what it holds.

A scan that fails altogether is repeated after 1, 4, 16 and 64 minutes, then an alert goes out. Alerts also report
snapshots that are skipped because of their date.

The first incomplete snapshot of a machine raises an alert. While the trouble lasts there are no more; the next one comes
after seven complete snapshots.

## Triage

Marking a finding as seen takes it off the list of open ones; the verdict stays, because the file is still in the
backup. Once every finding of a machine is seen, *Home* no longer raises the alarm for it: the machine is listed as
*Infected, seen* or *Suspicious, seen* and its page says so. A report from outside keeps the alarm until it is taken
back. Marking a finding as a false positive removes it from the verdict.

### Known files

A signature sometimes matches a harmless file, for example an installer stub that ships inside a package. Such a file
comes back in every backup, in other machines and under other names. *This file is harmless everywhere* in a finding
puts its SHA-256 on the list of known files; *Own rules → Known files* shows and edits the list, in the format of a hash
list.

- A finding of YARA or ClamAV on that content becomes a false positive, in every machine, now and in later backups. It
  stays listed and names who put the hash on the list.
- Only the content decides. The path of a file never excuses it, and other content under the same path is a finding as
  before.
- A hash that is also on one of your enabled hash lists is not excused.
- There is no public list of harmless files that Snaphound could bring along: the ones that exist are either far too
  large or answer only when asked hash by hash, which would tell a stranger what your backups hold.
- Taking a hash off the list opens its findings again.
- Snaphound does not ask a package registry or anybody else whether a file is genuine. Compare the hash with a source
  you trust before you put it on the list: a file is not harmless because it is the one the registry hands out.

### The second check

A match of one rule is a hint, not a proof. Snaphound therefore looks at each finding of YARA, ClamAV and the hash
lists a second time and says what it found, in the list and in the finding:

- **Confirmed** when a second source agrees: the hash of the file is on one of your enabled hash lists, YARA and ClamAV
  both flag the content, or the same backup has unusual changes.
- **Only one source** when it rests on one rule of one engine. It stays a finding and the backup stays infected: no
  second source is no proof of a false alarm. You decide.
- **Read again.** The file is read from its backup once more, from the newest backup that still holds it, and checked
  with the rules of today; again whenever the rules change, so after an update of the rule feed or of ClamAV. If the
  content is the same and no engine matches it any more, the finding is ruled out and its backups can turn clean. If a
  later rule set matches again, it is open again. A finding you marked as seen is left alone. A file that cannot be read,
  an engine that does not answer and a rule that is only switched off rule nothing out; deleting one of your own rules
  does.
- **Check again.** An administrator can start that reading at once, for one finding in its panel or for the chosen
  ones in the list, instead of waiting for the next change of the rules. The outcome is the same: a finding no rule
  of today matches is ruled out, one that still matches stays, also when it has only one source.

- **VirusTotal**, if you want it. Every finding with a hash has a link that opens the hash on virustotal.com. With a
  key of your own under *Own rules → VirusTotal*, *Check again* also asks VirusTotal about a file whose finding still
  matches and has only one source. Three or more scanners that flag the file confirm the finding. If VirusTotal has known
  the file for a month or more, at least 30 scanners looked at it and none flags it, the finding is ruled out and listed
  under *Ruled out* with that reason; reopen it there if you disagree. A file that VirusTotal has never seen, or has
  known only for days, rules nothing out: malware written for one target is unknown there. Only the SHA-256 is sent.
  Without a key nothing is asked, and the background reading never asks. A free key answers four questions a minute.

All of this covers what was found before, not only new backups: after an upgrade every stored finding of YARA and
ClamAV is read again, a few hundred at a time, and the mark of a machine and the lists work on every finding it has.
A finding of YARA also takes the rank its rule has today. If the feed now calls a rule weak, the finding becomes a
hint; if a rule that was weak now counts in full, the hint becomes malware, its backups are infected and a message
goes out. The same message goes out when a hash list or a hunt finds malware in a backup that was scanned long ago,
once per machine.

*Findings → Weak matches* holds the hits of weak rules: rules that only call a file unusual, and rules for tools that
administrators use as well. They change no verdict, raise no alert and are not counted as open findings, on Home, in
the menu or in `snaphound_open_findings`. They are kept and searchable, because next to a real finding they can matter.

A few rules of the feed match ordinary software through strings that say nothing alone. A match that rests on nothing
but those strings is a weak match as well, while every other match of the same rule counts in full. Today that is one
rule: `DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz` matches `secur32.dll`, `msv1_0.dll` and `kerberos.dll` of Wine through
the names of the logon types and two machine instructions. The files of Mimikatz itself hold more of its strings and
stay malware. Findings that are already stored follow when their file is read again.

One false alarm of the feed is known and stays: `CAPE_Risepro` matches `handle.exe` of Sysinternals. Nobody here could
check against the malware itself what a narrower reading would lose, so the match counts in full. Put the hash on the
list of known files after comparing it with the download from Microsoft.

*Findings → Ruled out* lists what does not count, with the reason: marked by somebody, on the list of known files, on a
machine that holds malware on purpose, or read again without a match. Nothing is deleted, and every one of them can be
opened again.

### Machines that hold malware on purpose

A honeypot, a mail quarantine or a collection of samples is full of malware by design, and every backup of it would be
infected. *Honeypot or malware lab* under *Checks and settings* on the page of such a machine rules out what YARA,
ClamAV and the hash lists find there, also in later backups. The change analysis, canary files and deletions count as before, so encryption of the
machine is still noticed. Only an administrator sets the mark, the audit log records it, and taking it away opens the
findings again. Set it for a machine whose purpose you know, not to quieten one that surprises you.

A version of Snaphound older than this feature does not know the mark and the second reading: after a rollback to it,
what was ruled out stays ruled out, and new findings on such a machine count again.

## Limits

- Encryption that keeps file headers is seen only in formats that are not compressed. PDF, pictures and Office files
  encrypted this way go unnoticed. A few files per day are noticed late or, below 30 in 15 snapshots, not at all.
- Files that were random to begin with (archives, media, encrypted containers) cannot lose structure. They are
  recognised as encrypted only by renames, extensions, or a lost file header.
- A deletion spread over many days, or of less than 30 % of the files, raises no alarm. Snapshots scanned before this check
  existed are not judged again. How often it is wrong
  on private files is not known; [public project histories](measurements.md#files-that-disappear) gave one alarm in 22,490 days.
- The first snapshot of a machine has nothing to compare with. If it was taken after the attack, only signatures
  can tell.
- Files above `SNAPHOUND_MAX_FILE_SIZE` are not read, and files above `SNAPHOUND_ENGINE_MAX_SIZE` are not passed to
  YARA and ClamAV. They do not change the verdict; the snapshot page shows how many there were. The limits inside
  ClamAV (`MaxFileSize`, `MaxScanSize`) apply on top, and ClamAV does not report when it stops at one of them.
- Whether a file changed is judged by content ID in Kopia and on VM disks, elsewhere by size and modification time.
  An attacker can restore both. restic, Borg and snapshot directories on Linux also have the change time (for
  hard-linked files in directories the inode), and a difference there leads to a second look. Proxmox Backup
  Server offers no such hint for containers and hosts: a rewrite that keeps size and time goes unnoticed there.
- Databases that keep random data, replacing a large media library, or encrypting many files yourself can cause false
  alarms.
- [Measurements](measurements.md) covers a few machines and document folders, not your data. No malware was used, so
  there is no measured hit rate for the signatures.

A clean verdict means nothing was found. It is not proof that a snapshot is free of malware.
