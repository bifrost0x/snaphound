# Detection

## Change analysis

Snaphound keeps an index of every file version with size, hash, entropy and detected type. For each new snapshot
it asks two questions.

1. **Is the amount of change unusual?** The share of modified, renamed and removed files is compared with the
   median of the last snapshots, scaled by their usual spread. With fewer than five earlier snapshots a fixed
   threshold of 30 % applies.
2. **Do the changes look like encryption?** A file counts as encrypted if it had a recognisable structure before
   and is random data now, or if a new file is random data although its extension promises something else. Added to
   that are mass renames that append one extension, extensions known from ransomware, and ransom note names.

Enough encrypted files raise an alarm even when the amount of change is normal. A large but ordinary change, such
as a system upgrade, does not. Later snapshots stay suspicious for as long as the encrypted files in them amount to at
least half of the first count. Touching, copying or encrypting them again does not change that.

Where VM disks are compared by block there are no files to look at. There, an alarm needs both an unusual share of changed blocks and nearly all of
them being random data.

## Simulated attack

![Simulated attack](screenshots/self-test.png)

Once a week, and on request, Snaphound tests each workload whose newest snapshot is clean. It takes the files of that
snapshot from the index, replaces them on paper with random data and lets the same code judge the result that judges
real scans. It tries all files encrypted in place, all files encrypted and renamed, and then looks for the smallest
number of files that still raises an alarm. For images it does the same with blocks. Neither the repository nor the
index changes.

The result holds for an attack in one night on files like those in the snapshot. It does not cover an attacker who
encrypts a few files per night, or one who disguises the encrypted data.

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

## Missing backups

After four backups at different times Snaphound knows the usual interval. The next backup is overdue after twice that
time, but never sooner than six hours. If the schedule has a pause that comes back every week, such as nights or
weekends, the limit is a quarter more than that pause; the hour of the day is not taken into account. In the first
week, before a weekend has been seen, it is at least 90 hours. The check needs a
source that could be read since. Switch it off on the workload page for machines that are no longer backed up.

## Signatures

Changed files are passed to YARA and ClamAV. Verdicts are cached by content and rule set, so identical files are
scanned once per rule set. No rules are included; public collections have licenses of their own. Changing the rules affects
snapshots scanned from then on. To search older ones start a hunt. While a configured engine is
unavailable, scans wait instead of passing snapshots unchecked.

The page *Rules* offers [YARA Forge Core](https://yarahq.github.io/), about 5,000 public rules. Nothing is downloaded
until an administrator asks for it. From then on the server fetches the package from github.com once a week, and sends
nothing but the request. A package that is damaged, too small or does not compile is refused and the old rules stay. The
rules are protected by HTTPS only, there is no signature. Many of them have no license, so do not pass the package on.

## Incomplete snapshots

A snapshot is shown as *incomplete* instead of clean when a file could not be read to the end, when an engine
failed on it or ran out of time, or when two files share a name that differs only in undecodable bytes. The next
scan tries those files again; the verdict of the earlier snapshot stays, because nobody saw what it holds.

A scan that fails altogether is repeated after 1, 4, 16 and 64 minutes, then an alert goes out. Alerts also report
snapshots that are skipped because of their date.

The first incomplete snapshot of a workload raises an alert. While the trouble lasts there are no more; the next one comes
after seven complete snapshots.

## Triage

Acknowledging a finding takes it off the list of open ones; the verdict stays, because the file is still in the
backup. Marking it as a false positive removes it from the verdict.

## Limits

- Encryption that keeps file headers, or that touches a few files per day, can stay below the thresholds.
- Files that were random to begin with (archives, media, encrypted containers) cannot lose structure. They are
  recognised as encrypted only by renames, extensions, or a lost file header.
- The first snapshot of a workload has nothing to compare with. If it was taken after the attack, only signatures
  can tell.
- Files above `SNAPHOUND_MAX_FILE_SIZE` are not read, and files above `SNAPHOUND_ENGINE_MAX_SIZE` are not passed to
  YARA and ClamAV. They do not change the verdict; the snapshot page shows how many there were. The limits inside
  ClamAV (`MaxFileSize`, `MaxScanSize`) apply on top, and ClamAV does not report when it stops at one of them.
- Whether a file changed is judged by content ID in Kopia and on VM disks, elsewhere by size and modification time.
  An attacker can restore both. restic, Borg and snapshot directories on Linux also have the change time (for
  hard-linked files in directories the inode), and a difference there leads to a second look. Proxmox Backup
  Server offers no such hint for containers and hosts: a rewrite that keeps size and time goes unnoticed there.
- Databases that keep random data, or replacing a large media library, can cause false alarms.
- The thresholds were set with synthetic data. There are no measured detection or false alarm rates.

A clean verdict means nothing was found. It is not proof that a snapshot is free of malware.
