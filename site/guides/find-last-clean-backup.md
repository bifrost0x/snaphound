# Find the last clean backup after ransomware

After an attack the newest backup is often the wrong one: it holds the encrypted files. The one you want is the newest from before the encryption began, and you want to be sure before you restore over anything.

## 1. Stop the backup jobs, above all the cleanup

Every further run saves encrypted files, and the cleanup deletes old backups to make room. Those old ones are what you need now. Switch off `restic forget`, `borg prune`, Kopia maintenance or the prune job on Proxmox Backup Server first.

Keep the affected machines off the network, and do not enter the password of the repository on one of them.

## 2. Find out when it began

Look at the times of the encrypted files and of the ransom note. The earliest one is an upper limit: the attacker was inside before that, sometimes for weeks.

With restic, ask which backups hold the traces:

```sh
restic find 'HOW_TO_*'
restic find '*.lockbit'
```

## 3. Narrow it down

With many backups, do not go through them one by one. Take one from the middle: if it is good, the wanted one is newer, otherwise older. Thirty backups take five steps.

To judge one, compare it with the one before it and read a few files from it, of different kinds and from different directories. In restic, `restic ls` shows the paths as the backup holds them:

```sh
restic ls edd85eb2
restic dump edd85eb2 /srv/docs/report.txt | head
```

[Detect encrypted files in backups](detect-encrypted-files-in-backups.md) names the signs.

## 4. Restore next to it, not over it

Restore to an empty disk or a machine without a network. Open documents, start the database, then decide. Keep the encrypted state as well: it may be needed as evidence, and it holds the work done after the last clean backup.

Files from before the encryption can still hold the program that caused it. Set up the system anew and bring back only data where you can.

## With Snaphound

Snaphound judges every backup as it arrives. After an alarm it names the last clean one, shows which newer files a restore would lose and gives the command of your backup program for it. It warns before that backup is deleted by the cleanup, but it cannot stop the deletion.

*Clean* means that nothing was found, not that nothing is there. It is of most use when it ran before the attack, because it compares backups with each other. It is free, open source and at an early version: [install it](../../docs/install.md) or read [what it cannot see](../../docs/detection.md#limits).
