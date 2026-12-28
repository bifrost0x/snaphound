# Copy only what was checked

A copy at another place helps against fire, theft and an attacker who gets at the first repository. It does not help if
the encrypted night is copied as well and the clean ones are cleaned up there. Let the copy wait until Snaphound has
looked at the newest backups.

## The question

```sh
curl -sS --fail-with-body -X POST --retry 90 --retry-delay 60 --retry-connrefused \
  -H "Authorization: Bearer $(cat /root/snaphound.token)" \
  http://snaphound.lan:8484/api/v1/sources/1/gate
```

The command succeeds only when the newest backups are clean. Join your copy command to it with `&&`, or let the script
stop when it fails.

*Sources → Copy only clean backups* shows this command with the right address. Create a token with the role Viewer under
*Settings → API tokens* and store it in a file that only the user of the script can read (`chmod 600`).

Snaphound first reads the list of backups again, so that a backup it has not seen yet does not pass because of the one
before it. Then it answers for the newest backup of every machine in the source:

| Status | State | Meaning |
| --- | --- | --- |
| 200 | `clean` | All of them were scanned and nothing was found |
| 503 | `waiting` | A scan is not finished, or the repository cannot be read. curl asks again, here for up to 90 minutes |
| 409 | `blocked` | Something was found, a backup could not be scanned or read completely, or there is none |

Everything but a 200 keeps the copy from starting, also when Snaphound does not run. The answer names the reason per
machine. The first scan of a large repository can take longer than 90 minutes; wait for it before you set this up.

A backup that waits for the hours set under *Scans*, or for the end of a pause, keeps the answer at `waiting`. Let the hours
begin well before the copy does.

Two parameters change what is asked. `?machine=NAME` limits it to one machine and can be repeated; an unknown name is an
error. `?allow=incomplete` accepts backups with files that could not be read, `?allow=unscanned` machines whose newest
backup could not be scanned. A finding always blocks.

## Recipes

The commands follow the manuals of the programs. Try yours by hand before you rely on it.

**Proxmox Backup Server.** The second server pulls. Remove the schedule of its sync job and run this there from a timer,
with the names of the remote and both datastores:

```sh
curl … && proxmox-backup-manager pull main-pbs main-store offsite-store
```

**restic**

```sh
curl … && restic -r sftp:backup@offsite:/srv/restic copy --from-repo /srv/restic
```

The second repository has to exist. `RESTIC_FROM_PASSWORD_FILE` names the password of the first one, `RESTIC_PASSWORD_FILE`
that of the second.

**Kopia, Borg, directories.** Use what you copy with today, for example `rclone copy`. A command that also deletes at
the destination, such as `rclone sync`, takes away there what an attacker deleted here.

## Limits

- Only the newest backup of each machine is judged. Older ones with a finding are copied as well if your command copies
  the whole repository.
- A backup that arrives between the answer and the copy is copied unchecked. Run this after the last backup of the night.
- While a finding is open nothing is copied. Let the timer report failures, and look at the finding soon.
- The gate asks. It cannot stop somebody who controls the machine the copy runs on. Keep the second place out of reach
  of the first: let it fetch the backups, and give the first no right to delete there.
