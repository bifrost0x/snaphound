# Architecture

One Go process with an embedded web interface and a SQLite database. Backup tools and YARA-X run as child
processes, ClamAV is reached over its socket, Proxmox Backup Server over HTTPS.

```
web interface ── REST API ── service ─┬─ sync loop      asks each source for its snapshots
                                      ├─ scan workers   manifest → changed files → engines → verdict
                                      ├─ hunts          search the index, read contents only for YARA
                                      └─ alerts
source adapters: pbs · restic · kopia · borg · dir
```

| Package | Responsibility |
| --- | --- |
| `internal/source` | one read-only adapter per backup tool behind a small interface |
| `internal/disk` | read-only parsers for the disks of virtual machines and for Proxmox archives, and the child process they run in |
| `internal/analyze` | entropy, file types, ransomware names, sensitive data |
| `internal/engine` | YARA rules with YARA-X, and ClamAV |
| `internal/scan` | the steps of a scan and the anomaly score |
| `internal/store` | schema and all queries |
| `internal/service` | scheduling, hunts, alerts |
| `internal/api` | HTTP, sessions, roles, static files |
| `internal/secret`, `internal/auth`, `internal/execx`, `internal/notify` | encryption at rest, passwords and tokens, child processes, alert channels |

## Decisions

**The index stores intervals.** A file version has a first and a last snapshot number. An unchanged file costs no
new row, and a finding attached to a version applies to every snapshot that contains it. This is why a new hash
list reaches back into history without reading backups.

**A scan is one transaction.** The manifest is staged, compared and enriched on the side. Only the last step
touches the index, so an interrupted scan leaves no trace there. After an orderly stop it is repeated; if the process
died, that counts as a failed attempt, so that one snapshot cannot keep the service in a restart loop.

**Snapshots are scanned oldest first, per workload.** A workload is what the interface calls a machine. Comparison needs the previous state. Snapshots that appear
later but are older than the index are skipped.

**Native tools instead of format parsers.** The adapters call the original programs with argument vectors, never
through a shell. That keeps repository formats, encryption and storage backends out of this code base. Proxmox Backup
Server is the exception: its reader protocol is spoken directly, because the management API can neither hand out single
chunks nor decrypt.

**Disks are parsed, not mounted.** Mounting needs privileges and hands images written by a possibly infected guest to the
kernel. The parsers are plain Go, fuzzed, and run in a child process that gets blocks through a pipe. The child
answers where the content of a file is stored; the parent checks the range and reads it itself.

**One or many reads.** Fetching single files costs a process start each, streaming costs the whole snapshot. The
adapter estimates both and takes the cheaper one.

## Adding a source

Implement `source.Source` in a new file, call `register` with the form fields, and add the tool to the test
fixtures. The web interface builds the form from the fields.

## Patents

Anomaly detection on backups is a field in which vendors hold patents. The method here was designed from published
descriptions of ransomware behaviour and from the tools' own documentation: change rate against the workload's
history, byte entropy, file signatures and names. No patent search has been made. If you plan to ship this
commercially, have that checked.
