# Security

## Reporting

Please report vulnerabilities through GitHub's private vulnerability reporting for this repository, not in a
public issue.

## Model

Snaphound holds credentials to your backups and reads files that may be malicious. It assumes that repository
contents, file names and tool output are hostile, and that the network between browser and service is not trusted
unless you use HTTPS.

| Topic | Measure |
| --- | --- |
| Repositories | read-only access; tools run without locks; local paths are confined to `SNAPHOUND_ALLOWED_ROOTS` after resolving links |
| Stored credentials | XChaCha20-Poly1305, bound to their record; never returned by the API, and asked for again when the destination changes |
| Credentials in use | passed in the tool's environment, or as a file on volatile storage if the tool insists |
| Child processes | argument vectors, no shell, minimal environment, output limits, timeouts |
| Remote servers | TLS verification, pinned PBS fingerprint, mandatory SSH host keys; no option to switch them off |
| First start | the administrator can only be created with a one-time code readable on the server |
| Sign-in | argon2id, a second factor that an administrator can require of everybody (a code from an authenticator app, RFC 6238, each code taken once), limited attempts, `HttpOnly` and `SameSite` cookies, CSRF token and origin check |
| Roles | administrator and viewer, enforced on the server; changes are written to an audit log |
| Browser | strict content security policy, no third-party requests |
| Disks of virtual machines | written by the guests and parsed without mounting, in a child process without credentials, with 1 GiB of memory; on kernels with Landlock it cannot open files (Linux 5.13) or TCP connections (6.7) |
| Downloads | administrators only, logged; flagged files are left out, names in the archive are made safe to unpack |
| Container | unprivileged user, read-only root file system, no capabilities, `no-new-privileges` |

There is no telemetry and no update check. Outgoing connections go to the sources, alert channels and the monitor you
configure, and to ClamAV if enabled. The ClamAV container downloads signatures from its own project, and signed packages
of its system from cdn.alpinelinux.org. If an administrator switches the public YARA rules on, the service fetches them
from github.com once a week. If an administrator stores a key for VirusTotal, *Check again* on a finding sends the
SHA-256 of its file to virustotal.com, and nothing else. VirusTotal then knows that somebody with that key holds a file
with that hash. No file is sent, and nothing is asked without a key or in the background. The link to virustotal.com in
a finding is an ordinary link: your browser opens it when you click.

## Known limits

- Anyone who can read the data directory can read `master.key` and with it all stored credentials. Set
  `SNAPHOUND_MASTER_KEY` from a secret store to separate the two.
- restic, Kopia, Borg, YARA-X and ClamAV parse untrusted data in memory-unsafe or complex code. They run in the same
  container as the service, without privileges, but not in a sandbox of their own.
- restic, Kopia and YARA-X are included as their projects release them. A flaw in a library they were built with stays until
  their next release; the weekly scan lists those.
- Administrators can point sources and webhooks at any address the service can reach.
- Alerts name workloads, snapshots and up to a few reasons. ntfy.sh, Telegram, Meta and mail providers can read them.
  Use a self-hosted service if they must not.
- Ten failed sign-ins lock an account name for 15 minutes, for its owner as well. Keep the service off the public
  internet or behind a proxy that limits access.
- Without HTTPS, passwords and session cookies cross the network in the clear.
