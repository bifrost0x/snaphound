# Install

Snaphound needs one process, one data directory and read access to your backups. 1 GB of memory is enough for
file backups with YARA, tested with two million files in one snapshot; ClamAV needs about 2 GB on top. For every
million files plan about 1 GB in the data directory.

## Where to run it

Run it close to the backups, because it reads all of their content once: on the machine that holds them, or on one with
a fast connection to it. Keep it apart from the machines that are backed up, so that an attacker there does not reach
Snaphound as well. For the same reason alerts and the [monitor](notifications.md#if-snaphound-itself-stops) belong on
another machine, or at a service outside.

## Docker Compose

```sh
mkdir snaphound && cd snaphound
curl -fsSLO https://raw.githubusercontent.com/bifrost0x/snaphound/main/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/bifrost0x/snaphound/main/.env.example
docker compose up -d
docker compose exec snaphound snaphound setup-code
```

The last command prints the setup code and has to run in this folder. The page that asks for the code shows a command
that runs from any directory.

This pulls `ghcr.io/bifrost0x/snaphound:latest`, which is the main branch after its tests passed. Set
`SNAPHOUND_IMAGE` in `.env` to a version such as `ghcr.io/bifrost0x/snaphound:0.1.1` to stay on a release. To
build the image from the source, run `make image` in a checkout of the repository and set
`SNAPHOUND_IMAGE=snaphound:local`.

To update, fetch the compose file as well as the image. A new version can need a service that the old file does not
start. Your settings stay in `.env`; changes made in `compose.yaml` itself have to be made again. In the folder of the
installation:

```sh
curl -fsSLO https://raw.githubusercontent.com/bifrost0x/snaphound/main/compose.yaml
docker compose pull
docker compose up -d
```

`SNAPHOUND_BACKUPS` is mounted read-only at `/backups`. When you add a source, use the path inside the
container, for example `/backups/restic-nas`.

### Read access to local repositories

The container runs as user 10001. Repositories are often readable by their owner only. Either run the container
as that owner:

```sh
# .env
SNAPHOUND_UID=1000
SNAPHOUND_GID=1000
```

or grant read access with an ACL, including a default for files written later:

```sh
setfacl -R -m u:10001:rX -m d:u:10001:rX /srv/backups
```

After changing the user of an existing installation hand the data volume over once:

```sh
docker compose down
docker run --rm -v snaphound_data:/data alpine:3.25 chown -R 1000:1000 /data
docker compose up -d
```

If files stay unreadable, snapshots get the verdict *Incomplete* instead of *Clean*.

### ClamAV

The compose file starts ClamAV next to Snaphound. It sleeps, without signatures and with next to no memory, until an
administrator turns on *Protection → Virus scanner*. Then it downloads its signatures, which takes a few minutes, and
needs about 2 GB of memory, for a moment slightly more when it loads new signatures; scans wait until it answers.
Switched off, it ends and sleeps again. The container asks Snaphound for the switch every 20 seconds at `/healthz`,
inside the network of the stack.

Each time it is switched on, the container also loads the security updates of its system and the package `mimalloc2`
from cdn.alpinelinux.org. With that package ClamAV checks small files almost twice as fast. Without a connection it
starts after 90 seconds at the latest, only slower; its log then says *runs without mimalloc*. The image exists for amd64
only.

Once it answers, ClamAV checks the newest backup of each machine, also the files that were read before it was on. For
that these files are read from the backup once more, which with large backups can take as long as the first scan. The
page *Machines* shows under *Checked for malware* how far it is. To have ClamAV look at one machine or an older backup
right away, use *Check again* on its page; see [detection.md](detection.md#scans-and-checks-on-request).

If Snaphound says that no virus scanner was found at `clamav:3310`, the container `clamav` does not run. Usually the
compose file is from before the switch; update it as described above.

An installation that set `SNAPHOUND_CLAMD` and the profile `clamav` before keeps scanning with ClamAV. With the new
compose file neither is needed; remove `COMPOSE_PROFILES` when you update the file.

Without Docker, or for a ClamAV of your own, set `SNAPHOUND_CLAMD` to the `host:port` or the socket of clamd. The
switch then turns the use of that one on and off.

## Dockhand

Dockhand deploys the compose file straight from this repository and runs the released image.

1. *Stacks → From Git → Add new*: the URL `https://github.com/bifrost0x/snaphound.git` and the branch.
2. Stack name `snaphound`, compose file `compose.yaml`. Leave the context directory empty.
3. Add the variables and create the stack.

| Variable | Value |
| --- | --- |
| `SNAPHOUND_BIND` | address of the host to listen on. Without it that is every address; `127.0.0.1` lets only the host itself reach the interface, for a reverse proxy on it |
| `SNAPHOUND_BACKUPS` | absolute path of local repositories on the host. Leave it out if you only use network sources such as Proxmox Backup Server |
| `SNAPHOUND_UID`, `SNAPHOUND_GID` | owner of these repositories, see above. Set them before the first start |

The interface is on port 8484. For the first administrator it asks for a code and shows the command that prints it,
`docker exec` with the ID of the container, which runs from any directory on the Docker host. Or open the shell of the
container in Dockhand and run `snaphound setup-code`. `docker compose exec` does not work here, because the compose file
is not in a folder of yours. Every start makes a new code until the account exists.

To update, deploy the stack again or switch on scheduled sync. Accounts, settings and results are in the volume
`snaphound_data` and stay. Keep a copy of `master.key` from it; without it stored credentials cannot be read.

Deploy from Git as described. A compose file exported from the running container loses the options of the `tmpfs`
lines, among them the owner and `noexec`. Snaphound still starts with a bare `- /run/snaphound`, but keep the lines as
they are in `compose.yaml`.

## Proxmox VE

Paste this into the shell of the Proxmox VE host, as root. It downloads the newest release, compares the checksums,
creates an unprivileged Debian 13 container and installs Snaphound in it:

```sh
mkdir -p snaphound-install && cd snaphound-install
base=https://github.com/bifrost0x/snaphound/releases/latest/download
curl -fsSL --remote-name-all $base/proxmox-lxc.sh $base/install.sh $base/snaphound.service $base/SHA256SUMS
version=$(sed -n 's/.* snaphound_\(.*\)_linux_amd64$/\1/p' SHA256SUMS)
sha256sum -c --ignore-missing SHA256SUMS && bash proxmox-lxc.sh --version "$version"
```

At the end it prints the address and the setup code. The container takes the next free ID, an address from DHCP on
`vmbr0` and 16 GB on `local-lvm`; `bash proxmox-lxc.sh --help` lists the options to change that. The checksums come from
the same place as the files, so they show a damaged download, not a forged release.

For local repositories add `--backups` with their directory on the host, for example `--backups /tank/backups`. For
Proxmox Backup Server and other network sources it is not needed. The container gets the newest release; this
documentation follows the main branch and can be ahead of it. With a binary you built yourself use
`deploy/proxmox-lxc.sh --binary ../snaphound` in a checkout instead of `--version`.

Users in an unprivileged container are shifted: ID 999 inside is 100999 on the host. Look up the ID with
`pct exec <id> -- id -u snaphound` and grant access on the host:

```sh
setfacl -R -m u:100999:rX -m d:u:100999:rX /tank/backups
```

## Debian 13 without a container

```sh
cd deploy
./install.sh --binary ../snaphound
```

The script installs Borg and the SSH client from Debian, restic, Kopia and YARA-X from their releases with a
pinned checksum, and a sandboxed systemd service. Settings live in `/etc/snaphound/snaphound.env`. Run it again to
update. `snaphound setup-code` shows the setup code again. `ProtectHome` hides `/home`; keep repositories elsewhere or add a drop-in with `BindReadOnlyPaths=`.

## Build the binary

Requires Go and Node.js in the versions named in `go.mod` and `web/package.json`.

```sh
make
```

## HTTPS

Put a reverse proxy in front, or set `SNAPHOUND_TLS_CERT` and `SNAPHOUND_TLS_KEY`. Behind a proxy set the
external address and the proxy's network, otherwise the sign-in limit counts all users as one:

```sh
SNAPHOUND_PUBLIC_URL=https://snaphound.example.com
SNAPHOUND_TRUSTED_PROXIES=172.16.0.0/12
```

## Backup and update

Back up the data directory. It holds the database and `master.key`, which decrypts the stored credentials; keep
the key separately if the copy leaves your control. Stop the service first or copy the database with
`sqlite3 snaphound.db ".backup copy.db"`. Schema changes are applied on start.

A lost administrator password is replaced with:

```sh
docker compose exec -T snaphound snaphound reset-password admin <<< 'new password'
```

Without Docker, as root:

```sh
runuser -u snaphound -- snaphound reset-password admin <<< 'new password'
```

## Second factor

Every user can turn on a second factor under *Settings → Account*: signing in then asks for the password and a code
of six digits from an authenticator app (TOTP). Snaphound shows the key once, as text and as a link for the phone that
holds the app; it does not draw a QR code. The key is stored encrypted with `master.key`. A code works once, and wrong
codes count against the same limit as wrong passwords. Turning it on signs the user out everywhere else. API tokens
are not affected, so keep them as carefully as before.

The clocks of the server and the phone have to agree to within half a minute. Without the phone, an administrator
removes the second factor of a user under *Settings → Users*. For the last administrator:

```sh
docker compose exec -T snaphound snaphound reset-second-factor admin
```

Without Docker, as root:

```sh
runuser -u snaphound -- snaphound reset-second-factor admin
```

An administrator who has a second factor can require it of everybody under *Settings → Users*. A user without one
then sees only the page that sets it up, and the API answers `403` to that session for
everything else. API tokens keep working. Removing the second factor of a user leads them to the same page at their
next click.

A version of Snaphound older than this feature does not know the second factor: after a rollback to it, the password
alone signs in.

## If Snaphound is lost

Snaphound only reads. Your backups do not need it, and a restore works without it. What it knows about them it can
read again.

With a copy of the data directory: install Snaphound as above, stop it, put the copy in place of the new data directory
and start it. Accounts, sources, verdicts and settings are back. The stored credentials need the `master.key` from the
same copy.

Without a copy:

1. Install Snaphound as above and open it with the new setup code.
2. Add every source again. This needs the repository passwords, the token of the Proxmox Backup Server and its key
   file. Snaphound cannot hand them out from a lost data directory, so keep them in a second place.
3. Wait until Home shows nothing left to read. Each machine is read from its oldest backup to its newest, so until then
   *last clean backup* names an older one than it will in the end.

The verdicts come out the same as before, because they follow from the backups alone. This was tried with fifteen
backups each in a restic repository and on a Proxmox Backup Server, with a day without a backup, a large deletion and an
encryption among them: after deleting the installation with its data directory and installing it again, every verdict,
every reason and the last clean backup of every machine were the same. A source is read back as far as the number of
backups you set for it; older ones are listed without a verdict.

Not coming back without the copy:

- accounts, API tokens and the address of the regular signal. Scripts that ask before a copy need a new token, and
  the number of the source in their address may have changed
- where messages go, your own rules and lists of hashes, hunts
- what you noted on findings, the results of the weekly self-test and read test, and the audit log
- the record of backups that have been deleted on the backup server in the meantime
