#!/usr/bin/env bash
# Serves the fixture repositories over SSH, HTTPS and S3. Writes what a
# client needs to connect to /out and touches /out/ready when done.
set -euo pipefail
host=${1:?host name}
install -d /out /s3 /home/repo/.ssh

ssh-keygen -q -t ed25519 -N '' -f /out/id
install -m 0600 -o repo -g repo /out/id.pub /home/repo/.ssh/authorized_keys
# As docs/sources.md recommends for folders.
ssh-keygen -q -t ed25519 -N '' -f /out/id_files
echo "restrict,command=\"internal-sftp -R\" $(cat /out/id_files.pub)" >> /home/repo/.ssh/authorized_keys
cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub > /out/host_key
chown repo:repo /home/repo/.ssh && chmod 0700 /home/repo/.ssh
for key in /etc/ssh/ssh_host_*_key.pub; do echo "$host $(cut -d' ' -f1,2 "$key")"; done > /out/known_hosts
/usr/sbin/sshd

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -keyout /tmp/tls.key -out /out/ca.pem -subj "/CN=$host" -addext "subjectAltName=DNS:$host" 2>/dev/null
echo "scan:{SHA}$(printf rest-password | openssl dgst -binary -sha1 | base64)" > /tmp/htpasswd
rest-server --path /fixtures --append-only --listen :8000 --htpasswd-file /tmp/htpasswd \
  --tls --tls-cert /out/ca.pem --tls-key /tmp/tls.key &

cp -R /fixtures/restic /s3/restic
mkdir /s3/kopia
export ROOT_ACCESS_KEY=e2eaccess ROOT_SECRET_KEY=e2esecretkey
versitygw --port :7070 posix /s3 &
sleep 2
export HOME=/tmp KOPIA_PASSWORD=e2e-test-passphrase KOPIA_CHECK_FOR_UPDATES=false
kopia repository connect filesystem --path /fixtures/kopia --readonly
kopia repository sync-to s3 --bucket kopia --endpoint 127.0.0.1:7070 --disable-tls --region us-east-1 \
  --access-key "$ROOT_ACCESS_KEY" --secret-access-key "$ROOT_SECRET_KEY"
touch /out/ready
wait -n
