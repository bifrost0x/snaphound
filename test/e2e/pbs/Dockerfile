FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gpg procps e2fsprogs fdisk bsdutils
RUN curl -fsSL -o /usr/share/keyrings/proxmox.gpg https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg \
 && printf 'Types: deb\nURIs: http://download.proxmox.com/debian/pbs\nSuites: trixie\nComponents: pbs-no-subscription\nSigned-By: /usr/share/keyrings/proxmox.gpg\n' > /etc/apt/sources.list.d/pbs.sources \
 && printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d \
 && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends proxmox-backup-server proxmox-backup-client
COPY server.sh fill.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/server.sh /usr/local/bin/fill.sh
EXPOSE 8007
ENTRYPOINT ["/usr/local/bin/server.sh"]
