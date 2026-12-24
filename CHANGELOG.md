# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Read-only sources: Proxmox Backup Server, restic, Kopia, BorgBackup and snapshot directories.
- Detection of encryption events by comparing consecutive snapshots.
- Malware checks with YARA rules, ClamAV and SHA-256 lists, and hunts across all indexed snapshots.
- Web interface with roles, audit log and API tokens; alerts through ntfy, Gotify, Telegram, WhatsApp,
  webhook and e-mail.
- Alerts about missing backups, and a weekly or monthly report.
- A weekly simulated attack per workload that shows what the detection would notice.
- Step-by-step help on the page of a workload with a finding.
- Files inside virtual machines on Proxmox Backup Server, and backups encrypted on the client. Sources added before
  this keep comparing blocks only until *Virtual machines* is changed in their settings.
- A weekly read test that compares random files of the newest backup with the scan.
- Download of files and folders from a scanned snapshot.
- YARA Forge Core as an optional rule set that is updated weekly.
- Alerts about incomplete backups.
- A note on each source whether its credentials could delete backups.
- An overview that draws the backups of each workload as the stripes of a hound, with a collar on the last clean one.
- Installation with Docker Compose, as an LXC container on Proxmox VE and as a systemd service.
