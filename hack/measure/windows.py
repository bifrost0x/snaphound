"""Unpacks successive releases of open-source Windows programs, newest last.

usage: windows.py <target> <states>
Only files whose SHA-256 the project's release page publishes are used.
"""
import datetime, hashlib, io, os, re, shutil, subprocess, sys, zipfile
from pathlib import Path

import requests

target, states = Path(sys.argv[1]), int(sys.argv[2])
programs = {
    'notepad-plus-plus/notepad-plus-plus': r'npp\..*\.portable\.x64\.zip$',
    'git-for-windows/git': r'MinGit-[\d.]+-64-bit\.zip$',
    'PowerShell/PowerShell': r'PowerShell-.*-win-x64\.zip$',
    'keepassxreboot/keepassxc': r'KeePassXC-[\d.]+-(Win64|x64)\.zip$',
    'x64dbg/x64dbg': r'snapshot_.*\.zip$',
    'BurntSushi/ripgrep': r'x86_64-pc-windows-msvc\.zip$',
    'rclone/rclone': r'windows-amd64\.zip$',
    'restic/restic': r'windows_amd64\.zip$',
    'VSCodium/vscodium': r'^VSCodium-win32-x64-[\d.]+\.zip$',
}
shutil.rmtree(target, ignore_errors=True)
work = Path('/work')
releases = {}
for repo, pattern in programs.items():
    found = []
    for rel in requests.get(f'https://api.github.com/repos/{repo}/releases?per_page=100', timeout=60).json():
        if rel['prerelease']:
            continue
        for a in rel['assets']:
            if re.search(pattern, a['name']) and (a.get('digest') or '').startswith('sha256:'):
                found.append((rel['published_at'], rel['tag_name'], a['browser_download_url'], a['digest'][7:]))
                break
    releases[repo] = sorted(found)[-states:]
    print(repo, [f[1] for f in releases[repo]], flush=True)

now, prev = datetime.datetime.now(), None
for i in range(states):
    for repo, found in releases.items():
        k = i - (states - len(found))
        if k < 0:
            continue
        _, _, url, digest = found[k]
        data = requests.get(url, timeout=300).content
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f'{url}: wrong checksum')
        out = work / 'Program Files' / repo.split('/')[1]
        shutil.rmtree(out, ignore_errors=True)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                p = Path(os.path.normpath(out / info.filename))
                if not p.is_relative_to(out):
                    sys.exit(f'{url}: path outside of the target')
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(z.read(info))
                t = datetime.datetime(*info.date_time).timestamp()
                os.utime(p, (t, t))
    at = now - datetime.timedelta(days=states - i)
    day = target / f'daily-{at:%Y-%m-%d}'
    day.mkdir(parents=True)
    subprocess.run(['rsync', '-a', *([f'--link-dest={prev}'] if prev else []), f'{work}/', f'{day}/'], check=True)
    os.utime(day, (at.timestamp(), at.timestamp()))
    print(i, sum(1 for p in work.rglob('*') if p.is_file()), flush=True)
    prev = day
