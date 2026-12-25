#!/usr/bin/env python3
"""Applies the rule for files that disappear to the history of Git repositories.

    histories.py <directory>

The directory holds clones made with
    git clone --bare --filter=blob:none --single-branch <url>
"""
import datetime
import pathlib
import subprocess
import sys

# The limits in internal/scan/anomaly.go.
LOST_MIN, LOST_RATIO = 20, 0.30


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def snapshots(repo, step):
    """File counts of the last commit of a day, with at least step days in between."""
    days = {}
    log = git(repo, "log", "--first-parent", "--since=2020-12-25", "--until=2026-12-25", "--format=%H %cs", "HEAD")
    for line in log.decode().splitlines():
        commit, day = line.split()
        days.setdefault(day, commit)
    last = None
    for day in sorted(days):
        number = datetime.date.fromisoformat(day).toordinal()
        if last is None or number - last >= step:
            last = number
            yield day, git(repo, "ls-tree", "-r", "--name-only", "-z", days[day]).count(b"\0")


for step in (1, 7):
    compared = 0
    for repo in sorted(pathlib.Path(sys.argv[1]).iterdir()):
        before = None
        for day, files in snapshots(repo, step):
            if before is not None:
                compared += 1
                lost = before - files
                if lost > 0 and (files == 0 or lost >= LOST_MIN and lost >= LOST_RATIO * before):
                    print(f"{repo.name} {day}: {before} -> {files}")
            before = files
    print(f"at least {step} day(s) apart: {compared} compared")
