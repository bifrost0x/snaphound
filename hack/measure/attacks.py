"""Adds one night with an attack to the first ten days of a document set.

usage: attacks.py <document set> <target> <seed>
Every variant becomes a directory of snapshots of its own.
"""
import base64, datetime, os, random, shutil, subprocess, sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

src, target, seed = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
KEEP = 10
BLOCK = 16 << 10
history = sorted(src.glob('daily-*'))[:KEEP]
shutil.rmtree(target, ignore_errors=True)
now = datetime.datetime.now()


def aes(data, r):
    return Cipher(algorithms.AES(r.randbytes(32)), modes.CTR(r.randbytes(16))).encryptor().update(data)


def replace(p, data, name=None):
    p.unlink()  # never write through a hard link into the history
    p.with_name(name or p.name).write_bytes(data)


def blocks(data, r, first):
    out = bytearray(data)
    for i in range(first * BLOCK, len(out), 2 * BLOCK):
        out[i:i + BLOCK] = aes(bytes(out[i:i + BLOCK]), r)
    return bytes(out)


variants = {
    'extension': lambda p, d, r: replace(p, aes(d, r), p.name + '.qxv7'),
    'in-place': lambda p, d, r: replace(p, aes(d, r)),
    'random-names': lambda p, d, r: replace(p, aes(d, r), r.randbytes(12).hex()),
    'first-64k': lambda p, d, r: replace(p, aes(d[:65536], r) + d[65536:]),
    'alternate-blocks': lambda p, d, r: replace(p, blocks(d, r, 0)),
    'header-kept': lambda p, d, r: replace(p, blocks(d, r, 1)),
    'base64': lambda p, d, r: replace(p, base64.b64encode(aes(d, r))),
    'zeros': lambda p, d, r: replace(p, bytes(len(d))),
}


def link(day, out, ago):
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['cp', '-al', day, out], check=True)


def stamp(out, ago):
    t = (now - datetime.timedelta(days=ago)).timestamp()
    os.utime(out, (t, t))


def name(ago):
    return f'daily-{now - datetime.timedelta(days=ago):%Y-%m-%d}'


def hit(out, how, count, r):
    left = sorted(p for p in out.rglob('*') if p.is_file() and not p.is_symlink())
    left = [p for p in left if p not in done]
    for p in r.sample(left, min(count, len(left))):
        d = p.read_bytes()
        before = set(p.parent.iterdir())
        how(p, d, r)
        done.add(p)
        done.update(set(p.parent.iterdir()) - before)


for label, how in variants.items():
    for count in (5, 10, 20, 50, 100, 300, 10**6):
        done = set()
        r = random.Random(f'{seed}{label}{count}')
        base = target / f'{label}-{"all" if count == 10**6 else count}'
        for i, day in enumerate(history):
            link(day, base / name(KEEP + 1 - i), 0)
            stamp(base / name(KEEP + 1 - i), KEEP + 1 - i)
        out = base / name(1)
        link(history[-1], out, 0)
        hit(out, how, count, r)
        stamp(out, 1)

# A few files every night. Files encrypted earlier stay encrypted.
for per in (5, 10, 20):
    done = set()
    r = random.Random(f'{seed}slow{per}')
    base = target / f'slow-{per}'
    for i, day in enumerate(history):
        link(day, base / name(KEEP + 10 - i), 0)
        stamp(base / name(KEEP + 10 - i), KEEP + 10 - i)
    last = history[-1]
    for night in range(10):
        out = base / name(10 - night)
        link(last, out, 0)
        done = {out / p.relative_to(last) for p in done}
        hit(out, variants['extension'], per, r)
        stamp(out, 10 - night)
        last = out

done = set()
base = target / 'before-first'
for ago in (2, 1):
    if ago == 2:
        link(history[-1], base / name(2), 0)
        hit(base / name(2), variants['extension'], 10**6, random.Random(seed))
    else:
        link(base / name(2), base / name(1), 0)
    stamp(base / name(ago), ago)
print(len(list(target.iterdir())), 'attack histories')
