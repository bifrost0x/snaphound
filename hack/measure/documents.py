"""Turns a ZIP file of real documents into 24 days of ordinary work.

usage: documents.py <zip> <target> <seed>
"""
import datetime, gzip, io, os, random, shutil, sqlite3, subprocess, sys, zipfile
from pathlib import Path

from PIL import Image

archive, target, seed = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3])
r = random.Random(seed)
DAYS = 24
work = Path('/work')
shutil.rmtree(target, ignore_errors=True)
shutil.rmtree(work, ignore_errors=True)
with zipfile.ZipFile(archive) as z:
    for n in z.namelist():
        if n.endswith('/'):
            continue
        p = work / 'documents' / f'{r.randrange(20):02}' / Path(n).name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(z.read(n))
old = datetime.datetime(2020, 1, 1).timestamp()
for p in work.rglob('*'):
    os.utime(p, (old, old))
now = datetime.datetime.now()


def files(*ext):
    return sorted(p for p in work.rglob('*') if p.is_file() and p.suffix.lower() in ext)


def ordinary(day):
    text = files('.txt', '.csv', '.html', '.xml')
    for p in r.sample(text, min(8, len(text))):
        p.write_bytes(p.read_bytes() + f'\nnote of day {day}\n'.encode())
    pics = files('.jpg')
    for p in r.sample(pics, min(3, len(pics))):
        im = Image.open(p)
        try:
            im.rotate(90, expand=True).save(p, 'JPEG', quality=88)
        except OSError:
            pass  # some pictures of the corpus are damaged
    for i in range(3):
        im = Image.effect_noise((640, 480), 40).convert('RGB')
        q = work / 'camera' / f'IMG_{day:02}{i:02}.jpg'
        q.parent.mkdir(exist_ok=True)
        im.save(q, 'JPEG')
    db = sqlite3.connect(work / 'photos.db')
    db.execute('create table if not exists t(id integer primary key, name text, day int)')
    db.executemany('insert into t(name, day) values(?, ?)', ((f'{r.random()}', day) for _ in range(5000)))
    db.commit()
    db.close()
    (work / 'passwords.kdbx').write_bytes(b'\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5' + r.randbytes(60000))


def reencode():
    for p in files('.jpg'):
        try:
            Image.open(p).save(p, 'JPEG', quality=70)
        except OSError:
            pass


def rename():
    for i, p in enumerate(files('.jpg', '.gif', '.png')):
        p.rename(p.with_name(f'2026-holiday-{i:04}{p.suffix}'))


def compress():
    for p in files('.txt', '.csv'):
        q = p.with_name(p.name + '.gz')
        q.write_bytes(gzip.compress(p.read_bytes()))
        p.unlink()


def archive_folder():
    folder = work / 'documents' / '03'
    shutil.make_archive(str(work / 'documents' / 'folder-03'), 'zip', folder)
    shutil.rmtree(folder)


def move():
    shutil.move(work / 'documents' / '05', work / 'old' / '05')


def encrypt_by_user():
    for p in r.sample(files('.pdf', '.doc', '.xls', '.ppt'), 30):
        subprocess.run(['gpg', '--batch', '--quiet', '--passphrase', 'lab', '--pinentry-mode', 'loopback', '-c', p], check=True)
        p.unlink()


events = {10: rename, 12: reencode, 14: compress, 16: move, 18: archive_folder, 20: encrypt_by_user}
prev = None
for day in range(DAYS):
    if day in events:
        events[day]()
    if day:
        ordinary(day)
    at = now - datetime.timedelta(days=DAYS - day)
    out = target / f'daily-{at:%Y-%m-%d}'
    out.mkdir(parents=True)
    subprocess.run(['rsync', '-a', *([f'--link-dest={prev}'] if prev else []), f'{work}/', f'{out}/'], check=True)
    os.utime(out, (at.timestamp(), at.timestamp()))
    print(day, events[day].__name__ if day in events else '', sum(1 for p in work.rglob('*') if p.is_file()), flush=True)
    prev = out
