#!/usr/bin/env bash
# Runs in a container of an old Debian or Ubuntu image. Upgrades it date by
# date from the archive of snapshots and keeps the state after each step in
# /lab/<name>/daily-<date>, unchanged files as hard links.
set -uo pipefail
name=$1 archive=$2 suite=$3 next=$4 release_step=$5; shift 5
steps=("$@")
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
printf 'Dpkg::Options {"--force-confold";};\nAcquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/90lab
apt-get -qq update && apt-get -qqy install ca-certificates >/dev/null 2>&1
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*

sources() { # date suite
  case $archive in
    debian)
      echo "deb [trusted=yes] https://snapshot.debian.org/archive/debian/$1T000000Z $2 main"
      echo "deb [trusted=yes] https://snapshot.debian.org/archive/debian/$1T000000Z $2-updates main"
      echo "deb [trusted=yes] https://snapshot.debian.org/archive/debian-security/$1T000000Z $2-security main" ;;
    ubuntu)
      for p in "$2" "$2-updates" "$2-security"; do
        echo "deb [trusted=yes] https://snapshot.ubuntu.com/ubuntu/$1T000000Z $p main universe"
      done ;;
  esac > /etc/apt/sources.list
}

packages="rsync git sqlite3 postgresql postgresql-contrib nginx logrotate python3 python3-pip openssh-server nmap
  netcat-openbsd hydra john tcpdump socat curl vim zip xz-utils gnupg perl gcc make nodejs php-cli samba redis-server"

daily() { # step
  local v i
  v=$(find /usr/lib/postgresql -mindepth 1 -maxdepth 1 -printf "%f\n" | sort -n | tail -n 1)
  [ -n "$(pg_lsclusters -h)" ] || pg_createcluster "$v" main >/dev/null 2>&1
  v=$(pg_lsclusters -h | awk 'NR==1{print $1}')
  pg_ctlcluster "$v" main start >/dev/null 2>&1; sleep 2
  if [ "$1" = 0 ]; then
    su postgres -c 'createdb shop; pgbench -i -s 5 shop' >/dev/null 2>&1
  fi
  su postgres -c 'pgbench -t 2000 shop' >/dev/null 2>&1
  pg_ctlcluster "$v" main stop -m fast >/dev/null 2>&1
  python3 - "$1" <<'PY'
import datetime, os, random, sqlite3, sys
step = int(sys.argv[1]); r = random.Random(step)
os.makedirs('/srv/home', exist_ok=True)
db = sqlite3.connect('/srv/home/states.db')
db.execute('create table if not exists states(id integer primary key, entity text, state text, at real)')
db.executemany('insert into states(entity,state,at) values(?,?,?)',
    ((f'sensor.{r.randrange(400)}', f'{r.uniform(0,90):.2f}', step*86400+i*1.7) for i in range(50000)))
db.commit(); db.close()
with open('/var/log/nginx/access.log', 'a') as f:
    for i in range(30000):
        f.write(f'10.0.{r.randrange(9)}.{r.randrange(255)} - - [{step:02}/Jan/2026:{i//3600%24:02}:{i//60%60:02}:{i%60:02} +0000] "GET /{r.choice(["", "app.js", "api/v1/state", "img/%d.png" % r.randrange(900)])} HTTP/1.1" {r.choice([200,200,200,304,404])} {r.randrange(90000)}\n')
PY
  chown -R www-data /var/log/nginx; logrotate -f /etc/logrotate.d/nginx >/dev/null 2>&1
  mkdir -p /srv/repo; cd /srv/repo || return
  git init -q 2>/dev/null; git config user.name lab; git config user.email lab@example.com
  cp -R /usr/share/perl/*/unicore/lib . 2>/dev/null
  for i in 1 2 3; do echo "$1 $i $(date +%s%N)" >> "notes-$i.txt"; git add -A; git commit -qm "step $1.$i"; done
  [ $(($1 % 6)) = 5 ] && git gc -q --prune=now
  cd /
}

keep() { # step
  local day prev
  day=daily-$(date -d "$(( ${#steps[@]} - $1 )) days ago" +%F)
  prev=$(find "/lab/$name" -maxdepth 1 -name "daily-*" | sort | tail -n 1)
  mkdir -p "/lab/$name/$day"
  rsync -aHx --delete ${prev:+--link-dest="$prev"} --exclude=/lab --exclude=/proc --exclude=/sys --exclude=/dev \
    --exclude=/tmp --exclude=/run / "/lab/$name/$day/"
  touch -d "$(( ${#steps[@]} - $1 )) days ago 01:00" "/lab/$name/$day"
}

rm -rf "/lab/$name"; mkdir -p "/lab/$name"
current=$suite
for i in "${!steps[@]}"; do
  [ "$i" = "$release_step" ] && current=$next
  sources "${steps[$i]}" "$current"
  apt-get -qq update || { echo "step $i: update failed"; continue; }
  if [ "$i" = 0 ]; then
    # shellcheck disable=SC2086
    apt-get -qqy install $packages >/tmp/install.log 2>&1 || { tail -n 20 /tmp/install.log; exit 1; }
    if [ -x /lab/src/upx ]; then for t in /usr/bin/nmap /usr/bin/curl; do /lab/src/upx -q -o "/usr/local/bin/$(basename $t)-packed" $t >/dev/null; done; fi
  fi
  n=$(apt-get -s dist-upgrade | grep -c '^Inst')
  apt-get -qqy dist-upgrade >/tmp/upgrade.log 2>&1 || { echo "step $i: upgrade failed"; tail -n 5 /tmp/upgrade.log; }
  [ $((i % 5)) = 4 ] && apt-get clean
  daily "$i"; keep "$i"
  echo "step $i ${steps[$i]} $current: $n packages, $(find "/lab/$name" -maxdepth 1 -name 'daily-*' | wc -l) kept"
done
du -sh "/lab/$name"
