# Repeating the measurements

Needs Docker, about 60 GB of disk space and some hours. Everything goes into a volume named `snaphound-lab`; nothing
is written to the host except `results/`. Fetch the two archives of govdocs1 into the volume first
(`000.zip` as `/lab/src/a.zip`, `001.zip` as `/lab/src/b.zip`), and
the UPX program as `/lab/src/upx`.

| Step | Runs in | Command |
| --- | --- | --- |
| Debian and Ubuntu set | a container of the first suite | `system.sh <name> <debian or ubuntu> <suite> <next suite> <release step> <dates...>` |
| Document sets | `python:3.13` with Pillow and gnupg | `documents.py <zip> <target> <seed>` |
| Attacks | the same, with cryptography | `attacks.py <document set> <target> <seed>` |
| Windows programs | the same | `windows.py <target> 8` |
| Machine for the duration | the image of `test/e2e/pbs`, `--privileged --tmpfs /run` | `machine.sh` |
| Files that disappear | the host, with Git | `histories.py <directory of bare clones>` |
| A run | the host | `run.sh <name> [docker options] -- [--rules] <directory>...` |

The systems were built with 24 dates each: Debian every 14 days from 2026-01-15 to 2026-12-03, `bookworm trixie 20`;
Ubuntu every 9 days from 2026-05-15 to 2026-12-08, `noble resolute 3`. The attacks used the seeds 11 (documents A) and 12 (documents B).

The own-data set is the data directory of a run with `--rules`, copied into daily directories without `master.key`. The
head of each script says what it does. The rules and signatures of the day are used, so results can differ.
