#!/bin/sh
# SPDX-License-Identifier: MIT
# Réponses de cronie 1.7.1 : cronie.sh CRONIE SORTIE [TABLES] [HORLOGES] [GRAINE]
# CRONIE : dossier où ./configure --without-pam --without-inotify puis make ont réussi.
# Le programme d'essai écrit dans /usr/local/var : à lancer dans une machine jetable.
set -eu
ici=$(cd "$(dirname "$0")" && pwd); cronie=$(cd "$1" && pwd); sortie=$2
tables=${3:-500}; horloges=${4:-60}; graine=${5:-1}
t=$(mktemp -d); trap 'rm -r "$t"' EXIT
mkdir -p "$sortie" /usr/local/var/run /usr/local/var/spool/cron
s=$cronie/src
o="$s/entry.o $s/env.o $s/misc.o $s/popen.o $s/pw_dup.o $s/security.o $s/user.o $s/job.o $cronie/cronie_common.o"
c="-O1 -w -DHAVE_CONFIG_H -I$cronie -I$s"
cc $c -o "$t/table" "$ici/table.c" $o "$s/do_command.o" -lcrypt
cc $c -Wl,-z,muldefs -o "$t/boucle" "$ici/boucle.c" $o
python3 "$ici/tables.py" "$t/cas" "$tables" "$graine"
"$t/table" "$t/cas" "$tables" > "$sortie/attendu" 2>&1
python3 - "$t/cas" "$tables" > "$sortie/tables" <<'P'
import sys
from pathlib import Path
sys.stdout.buffer.write(b"\x1e".join((Path(sys.argv[1]) / str(i)).read_bytes() for i in range(int(sys.argv[2]))))
P
python3 "$ici/boucles.py" "$t/boucle" "$horloges" "$graine" > "$sortie/boucles"
