#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tables crontab tirées au hasard, justes ou fautives : tables.py DOSSIER NOMBRE [GRAINE]"""
import random
import sys
from pathlib import Path

R = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
MOIS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
JOURS = "sun mon tue wed thu fri sat sun".split()


def nombre(bas, haut, noms):
    t = R.random()
    if noms and t < 0.3:
        return R.choice([str.lower, str.upper, str.title])(R.choice(noms))
    if t < 0.93:
        return str(R.randint(bas, haut)).zfill(R.choice([1, 1, 1, 2, 3]))
    return R.choice([str(haut + 1), str(bas - 1), "99999999999", "4294967301", "5x", "x", "", "-", "é", "foo"])


def terme(bas, haut, noms):
    n = lambda: nombre(bas, haut, noms)
    pas = lambda: "/" + R.choice([str(R.randint(1, 9)), str(R.randint(1, 80)), "0", "", "2147483649"][:R.choice([2, 2, 2, 2, 5])])
    return R.choices(["*", "*" + pas(), n(), f"{n()}-{n()}", f"{n()}-{n()}{pas()}", f"{n()}~{n()}", "~", f"{n()}~", f"~{n()}", n() + pas(), n() + "~5/2"],
                     [20, 8, 20, 9, 6, 3, 1, 1, 1, 1, 1])[0]


def champ(bas, haut, noms=()):
    n = R.choices([1, 2, 3], [8, 2, 1])[0]
    return ",".join(terme(bas, haut, noms) for _ in range(n)) + R.choices(["", ",", "*", ";"], [60, 1, 1, 1])[0]


def blancs():
    return R.choices([" ", "\t", "  ", " \t ", ""], [30, 6, 3, 2, 1])[0]


def commande():
    return R.choice(["echo a", "cat f%ligne 1%ligne 2", r"echo \% b", "-n ls", "-n  -n ls", "-x ls", "-nls", "*", "", "-n ", "-", "é ü", "a\\", " x ", "* x", "-n\techo"][:R.choice([3, 3, 4, 16])])


def ligne():
    t = R.random()
    if t < 0.6:
        c = [champ(0, 59), champ(0, 23), champ(1, 31), champ(1, 12, MOIS), champ(0, 7, JOURS)]
        c = c[:R.choices([5, 4, 2], [30, 1, 1])[0]]
        return R.choices(["", "-", " ", "\t"], [30, 2, 2, 1])[0] + "".join(x + blancs() for x in c) + commande()
    if t < 0.72:
        return R.choice(["", "", "", "-"]) + "@" + R.choice("reboot yearly annually monthly weekly daily midnight hourly Hourly x".split()) + blancs() + commande()
    if t < 0.92:
        g = R.choices(["", '"', "'"], [6, 2, 2])
        nom = R.choice(["A", "SHELL", "HOME", "PATH", "LOGNAME", "USER", "MAILTO", "RANDOM_DELAY", "CRON_TZ", "a b", "a=b", ""])
        val = R.choice(["x", "", " ", "a b  ", "15", "1440", "1441", "-3", "+7x", "=", "a=b", "'q'", "\"q", "/bin/ksh"])
        q = R.choices(["", '"', "'"], [6, 2, 2])[0]
        g = g[0]
        fin = R.choices([q, "", " z"], [20, 1, 1])[0]
        return R.choice(["", " "]) + g + nom + g + R.choice(["", " ", "  "]) + R.choices(["=", "", "=="], [30, 1, 1])[0] + R.choice(["", " ", "\t"]) + q + val + fin + R.choice(["", "", " "])
    return R.choice(["", "# x", "   ", "\t#", " # * * * * * a"])


def table():
    n = R.choice([1, 1, 2, 3, 6])
    return "\n".join(ligne() for _ in range(n)) + R.choices(["\n", ""], [15, 1])[0]


d = Path(sys.argv[1])
d.mkdir(parents=True)
for i in range(int(sys.argv[2])):
    (d / str(i)).write_bytes(table().encode())
