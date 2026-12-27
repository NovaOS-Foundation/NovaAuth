#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Horloges simulées, avec des sauts, et ce que cronie lance : boucles.py BOUCLE NOMBRE [GRAINE]"""
import os
import random
import subprocess
import sys
import tempfile

R = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
MINUTES = ["*", "*", "*/5", "*/7", "5", "0", "30", "10-20", "1,31,59", "0-59"]
HEURES = ["*", "*", "0-23", "*/2", "2", "3", "0", "*/3", "1-4"]
LIEUX = ["Europe/Paris", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "CET-1CEST,M3.5.0,M10.5.0/3", "EST5EDT",
         "Inconnu/Lieu", "UTC", "<+0330>-3:30", "America/St_Johns", "", "Africa/Casablanca", "Europe/Dublin"]
# Changements d'heure de 2027, fins de mois et d'année, 29 février présent ou absent.
INSTANTS = [1835308800, 1835395200, 1806188400, 1824939000, 1798758600, 1805004000, 1825563600, 4107456000, 4107542400]
SAUTS = [20, 59, 60, 61, 90, 240, 300, 301, 360, 1200, 3600, 7200, 10800, 10860, 10861, 14400, 40000, 86400]


def table():
    lignes = []
    if R.random() < 0.4:
        lignes.append("CRON_TZ=" + R.choice(LIEUX))
    if R.random() < 0.15:
        lignes.append("RANDOM_DELAY=0")
    for i in range(R.randint(1, 5)):
        jour, mois = R.choice(["*", "*", "*", "1", "*/2", "28-31", "13"]), R.choice(["*", "*", "*", "3", "oct"])
        lignes.append(f"{R.choice(MINUTES)} {R.choice(HEURES)} {jour} {mois} {R.choice(['*', '*', '*', '0', 'mon-fri', '7', '*/2'])} t{i}")
    if R.random() < 0.2:
        lignes.append(R.choice(["@hourly", "@daily", "@weekly", "@monthly", "@yearly"]) + " m")
    return "\n".join(lignes) + "\n"


for _ in range(int(sys.argv[2])):
    texte = table()
    depart = R.choice(INSTANTS) + R.randint(0, 7200) + R.randint(0, 40) * 86400 * R.choice([0, 0, 1])
    duree = R.choice([1800, 7200, 14400, 90000])
    sauts = [f"{R.randint(1, duree)}:{R.choice([-1, 1]) * R.choice(SAUTS)}" for _ in range(R.choice([0, 1, 1, 2, 3]))]
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write(texte)
    r = subprocess.run([sys.argv[1], f.name, str(depart), str(duree), *sauts], capture_output=True, text=True, timeout=5, check=True)
    os.unlink(f.name)
    print("==", depart, duree, *sauts)
    print(texte + "--\n" + r.stdout, end="")
