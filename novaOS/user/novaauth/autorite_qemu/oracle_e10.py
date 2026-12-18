"""Oracle de l'essai E10 R2 : verdict sur les traces invitées et l'issue durable.

Outil de banc hôte, sans effet sur le produit. L'expiration d'un ticket se
vérifie AVANT l'issue durable : un ticket présenté après son échéance est
refusé localement par le noyau (TIMED_OUT) sans requête à l'autorité. Le
descripteur reste alors sans admission ; le signaler comme « opération sans
terminal » masquerait la cause.
Décision MOE du 18 décembre 2026 (Théo) : afficher « ticket périmé ».
"""
import hashlib
import re

try:
    from reprise import Refus
except ImportError:  # banc minimal
    class Refus(Exception):
        pass

PERIME = 'ticket périmé'
SANS_TERMINAL = 'opération sans terminal'


def consommations(trace, owners):
    """Fenêtre de consommation de chaque propriétaire, échéance vérifiée."""
    resultat = {}
    for owner in owners:
        token = str(owner).encode()
        attempts = list(re.finditer(rb'NAEXEC attente owner=' + token + rb' ticket=\d+ maintenant=(\d+) echeance=(\d+)', trace))
        if not attempts:
            raise Refus('aucune consommation')
        attempt = attempts[-1]
        now, end = map(int, attempt.groups())
        if not now < end:
            raise Refus(PERIME)
        closes = list(re.finditer(rb'NAEXEC ressources phase=fermeture owner=' + token + rb' ', trace))
        if not closes or closes[-1].start() < attempt.start():
            raise Refus('ticket non fermé')
        child = list(re.finditer(rb'NAEXEC enfant owner=' + token + rb' child=(\d+)', trace[attempt.start():closes[-1].start()]))
        resultat[owner] = dict(debut=attempt.start(), fin=closes[-1].start(),
                               enfants=[int(c.group(1)) for c in child], marge=end - now)
    return resultat


def issues(rows):
    """Issue durable de chaque descripteur inscrit (jointure exec_descriptors
    / exec_admissions : op, sujet, inscription, admission, état, enfant, terminal)."""
    receipts = []
    for operation, subject, registered, admitted, status, identity, terminal in rows:
        if status not in (1, 2) or terminal is None:
            raise Refus(SANS_TERMINAL)
        receipts.append(dict(operation=operation.hex(), inscription=registered, admission=admitted,
                             etat=status, terminal=terminal,
                             enfant_sha256=hashlib.sha256(identity).hexdigest() if status == 1 else None))
    return receipts


def verdict(trace, rows, owners):
    """Ordre imposé : échéances d'abord, issues durables ensuite."""
    fenetres = consommations(trace, owners)
    return fenetres, issues(rows)
