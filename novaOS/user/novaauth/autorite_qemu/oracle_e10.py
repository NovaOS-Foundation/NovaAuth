"""Oracle de l'essai E10 R2 : verdict sur les traces invitées et l'issue durable.

Outil de banc hôte, sans effet sur le produit. L'expiration d'un ticket se
vérifie AVANT l'issue durable : un ticket présenté après son échéance est
refusé localement par le noyau (TIMED_OUT) sans requête à l'autorité. Le
descripteur reste alors sans admission ; le signaler comme « opération sans
terminal » masquerait la cause.
Décision MOE du 18 décembre 2026 (Théo) : afficher « ticket périmé ».
Décision MOE du 18 décembre 2026, option A + C (format NXEXDP02) : quand la
base de l'autorité est fournie, « ticket périmé » exige que l'autorité ait
posé l'état terminal EXPIRED (3) sur le descripteur jamais présenté ; sinon le
verdict signale un défaut de l'autorité. Sans base, la trace seule décide.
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
EXPIRE_ABSENT = 'ticket périmé sans état expiré posé par l\'autorité'
EXPIRE_INATTENDU = 'état expiré sans ticket périmé'
CREATED, CANCELLED, EXPIRED = 1, 2, 3


def consommations(trace, owners, perimes=None):
    """Fenêtre de consommation de chaque propriétaire, échéance vérifiée.
    Avec ``perimes`` (liste), les propriétaires périmés y sont collectés au
    lieu d'interrompre l'examen."""
    resultat = {}
    for owner in owners:
        token = str(owner).encode()
        attempts = list(re.finditer(rb'NAEXEC attente owner=' + token + rb' ticket=\d+ maintenant=(\d+) echeance=(\d+)', trace))
        if not attempts:
            raise Refus('aucune consommation')
        attempt = attempts[-1]
        now, end = map(int, attempt.groups())
        if not now < end:
            if perimes is None:
                raise Refus(PERIME)
            perimes.append(owner)
            continue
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
        if status not in (CREATED, CANCELLED, EXPIRED) or terminal is None:
            raise Refus(SANS_TERMINAL)
        receipts.append(dict(operation=operation.hex(), inscription=registered, admission=admitted,
                             etat=status, terminal=terminal,
                             enfant_sha256=hashlib.sha256(identity).hexdigest() if status == CREATED else None))
    return receipts


def verdict(trace, rows, owners):
    """Ordre imposé : échéances d'abord, issues durables ensuite.
    ``rows`` vaut None quand la base de l'autorité n'est pas fournie."""
    perimes = []
    fenetres = consommations(trace, owners, perimes)
    if rows is None:
        if perimes:
            raise Refus(PERIME)
        return fenetres, None
    expired = [r for r in rows if r[4] == EXPIRED]
    if perimes:
        # Le ticket périmé n'a jamais été présenté : l'autorité doit avoir posé
        # l'état 3, et lui seul, sur autant de descripteurs ; tout autre
        # descripteur garde une issue terminale réelle.
        others = [r for r in rows if r[4] != EXPIRED]
        if len(expired) != len(perimes) or any(r[5] != bytes(32) or r[6] is None for r in expired):
            raise Refus(EXPIRE_ABSENT)
        issues(others)
        raise Refus(PERIME)
    if expired:
        raise Refus(EXPIRE_INATTENDU)
    return fenetres, issues(rows)
