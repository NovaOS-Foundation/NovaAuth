"""Oracle E10 : un ticket périmé n'est jamais rapporté comme « opération sans terminal »."""
import unittest
import oracle_e10 as o

ALICE, BOB = 5, 11
OP = [bytes([i]) * 16 for i in range(4)]
CHILD = b'\x07' * 32


def trace(bob_now, bob_end):
    lignes = []
    for owner, now, end in [(ALICE, 1000, 2200), (BOB, bob_now, bob_end)]:
        lignes += [f'NAEXEC attente owner={owner} ticket=1 maintenant={now} echeance={end}',
                   f'NAEXEC enfant owner={owner} child=2{owner}' if now < end else 'phase=refus_sans_creation',
                   f'NAEXEC ressources phase=fermeture owner={owner} roots=0']
    return '\n'.join(lignes).encode() + b'\n'


def rows(bob_admis, expire=True):
    r = [(OP[0], b'A' * 16, 1, 2, 1, CHILD, 3), (OP[1], b'A' * 16, 4, 5, 1, CHILD, 6)]
    if bob_admis:
        r.append((OP[2], b'B' * 16, 7, 8, 1, CHILD, 9))
    elif expire:  # format v2 : l'autorité a posé l'état terminal EXPIRED (3)
        r.append((OP[2], b'B' * 16, 7, 13, 3, bytes(32), 14))
    else:  # aucune ligne exec_admissions : état expiré absent
        r.append((OP[2], b'B' * 16, 7, None, None, None, None))
    r.append((OP[3], b'A' * 16, 10, 11, 2, bytes(32), 12))
    return r


class Oracle(unittest.TestCase):
    def test_ticket_perime_avant_presentation(self):
        # Cas AArch64/512 : présenté à 4379 pour une échéance à 4009, aucune admission.
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(4379, 4009), rows(False), [ALICE, BOB])
        self.assertEqual(str(e.exception), o.PERIME)

    def test_echeance_atteinte_exactement(self):
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(4009, 4009), rows(False), [ALICE, BOB])
        self.assertEqual(str(e.exception), o.PERIME)

    def test_sans_terminal_ticket_valide(self):
        # Ticket présenté à temps mais issue durable absente : défaut réel.
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(1500, 2100), rows(False, expire=False), [ALICE, BOB])
        self.assertEqual(str(e.exception), o.SANS_TERMINAL)

    def test_nominal(self):
        fenetres, recus = o.verdict(trace(1500, 2100), rows(True), [ALICE, BOB])
        self.assertEqual(fenetres[BOB]['marge'], 600)
        self.assertEqual(fenetres[BOB]['enfants'], [211])
        self.assertEqual([r['etat'] for r in recus], [1, 1, 1, 2])

    def test_perime_exige_l_etat_expire_quand_la_base_est_fournie(self):
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(4379, 4009), rows(False, expire=False), [ALICE, BOB])
        self.assertEqual(str(e.exception), o.EXPIRE_ABSENT)
        # Deux descripteurs expirés pour un seul ticket périmé : refusé aussi.
        double = rows(False) + [(b'\x09' * 16, b'A' * 16, 15, 16, 3, bytes(32), 17)]
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(4379, 4009), double, [ALICE, BOB])
        self.assertEqual(str(e.exception), o.EXPIRE_ABSENT)

    def test_perime_sans_base_decide_par_la_trace(self):
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(4379, 4009), None, [ALICE, BOB])
        self.assertEqual(str(e.exception), o.PERIME)

    def test_etat_expire_sans_ticket_perime_refuse(self):
        r = rows(True)
        r[2] = (OP[2], b'B' * 16, 7, 13, 3, bytes(32), 14)
        with self.assertRaises(o.Refus) as e:
            o.verdict(trace(1500, 2100), r, [ALICE, BOB])
        self.assertEqual(str(e.exception), o.EXPIRE_INATTENDU)

    def test_aucune_consommation(self):
        with self.assertRaises(o.Refus) as e:
            o.verdict(b'', rows(True), [ALICE])
        self.assertEqual(str(e.exception), 'aucune consommation')


if __name__ == '__main__':
    unittest.main()
