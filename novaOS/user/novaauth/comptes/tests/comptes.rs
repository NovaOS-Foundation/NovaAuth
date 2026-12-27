// SPDX-License-Identifier: MIT
use novaos_comptes::*;
use std::{cell::RefCell, rc::Rc};

const COUT: Cout = Cout { memoire_kio: 8, passes: 1, voies: 1 };
const A: &[u8] = b"mot de passe a";
const B: &[u8] = b"mot de passe b";

#[derive(Clone)]
struct Cle {
    b: Rc<RefCell<Vec<u8>>>,
    /// Octets encore acceptés avant une coupure.
    coupure: Rc<RefCell<Option<usize>>>,
}
impl Cle {
    fn neuve() -> Self {
        Self::avec(image_vierge())
    }
    fn avec(b: Vec<u8>) -> Self {
        Self { b: Rc::new(RefCell::new(b)), coupure: Rc::default() }
    }
    fn copie(&self) -> Vec<u8> {
        self.b.borrow().clone()
    }
}
impl Support for Cle {
    fn lire(&mut self, i: usize, o: &mut [u8]) -> Resultat<()> {
        o.copy_from_slice(&self.b.borrow()[i * EMPLACEMENT..(i + 1) * EMPLACEMENT]);
        Ok(())
    }
    fn ecrire(&mut self, i: usize, o: &[u8]) -> Resultat<()> {
        let n = self.coupure.borrow().unwrap_or(o.len()).min(o.len());
        self.b.borrow_mut()[i * EMPLACEMENT..][..n].copy_from_slice(&o[..n]);
        if n < o.len() { Err(Refus::Incertain) } else { Ok(()) }
    }
}
struct Monde {
    n: u64,
    t: u64,
}
impl Sources for Monde {
    fn alea(&mut self) -> [u8; 16] {
        self.n += 1;
        let mut b = [7; 16];
        b[..8].copy_from_slice(&self.n.to_le_bytes());
        b
    }
    fn instant(&mut self) -> u64 {
        self.t
    }
    fn heure(&mut self) -> u64 {
        1_798_000_000 + self.t / 1000
    }
}
fn monde() -> Monde {
    Monde { n: 0, t: 1 }
}
/// Un administrateur « alice » connecté.
fn alice() -> (Registre<Cle>, Cle, Monde, Jeton) {
    let (cle, mut m) = (Cle::neuve(), monde());
    let mut r = Registre::ouvrir(cle.clone(), COUT).ok().unwrap();
    let j = r.premier_compte("alice", A, &mut m).ok().unwrap();
    (r, cle, m, j)
}
fn rouvrir(cle: &Cle) -> Resultat<Registre<Cle>> {
    Registre::ouvrir(Cle::avec(cle.copie()), COUT)
}
fn refus<T>(r: Resultat<T>) -> Refus {
    r.err().expect("refus attendu")
}

#[test]
fn premier_compte_une_seule_fois() {
    let (mut r, cle, mut m, _) = alice();
    assert_eq!(refus(r.premier_compte("mallory", B, &mut m)), Refus::Interdit);
    let mut r = rouvrir(&cle).ok().unwrap();
    assert!(!r.vierge());
    assert_eq!(refus(r.premier_compte("mallory", B, &mut m)), Refus::Interdit);
}

#[test]
fn support_efface_ou_abime_ne_redonne_pas_le_premier_compte() {
    let (_, cle, _, _) = alice();
    assert_eq!(refus(rouvrir(&Cle::avec(vec![0; 2 * EMPLACEMENT]))), Refus::NonPrepare);
    for i in 0..2 {
        // Le plus récent effacé ou les deux abîmés : refus, jamais un support neuf.
        let mut b = cle.copie();
        b[i * EMPLACEMENT..(i + 1) * EMPLACEMENT].fill(0);
        assert_eq!(refus(rouvrir(&Cle::avec(b))), Refus::Illisible, "emplacement {i} effacé");
    }
    let mut b = cle.copie();
    b[100] ^= 1;
    b[EMPLACEMENT + 100] ^= 1;
    assert_eq!(refus(rouvrir(&Cle::avec(b))), Refus::Illisible);
}

#[test]
fn chaque_octet_de_l_entete_et_du_corps_est_couvert() {
    let (_, cle, _, _) = alice();
    let r = rouvrir(&cle).ok().unwrap();
    let recent = (r.generation() % 2) as usize * EMPLACEMENT;
    for o in 0..300 {
        let mut b = cle.copie();
        b[recent + o] ^= 0x10;
        // Retour à l'état précédent, signalé, ou refus.
        if let Ok(x) = rouvrir(&Cle::avec(b)) {
            assert!(x.repris && x.generation() == r.generation() - 1, "octet {o}");
        }
    }
}

#[test]
fn comptes_et_audit_apres_redemarrage() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", B, false, &mut m).unwrap();
    r.verrouiller(&j, true, &mut m).unwrap();
    r.deverrouiller(&j, A, true, &mut m).unwrap();
    r.deconnecter(&j, true, &mut m).unwrap();
    drop(r);
    let mut r = rouvrir(&cle).ok().unwrap();
    assert!(!r.repris);
    // Aucune session ne survit.
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    let b = r.connecter("bob", B, &mut m).ok().unwrap();
    let q = r.qui(&b).unwrap();
    assert_eq!((q.nom.as_str(), q.administrateur, q.groupes.as_slice()), ("bob", false, &["bob".to_string()][..]));
    let a = r.connecter("alice", A, &mut m).ok().unwrap();
    use Action::*;
    let vus: Vec<_> = r.etat(&a).unwrap().evenements.iter().map(|e| e.action).collect();
    assert_eq!(vus, [PremierCompte, Ouvrir, Creer, Verrouiller, Deverrouiller, Fermer, Ouvrir, Ouvrir]);
}

#[test]
fn verrou_bloque_tout_jusqu_au_mot_de_passe() {
    let (mut r, _, mut m, j) = alice();
    r.verrouiller(&j, true, &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    assert_eq!(refus(r.creer(&j, "bob", B, false, &mut m)), Refus::Interdit);
    assert_eq!(refus(r.changer_mot_de_passe(&j, A, B, &mut m)), Refus::Interdit);
    assert_eq!(refus(r.deverrouiller(&j, B, true, &mut m)), Refus::Echec);
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    r.deverrouiller(&j, A, true, &mut m).unwrap();
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
    // Un déverrouillage n'est pas un essai de mot de passe gratuit.
    assert_eq!(refus(r.deverrouiller(&j, A, true, &mut m)), Refus::Interdit);
}

#[test]
fn utilisateur_ordinaire_sans_pouvoir() {
    let (mut r, _, mut m, j) = alice();
    r.creer(&j, "bob", B, false, &mut m).unwrap();
    let b = r.connecter("bob", B, &mut m).ok().unwrap();
    for e in [
        r.creer(&b, "eve", B, true, &mut m), r.supprimer(&b, "alice", &mut m), r.suspendre(&b, "alice", true, &mut m),
        r.imposer_mot_de_passe(&b, B, "alice", B, &mut m), r.creer_groupe(&b, "projet", &mut m),
        r.membre(&b, "bob", "alice", true, &mut m), r.etat(&b).map(|_| ()), r.consulter(&b, "alice").map(|_| ()),
        // Même refus pour un compte absent : rien à deviner.
        r.consulter(&b, "personne").map(|_| ()),
    ] {
        assert_eq!(e, Err(Refus::Interdit));
    }
    assert_eq!(r.consulter(&b, "bob").unwrap().nom, "bob");
}

#[test]
fn retraits_ferment_les_sessions() {
    let (mut r, _, mut m, j) = alice();
    r.creer(&j, "bob", B, false, &mut m).unwrap();
    r.creer_groupe(&j, "projet", &mut m).unwrap();
    r.membre(&j, "bob", "projet", true, &mut m).unwrap();
    let b = r.connecter("bob", B, &mut m).ok().unwrap();
    assert_eq!(r.qui(&b).unwrap().groupes, ["bob", "projet"]);
    r.membre(&j, "bob", "projet", false, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    let b = r.connecter("bob", B, &mut m).ok().unwrap();
    r.suspendre(&j, "bob", true, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    // Bon mot de passe d'un compte suspendu : même réponse qu'un mauvais.
    assert_eq!(refus(r.connecter("bob", B, &mut m)), Refus::Echec);
    r.suspendre(&j, "bob", false, &mut m).unwrap();
    let b = r.connecter("bob", B, &mut m).ok().unwrap();
    let autre = r.connecter("bob", B, &mut m).ok().unwrap();
    let neuve = r.changer_mot_de_passe(&b, B, A, &mut m).ok().unwrap();
    // L'ancienne session et les autres se ferment, la nouvelle est ouverte.
    assert_eq!((refus(r.qui(&b)), refus(r.qui(&autre))), (Refus::Interdit, Refus::Interdit));
    assert_eq!(r.qui(&neuve).unwrap().nom, "bob");
    assert_eq!(refus(r.connecter("bob", B, &mut m)), Refus::Echec);
    let b = r.connecter("bob", A, &mut m).ok().unwrap();
    r.imposer_mot_de_passe(&j, A, "bob", B, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
}

#[test]
fn nom_repris_sans_heritage() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", B, false, &mut m).unwrap();
    let ancien = r.consulter(&j, "bob").unwrap().id;
    r.supprimer(&j, "bob", &mut m).unwrap();
    assert_eq!(refus(r.connecter("bob", B, &mut m)), Refus::Echec);
    r.creer(&j, "bob", A, false, &mut m).unwrap();
    assert_ne!(r.consulter(&j, "bob").unwrap().id, ancien);
    assert_eq!(rouvrir(&cle).ok().unwrap().generation(), r.generation());
}

#[test]
fn dernier_administrateur_garde() {
    let (mut r, _, mut m, j) = alice();
    assert_eq!(refus(r.supprimer(&j, "alice", &mut m)), Refus::EnUsage);
    assert_eq!(refus(r.suspendre(&j, "alice", true, &mut m)), Refus::EnUsage);
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
    r.creer(&j, "bob", B, true, &mut m).unwrap();
    r.supprimer(&j, "alice", &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
}

#[test]
fn essais_ralentis_et_traces() {
    let (mut r, cle, mut m, j) = alice();
    let avant = cle.copie();
    for _ in 0..3 {
        assert_eq!(refus(r.connecter("alice", B, &mut m)), Refus::Echec);
    }
    let Refus::Patienter(ms) = refus(r.connecter("alice", A, &mut m)) else { panic!("attente attendue") };
    assert_eq!(ms, 1000);
    assert!(cle.copie() == avant, "un essai manqué n'écrit rien");
    m.t += ms;
    assert_eq!(refus(r.connecter("alice", B, &mut m)), Refus::Echec);
    assert_eq!(refus(r.connecter("alice", A, &mut m)), Refus::Patienter(2000));
    // Les noms inconnus ont leur propre attente, et n'empêchent pas alice d'entrer.
    for _ in 0..3 {
        assert_eq!(refus(r.connecter("secret-tape-ici", A, &mut m)), Refus::Echec);
    }
    assert!(matches!(refus(r.connecter("autre", A, &mut m)), Refus::Patienter(_)));
    m.t += 2000;
    r.connecter("alice", A, &mut m).ok().unwrap();
    let e = &r.etat(&j).unwrap().evenements;
    let manques: Vec<_> = e.iter().filter(|e| e.action == Action::EssaisManques).map(|e| (e.cible == [0; 16], e.nombre)).collect();
    assert_eq!(manques, [(false, 4), (true, 3)]);
}

#[test]
fn coupure_a_chaque_endroit() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", B, false, &mut m).unwrap();
    let (avant, g) = (cle.copie(), r.generation());
    let fin = 2000;
    for n in (0..fin).step_by(7).chain([EMPLACEMENT - 1]) {
        let c = Cle::avec(avant.clone());
        let mut r = Registre::ouvrir(c.clone(), COUT).ok().unwrap();
        let a = r.connecter("alice", A, &mut m).ok().unwrap();
        *c.coupure.borrow_mut() = Some(n);
        assert_eq!(refus(r.creer(&a, "carol", B, false, &mut m)), Refus::Incertain);
        // Tout est fermé tant que le support n'a pas été relu.
        assert_eq!(refus(r.qui(&a)), Refus::Incertain);
        assert_eq!(refus(r.connecter("alice", A, &mut m)), Refus::Incertain);
        let r = rouvrir(&c).ok().unwrap();
        assert!(r.generation() == g + 1 || r.generation() == g + 2, "coupure à {n}");
    }
}

#[test]
fn premier_compte_coupe() {
    let mut m = monde();
    for n in [0, 1, 8, 20, 60, 200] {
        let c = Cle::neuve();
        let mut r = Registre::ouvrir(c.clone(), COUT).ok().unwrap();
        *c.coupure.borrow_mut() = Some(n);
        assert_eq!(refus(r.premier_compte("alice", A, &mut m)), Refus::Incertain);
        *c.coupure.borrow_mut() = None;
        // Jamais annoncé réussi : le support est encore neuf.
        assert!(Registre::ouvrir(c, COUT).ok().unwrap().vierge(), "coupure à {n}");
    }
}

#[test]
fn saisies_refusees() {
    let (mut r, _, mut m, j) = alice();
    for nom in ["", "Bob", "1bob", "-bob", "bo b", "bob/..", "é", &"a".repeat(33)] {
        assert_eq!(refus(r.creer(&j, nom, B, false, &mut m)), Refus::Saisie, "{nom}");
    }
    assert_eq!(refus(r.creer(&j, "bob", b"court", false, &mut m)), Refus::Saisie);
    assert_eq!(refus(r.creer(&j, "bob", &[b'a'; 129], false, &mut m)), Refus::Saisie);
    assert_eq!(refus(r.creer(&j, "alice", B, false, &mut m)), Refus::Existe);
}

#[test]
fn registre_plein_tient_dans_son_emplacement() {
    let (mut r, cle, mut m, j) = alice();
    for i in 1..UTILISATEURS_MAX {
        r.creer(&j, &format!("{}{i:02}", "u".repeat(NOM_MAX - 2)), B, false, &mut m).unwrap();
    }
    assert_eq!(refus(r.creer(&j, "encore", B, false, &mut m)), Refus::Plein);
    for _ in 0..EVENEMENTS_MAX {
        r.verrouiller(&j, true, &mut m).unwrap();
        r.deverrouiller(&j, A, true, &mut m).unwrap();
    }
    let e = r.etat(&j).unwrap();
    assert_eq!(e.evenements.len(), EVENEMENTS_MAX);
    assert_eq!(e.premier, (UTILISATEURS_MAX + 1 + EVENEMENTS_MAX) as u64);
    assert_eq!(rouvrir(&cle).ok().unwrap().generation(), r.generation());
}

#[test]
fn cout_ordinaire() {
    let mut m = monde();
    let mut r = Registre::ouvrir(Cle::neuve(), Cout::ORDINAIRE).ok().unwrap();
    r.premier_compte("alice", A, &mut m).ok().unwrap();
    assert_eq!(refus(r.connecter("alice", B, &mut m)), Refus::Echec);
    r.connecter("alice", A, &mut m).ok().unwrap();
}

/// Clé retirée pendant la session : le verrou marche encore, sa trace suit.
#[test]
fn sessions_sans_la_cle() {
    let (mut r, cle, mut m, j) = alice();
    *cle.coupure.borrow_mut() = Some(0);
    r.verrouiller(&j, false, &mut m).unwrap();
    assert_eq!(refus(r.deverrouiller(&j, B, false, &mut m)), Refus::Echec);
    r.deverrouiller(&j, A, false, &mut m).unwrap();
    assert!(r.sur() && r.qui(&j).is_ok());
    *cle.coupure.borrow_mut() = None;
    r.creer_groupe(&j, "projet", &mut m).unwrap();
    let vus: Vec<_> = r.etat(&j).unwrap().evenements.iter().map(|e| e.action).collect();
    assert_eq!(vus[vus.len() - 4..], [Action::Verrouiller, Action::Deverrouiller, Action::EssaisManques, Action::CreerGroupe]);
    r.deconnecter(&j, false, &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    // Tout le reste exige la clé, et une écriture perdue ferme le registre.
    let j = r.connecter("alice", A, &mut m).ok().unwrap();
    *cle.coupure.borrow_mut() = Some(0);
    assert_eq!(refus(r.creer_groupe(&j, "autre", &mut m)), Refus::Incertain);
    assert!(!r.sur());
}
