// SPDX-License-Identifier: MIT
use novaos_comptes::*;
use std::{cell::RefCell, rc::Rc};

const COUT: Cout = Cout { memoire_kio: 8, passes: 1, voies: 1 };
const A: &[u8] = b"mot de passe a";
const B: &[u8] = b"mot de passe b";
/// Donné par un administrateur.
const P: &[u8] = b"mot provisoire";

#[derive(Clone)]
struct Cle {
    b: Rc<RefCell<Vec<u8>>>,
    /// Octets encore acceptés avant une coupure.
    coupure: Rc<RefCell<Option<usize>>>,
    absente: Rc<RefCell<bool>>,
}
impl Cle {
    fn neuve() -> Self {
        Self::avec(image_vierge())
    }
    fn avec(b: Vec<u8>) -> Self {
        Self { b: Rc::new(RefCell::new(b)), coupure: Rc::default(), absente: Rc::default() }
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
    fn present(&self) -> bool {
        !*self.absente.borrow()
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
    let mut r = Registre::ouvrir(cle.clone(), COUT, &mut monde()).ok().unwrap();
    let j = r.premier_compte("alice", A, None, &mut m).ok().unwrap();
    coffre(&mut r, &j, &mut m);
    (r, cle, m, j)
}
/// Répond « oui » au chiffrement et rend le code de secours et les clés.
fn coffre(r: &mut Registre<Cle>, j: &Jeton, m: &mut Monde) -> (Code, Cles) {
    assert_eq!(r.etape(j), Ok(Etape::CreerCoffre));
    let code = Code::neuf(m);
    r.creer_coffre(j, true, false, Some(&code), m).unwrap();
    let (cles, chiffre) = r.prendre_cles(j).ok().unwrap();
    assert!(chiffre);
    (code, cles)
}
/// Compte créé, puis première connexion menée au bout avec le mot de passe `B`.
fn installer(r: &mut Registre<Cle>, j: &Jeton, nom: &str, administrateur: bool, m: &mut Monde) -> (Code, Cles) {
    r.creer(j, nom, P, administrateur, None, m).unwrap();
    let k = ouvrir(r, nom, P, m).ok().unwrap();
    let k = r.choisir_mot_de_passe(&k, B, m).ok().unwrap();
    let rendu = coffre(r, &k, m);
    r.deconnecter(&k, true, m).unwrap();
    rendu
}
fn rouvrir(cle: &Cle) -> Resultat<Registre<Cle>> {
    Registre::ouvrir(Cle::avec(cle.copie()), COUT, &mut monde())
}
fn rouvrir_a(cle: &Cle, m: &mut Monde) -> Registre<Cle> {
    Registre::ouvrir(cle.clone(), COUT, m).ok().unwrap()
}
/// Connexion d'un compte sans clé de sécurité.
fn ouvrir(r: &mut Registre<Cle>, nom: &str, mot: &[u8], m: &mut Monde) -> Resultat<Jeton> {
    let a = r.connecter(nom, mot, m)?;
    assert!(!a.exige_cle());
    r.entrer(&a, Seconde::Aucune, m)
}
fn renouveler(r: &mut Registre<Cle>, j: &Jeton, mot: &[u8], m: &mut Monde) -> Resultat<Renouvellement> {
    let a = r.confirmer(j, mot, m)?;
    r.renouveler(j, &a, Seconde::Aucune, m)
}
fn reprendre(r: &mut Registre<Cle>, j: &Jeton, mot: &[u8], present: bool, m: &mut Monde) -> Resultat<()> {
    let a = r.reprendre(j, mot, m)?;
    r.deverrouiller(j, &a, Seconde::Aucune, present, m)
}
fn refus<T>(r: Resultat<T>) -> Refus {
    r.err().expect("refus attendu")
}

#[test]
fn premier_compte_une_seule_fois() {
    let (mut r, cle, mut m, _) = alice();
    assert_eq!(refus(r.premier_compte("mallory", B, None, &mut m)), Refus::Interdit);
    let mut r = rouvrir(&cle).ok().unwrap();
    assert!(!r.vierge());
    assert_eq!(refus(r.premier_compte("mallory", B, None, &mut m)), Refus::Interdit);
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
    installer(&mut r, &j, "bob", false, &mut m);
    r.verrouiller(&j, true, &mut m).unwrap();
    reprendre(&mut r, &j, A, true, &mut m).unwrap();
    r.deconnecter(&j, true, &mut m).unwrap();
    drop(r);
    let mut r = rouvrir(&cle).ok().unwrap();
    assert!(!r.repris);
    // Aucune session ne survit.
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    let q = r.qui(&b).unwrap();
    assert_eq!((q.nom.as_str(), q.administrateur, q.groupes.as_slice()), ("bob", false, &["bob".to_string()][..]));
    let a = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    use Action::*;
    let vus: Vec<_> = r.etat(&a).unwrap().evenements.iter().map(|e| e.action).collect();
    assert_eq!(vus, [
        PremierCompte, Ouvrir, CreerCoffre, Creer, Ouvrir, MotDePasse, CreerCoffre, Fermer, Verrouiller, Deverrouiller, Fermer, Ouvrir, Ouvrir,
    ]);
}

#[test]
fn verrou_bloque_tout_jusqu_au_mot_de_passe() {
    let (mut r, _, mut m, j) = alice();
    r.verrouiller(&j, true, &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    assert_eq!(refus(r.creer(&j, "bob", B, false, None, &mut m)), Refus::Interdit);
    assert_eq!(refus(r.changer_mot_de_passe(&j, A, B, &mut m)), Refus::Interdit);
    assert_eq!(refus(reprendre(&mut r, &j, B, true, &mut m)), Refus::Echec);
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    reprendre(&mut r, &j, A, true, &mut m).unwrap();
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
    // Un déverrouillage n'est pas un essai de mot de passe gratuit.
    assert_eq!(refus(reprendre(&mut r, &j, A, true, &mut m)), Refus::Interdit);
}

#[test]
fn utilisateur_ordinaire_sans_pouvoir() {
    let (mut r, _, mut m, j) = alice();
    installer(&mut r, &j, "bob", false, &mut m);
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    for e in [
        r.creer(&b, "eve", B, true, None, &mut m), r.supprimer(&b, "alice", &mut m), r.suspendre(&b, "alice", true, &mut m),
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
    installer(&mut r, &j, "bob", false, &mut m);
    r.creer_groupe(&j, "projet", &mut m).unwrap();
    r.membre(&j, "bob", "projet", true, &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    assert_eq!(r.qui(&b).unwrap().groupes, ["bob", "projet"]);
    r.membre(&j, "bob", "projet", false, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    r.suspendre(&j, "bob", true, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    // Bon mot de passe d'un compte suspendu : même réponse qu'un mauvais.
    assert_eq!(refus(ouvrir(&mut r, "bob", B, &mut m)), Refus::Echec);
    r.suspendre(&j, "bob", false, &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    let autre = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    let neuve = r.changer_mot_de_passe(&b, B, A, &mut m).ok().unwrap();
    // L'ancienne session et les autres se ferment, la nouvelle est ouverte.
    assert_eq!((refus(r.qui(&b)), refus(r.qui(&autre))), (Refus::Interdit, Refus::Interdit));
    assert_eq!(r.qui(&neuve).unwrap().nom, "bob");
    assert_eq!(refus(ouvrir(&mut r, "bob", B, &mut m)), Refus::Echec);
    let b = ouvrir(&mut r, "bob", A, &mut m).ok().unwrap();
    r.imposer_mot_de_passe(&j, A, "bob", B, &mut m).unwrap();
    assert_eq!(refus(r.qui(&b)), Refus::Interdit);
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
}

#[test]
fn nom_repris_sans_heritage() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", B, false, None, &mut m).unwrap();
    let ancien = r.consulter(&j, "bob").unwrap().id;
    r.supprimer(&j, "bob", &mut m).unwrap();
    assert_eq!(refus(ouvrir(&mut r, "bob", B, &mut m)), Refus::Echec);
    r.creer(&j, "bob", A, false, None, &mut m).unwrap();
    assert_ne!(r.consulter(&j, "bob").unwrap().id, ancien);
    assert_eq!(rouvrir(&cle).ok().unwrap().generation(), r.generation());
}

#[test]
fn dernier_administrateur_garde() {
    let (mut r, _, mut m, j) = alice();
    assert_eq!(refus(r.supprimer(&j, "alice", &mut m)), Refus::EnUsage);
    assert_eq!(refus(r.suspendre(&j, "alice", true, &mut m)), Refus::EnUsage);
    assert_eq!(r.qui(&j).unwrap().nom, "alice");
    r.creer(&j, "bob", B, true, None, &mut m).unwrap();
    r.supprimer(&j, "alice", &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
}

#[test]
fn essais_ralentis_et_traces() {
    let (mut r, cle, mut m, j) = alice();
    let avant = cle.copie();
    for _ in 0..3 {
        assert_eq!(refus(ouvrir(&mut r, "alice", B, &mut m)), Refus::Echec);
    }
    let Refus::Patienter(ms) = refus(ouvrir(&mut r, "alice", A, &mut m)) else { panic!("attente attendue") };
    assert_eq!(ms, 1000);
    assert!(cle.copie() != avant, "chaque essai manqué est gardé avant la réponse");
    let garde = cle.copie();
    assert_eq!(refus(ouvrir(&mut r, "alice", A, &mut m)), Refus::Patienter(1000));
    assert!(cle.copie() == garde, "attendre n'use pas le support");
    m.t += ms;
    assert_eq!(refus(ouvrir(&mut r, "alice", B, &mut m)), Refus::Echec);
    assert_eq!(refus(ouvrir(&mut r, "alice", A, &mut m)), Refus::Patienter(2000));
    // Les noms inconnus ont leur propre attente, et n'empêchent pas alice d'entrer.
    for _ in 0..3 {
        assert_eq!(refus(ouvrir(&mut r, "secret-tape-ici", A, &mut m)), Refus::Echec);
    }
    assert!(matches!(refus(ouvrir(&mut r, "autre", A, &mut m)), Refus::Patienter(_)));
    m.t += 2000;
    ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    let e = &r.etat(&j).unwrap().evenements;
    let manques: Vec<_> = e.iter().filter(|e| e.action == Action::EssaisManques).map(|e| (e.cible == [0; 16], e.nombre)).collect();
    assert_eq!(manques, [(false, 4), (true, 3)]);
}

#[test]
fn essais_gardes_au_redemarrage() {
    let (mut r, cle, mut m, j) = alice();
    installer(&mut r, &j, "bob", false, &mut m);
    r.deconnecter(&j, true, &mut m).unwrap();
    // Redémarrer après chaque essai n'en offre aucun de plus.
    for n in 0..12 {
        let mut neuf = Monde { n: 1000 + n, t: 1 };
        let mut r = rouvrir_a(&cle, &mut neuf);
        if let Err(Refus::Patienter(ms)) = ouvrir(&mut r, "alice", B, &mut neuf) {
            assert_eq!(ms, (1000 << (n - 3)).min(300_000), "essai {n}");
            neuf.t += ms;
            assert_eq!(refus(ouvrir(&mut r, "alice", B, &mut neuf)), Refus::Echec);
        } else {
            assert!(n < 3);
        }
        // Un autre compte entre sans attendre.
        let k = ouvrir(&mut r, "bob", B, &mut neuf).ok().unwrap();
        r.deconnecter(&k, true, &mut neuf).unwrap();
    }
    // Le bon mot de passe remet à zéro, pour les démarrages suivants aussi.
    let mut m = Monde { n: 5000, t: 1 };
    let mut r = rouvrir_a(&cle, &mut m);
    m.t += 300_000;
    ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    let mut r = rouvrir_a(&cle, &mut m);
    let j = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    let e = &r.etat(&j).unwrap().evenements;
    assert_eq!(e.iter().filter(|e| e.action == Action::EssaisManques).map(|e| e.nombre).sum::<u32>(), 12);
    // Les noms inconnus attendent aussi, comme un compte.
    for _ in 0..3 {
        assert_eq!(refus(ouvrir(&mut r, "inconnu", A, &mut m)), Refus::Echec);
    }
    assert_eq!(refus(ouvrir(&mut rouvrir_a(&cle, &mut m), "autre", A, &mut m)), Refus::Patienter(1000));
    // Un compte supprimé emporte ses essais.
    assert_eq!(refus(ouvrir(&mut r, "bob", A, &mut m)), Refus::Echec);
    r.supprimer(&j, "bob", &mut m).unwrap();
    assert!(rouvrir(&cle).is_ok());
}

#[test]
fn essai_manque_sans_support_ou_mal_ecrit() {
    let (mut r, cle, mut m, j) = alice();
    r.verrouiller(&j, false, &mut m).unwrap();
    let avant = cle.copie();
    *cle.absente.borrow_mut() = true;
    // La clé retirée, on peut encore se tromper, puis rouvrir son écran.
    assert_eq!(refus(reprendre(&mut r, &j, B, false, &mut m)), Refus::Echec);
    reprendre(&mut r, &j, A, false, &mut m).unwrap();
    assert!(cle.copie() == avant);
    *cle.absente.borrow_mut() = false;
    *cle.coupure.borrow_mut() = Some(100);
    assert_eq!(refus(ouvrir(&mut r, "alice", B, &mut m)), Refus::Incertain);
    assert!(!r.sur());
}

#[test]
fn ports_usb_bloques() {
    let (mut r, cle, mut m, j) = alice();
    installer(&mut r, &j, "bob", false, &mut m);
    assert!(!r.usb_bloque(None) && !r.usb_bloque(Some(&j)));
    r.bloquer_usb(&j, Some("bob"), &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    // Pour ses sessions à lui, écran verrouillé compris.
    assert!(!r.usb_bloque(None) && !r.usb_bloque(Some(&j)) && r.usb_bloque(Some(&b)));
    assert_eq!((r.usb(&b), r.usb(&j)), (Ok((false, true)), Ok((false, false))));
    r.verrouiller(&b, true, &mut m).unwrap();
    assert!(r.usb_bloque(Some(&b)));
    reprendre(&mut r, &b, B, true, &mut m).unwrap();
    // Seul un administrateur règle, et permettre lui redemande qui il est.
    assert_eq!(refus(r.bloquer_usb(&b, None, &mut m)), Refus::Interdit);
    let faux = renouveler(&mut r, &b, B, &mut m).ok().unwrap();
    assert_eq!(refus(r.permettre_usb(&b, &faux, Some("bob"), &mut m)), Refus::Interdit);
    assert_eq!(refus(r.permettre_usb(&j, &faux, Some("bob"), &mut m)), Refus::Interdit);
    assert_eq!(refus(r.bloquer_usb(&j, Some("personne"), &mut m)), Refus::Absent);
    r.bloquer_usb(&j, None, &mut m).unwrap();
    let mut n = rouvrir_a(&cle, &mut m);
    assert!(n.usb_bloque(None), "gardé au redémarrage, avant toute connexion");
    let j = ouvrir(&mut n, "alice", A, &mut m).ok().unwrap();
    let p = renouveler(&mut n, &j, A, &mut m).ok().unwrap();
    n.permettre_usb(&j, &p, None, &mut m).unwrap();
    assert!(!n.usb_bloque(Some(&j)));
    let b = ouvrir(&mut n, "bob", B, &mut m).ok().unwrap();
    assert!(n.usb_bloque(Some(&b)), "le réglage du compte reste");
    n.permettre_usb(&j, &p, Some("bob"), &mut m).unwrap();
    assert!(!n.usb_bloque(Some(&b)));
    let vus: Vec<_> = n.etat(&j).unwrap().evenements.iter().map(|e| e.action).filter(|a| *a as u8 >= Action::BloquerUsb as u8).collect();
    assert_eq!(vus, [Action::BloquerUsb, Action::BloquerUsbServeur, Action::PermettreUsbServeur, Action::PermettreUsb]);
}

#[test]
fn coupure_a_chaque_endroit() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", B, false, None, &mut m).unwrap();
    let (avant, g) = (cle.copie(), r.generation());
    let fin = 2000;
    for n in (0..fin).step_by(7).chain([EMPLACEMENT - 1]) {
        let c = Cle::avec(avant.clone());
        let mut r = Registre::ouvrir(c.clone(), COUT, &mut monde()).ok().unwrap();
        let a = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
        *c.coupure.borrow_mut() = Some(n);
        assert_eq!(refus(r.creer(&a, "carol", B, false, None, &mut m)), Refus::Incertain);
        // Tout est fermé tant que le support n'a pas été relu.
        assert_eq!(refus(r.qui(&a)), Refus::Incertain);
        assert_eq!(refus(ouvrir(&mut r, "alice", A, &mut m)), Refus::Incertain);
        let r = rouvrir(&c).ok().unwrap();
        assert!(r.generation() == g + 1 || r.generation() == g + 2, "coupure à {n}");
    }
}

#[test]
fn premier_compte_coupe() {
    let mut m = monde();
    for n in [0, 1, 8, 20, 60, 200] {
        let c = Cle::neuve();
        let mut r = Registre::ouvrir(c.clone(), COUT, &mut monde()).ok().unwrap();
        *c.coupure.borrow_mut() = Some(n);
        assert_eq!(refus(r.premier_compte("alice", A, None, &mut m)), Refus::Incertain);
        *c.coupure.borrow_mut() = None;
        // Jamais annoncé réussi : le support est encore neuf.
        assert!(Registre::ouvrir(c, COUT, &mut monde()).ok().unwrap().vierge(), "coupure à {n}");
    }
}

#[test]
fn saisies_refusees() {
    let (mut r, _, mut m, j) = alice();
    for nom in ["", "Bob", "1bob", "-bob", "bo b", "bob/..", "é", &"a".repeat(33)] {
        assert_eq!(refus(r.creer(&j, nom, B, false, None, &mut m)), Refus::Saisie, "{nom}");
    }
    assert_eq!(refus(r.creer(&j, "bob", b"court", false, None, &mut m)), Refus::Saisie);
    assert_eq!(refus(r.creer(&j, "bob", &[b'a'; 129], false, None, &mut m)), Refus::Saisie);
    assert_eq!(refus(r.creer(&j, "alice", B, false, None, &mut m)), Refus::Existe);
}

#[test]
fn registre_plein_tient_dans_son_emplacement() {
    let (mut r, cle, mut m, j) = alice();
    for i in 1..UTILISATEURS_MAX {
        installer(&mut r, &j, &format!("{}{i:02}", "u".repeat(NOM_MAX - 2)), false, &mut m);
    }
    assert_eq!(refus(r.creer(&j, "encore", B, false, None, &mut m)), Refus::Plein);
    for _ in 0..EVENEMENTS_MAX {
        r.verrouiller(&j, true, &mut m).unwrap();
        reprendre(&mut r, &j, A, true, &mut m).unwrap();
    }
    let e = r.etat(&j).unwrap();
    assert_eq!(e.evenements.len(), EVENEMENTS_MAX);
    // Trois traces pour alice, cinq pour chaque autre compte.
    assert_eq!(e.premier, (3 + 5 * (UTILISATEURS_MAX - 1) + EVENEMENTS_MAX) as u64);
    assert_eq!(rouvrir(&cle).ok().unwrap().generation(), r.generation());
}

#[test]
fn cout_ordinaire() {
    let mut m = monde();
    let mut r = Registre::ouvrir(Cle::neuve(), Cout::ORDINAIRE, &mut monde()).ok().unwrap();
    r.premier_compte("alice", A, None, &mut m).ok().unwrap();
    assert_eq!(refus(ouvrir(&mut r, "alice", B, &mut m)), Refus::Echec);
    ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
}

/// Clé retirée pendant la session : le verrou marche encore, sa trace suit.
#[test]
fn sessions_sans_la_cle() {
    let (mut r, cle, mut m, j) = alice();
    *cle.coupure.borrow_mut() = Some(0);
    *cle.absente.borrow_mut() = true;
    r.verrouiller(&j, false, &mut m).unwrap();
    assert_eq!(refus(reprendre(&mut r, &j, B, false, &mut m)), Refus::Echec);
    reprendre(&mut r, &j, A, false, &mut m).unwrap();
    assert!(r.sur() && r.qui(&j).is_ok());
    *cle.coupure.borrow_mut() = None;
    *cle.absente.borrow_mut() = false;
    r.creer_groupe(&j, "projet", &mut m).unwrap();
    let vus: Vec<_> = r.etat(&j).unwrap().evenements.iter().map(|e| e.action).collect();
    assert_eq!(vus[vus.len() - 4..], [Action::Verrouiller, Action::Deverrouiller, Action::EssaisManques, Action::CreerGroupe]);
    r.deconnecter(&j, false, &mut m).unwrap();
    assert_eq!(refus(r.qui(&j)), Refus::Interdit);
    // Tout le reste exige la clé, et une écriture perdue ferme le registre.
    let j = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    *cle.coupure.borrow_mut() = Some(0);
    assert_eq!(refus(r.creer_groupe(&j, "autre", &mut m)), Refus::Incertain);
    assert!(!r.sur());
}

#[test]
fn rien_avant_la_fin_de_la_connexion() {
    let (mut r, _, mut m, j) = alice();
    r.creer(&j, "bob", P, true, None, &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", P, &mut m).ok().unwrap();
    assert_eq!(r.etape(&b), Ok(Etape::ChoisirMotDePasse));
    let code = Code::neuf(&mut m);
    let rien = |r: &mut Registre<Cle>, b: &Jeton, m: &mut Monde| {
        assert_eq!(refus(r.qui(b)), Refus::Interdit);
        assert_eq!(refus(r.creer(b, "eve", B, true, None, m)), Refus::Interdit);
        assert_eq!(refus(r.prendre_cles(b)), Refus::Interdit);
        assert_eq!(refus(r.ouvrir_surprotege(b, P, 1, m)), Refus::Interdit);
        assert_eq!(refus(r.poser_code(b, &Code::neuf(m), m)), Refus::Interdit);
        assert_eq!(refus(r.rouvrir_coffre(b, P, m)), Refus::Interdit);
        assert_eq!(refus(r.creer_coffre(b, true, true, Some(&Code::neuf(m)), m)), Refus::Interdit);
    };
    rien(&mut r, &b, &mut m);
    assert_eq!(refus(r.creer_coffre(&b, true, false, Some(&code), &mut m)), Refus::Interdit);
    // Garder le mot de passe que l'administrateur connaît est refusé.
    assert_eq!(refus(r.choisir_mot_de_passe(&b, P, &mut m)), Refus::Existe);
    let b = r.choisir_mot_de_passe(&b, B, &mut m).ok().unwrap();
    assert_eq!(r.etape(&b), Ok(Etape::CreerCoffre));
    rien(&mut r, &b, &mut m);
    r.creer_coffre(&b, false, false, Some(&code), &mut m).unwrap();
    assert!(!r.prendre_cles(&b).ok().unwrap().1);
    assert!(r.qui(&b).is_ok());
    // Les clés ne sont données qu'une fois, et le coffre ne se refait pas.
    assert_eq!(refus(r.prendre_cles(&b)), Refus::Interdit);
    assert_eq!(refus(r.creer_coffre(&b, true, true, Some(&code), &mut m)), Refus::Interdit);
}

/// Mêmes clés à chaque connexion, quel que soit le mot de passe.
#[test]
fn cles_stables_et_propres_a_chacun() {
    let (mut r, cle, mut m, j) = alice();
    let (_, k) = installer(&mut r, &j, "bob", false, &mut m);
    let (_, autre) = installer(&mut r, &j, "carol", false, &mut m);
    assert!(k.fichiers != autre.fichiers && k.coffre != autre.coffre);
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    let (relu, _) = r.prendre_cles(&b).ok().unwrap();
    assert!(relu.fichiers == k.fichiers && relu.coffre == k.coffre);
    let s = r.ouvrir_surprotege(&b, B, 9, &mut m).unwrap();
    assert!(*s != *k.fichiers && *s != *r.ouvrir_surprotege(&b, B, 10, &mut m).unwrap());
    assert_eq!(refus(r.ouvrir_surprotege(&b, A, 9, &mut m)), Refus::Echec);
    let b = r.changer_mot_de_passe(&b, B, A, &mut m).ok().unwrap();
    assert_eq!(r.etape(&b), Ok(Etape::Prete));
    let mut r = rouvrir(&cle).ok().unwrap();
    let b = ouvrir(&mut r, "bob", A, &mut m).ok().unwrap();
    assert!(r.prendre_cles(&b).ok().unwrap().0.fichiers == k.fichiers);
    assert!(*r.ouvrir_surprotege(&b, A, 9, &mut m).unwrap() == *s);
    // Un compte refait sous le même nom n'hérite de rien.
    let j = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    r.supprimer(&j, "bob", &mut m).unwrap();
    assert!(installer(&mut r, &j, "bob", false, &mut m).1.fichiers != k.fichiers);
}

/// L'administrateur remplace le mot de passe : il n'ouvre rien pour autant.
#[test]
fn mot_de_passe_impose_sans_acces_aux_fichiers() {
    for avec_code in [false, true] {
        let (mut r, _, mut m, j) = alice();
        let (code, k) = installer(&mut r, &j, "bob", false, &mut m);
        r.imposer_mot_de_passe(&j, A, "bob", P, &mut m).unwrap();
        let b = ouvrir(&mut r, "bob", P, &mut m).ok().unwrap();
        assert_eq!(r.etape(&b), Ok(Etape::ChoisirMotDePasse));
        let b = r.choisir_mot_de_passe(&b, A, &mut m).ok().unwrap();
        assert_eq!(r.etape(&b), Ok(Etape::RouvrirCoffre));
        assert_eq!(refus(r.prendre_cles(&b)), Refus::Interdit);
        for _ in 0..3 {
            assert_eq!(refus(r.rouvrir_coffre(&b, P, &mut m)), Refus::Echec);
        }
        // Les essais sont ralentis ici aussi.
        assert!(matches!(refus(r.rouvrir_coffre(&b, B, &mut m)), Refus::Patienter(_)));
        m.t += 1000;
        r.rouvrir_coffre(&b, if avec_code { code.texte().as_bytes().to_vec() } else { B.to_vec() }.as_slice(), &mut m).unwrap();
        if avec_code {
            // Un code ne sert qu'une fois.
            assert_eq!(r.etape(&b), Ok(Etape::PoserCode));
            assert_eq!(refus(r.prendre_cles(&b)), Refus::Interdit);
            r.poser_code(&b, &Code::neuf(&mut m), &mut m).unwrap();
            assert_eq!(refus(ouvrir(&mut r, "bob", code.texte().as_bytes(), &mut m)), Refus::Echec);
        }
        assert!(r.prendre_cles(&b).ok().unwrap().0.fichiers == k.fichiers);
        let b = ouvrir(&mut r, "bob", A, &mut m).ok().unwrap();
        assert!(r.prendre_cles(&b).ok().unwrap().0.fichiers == k.fichiers);
    }
    // Sans l'ancien mot de passe ni le code : seulement un coffre neuf.
    let (mut r, _, mut m, j) = alice();
    let (code, k) = installer(&mut r, &j, "bob", false, &mut m);
    r.imposer_mot_de_passe(&j, A, "bob", P, &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", P, &mut m).ok().unwrap();
    let b = r.choisir_mot_de_passe(&b, A, &mut m).ok().unwrap();
    assert_eq!(refus(r.creer_coffre(&b, true, false, Some(&Code::neuf(&mut m)), &mut m)), Refus::Interdit);
    r.creer_coffre(&b, true, true, Some(&Code::neuf(&mut m)), &mut m).unwrap();
    assert!(r.prendre_cles(&b).ok().unwrap().0.coffre != k.coffre);
    assert_eq!(refus(ouvrir(&mut r, "bob", code.texte().as_bytes(), &mut m)), Refus::Echec);
}

#[test]
fn code_de_secours_a_la_place_du_mot_de_passe() {
    let (mut r, _, mut m, j) = alice();
    let (code, k) = installer(&mut r, &j, "bob", false, &mut m);
    let texte = code.texte().to_lowercase();
    // Celui de bob n'ouvre que le compte de bob, et ne déverrouille pas l'écran.
    assert_eq!(refus(ouvrir(&mut r, "alice", texte.as_bytes(), &mut m)), Refus::Echec);
    assert_eq!(refus(ouvrir(&mut r, "bob", Code::neuf(&mut m).texte().as_bytes(), &mut m)), Refus::Echec);
    let b = ouvrir(&mut r, "bob", texte.as_bytes(), &mut m).ok().unwrap();
    assert_eq!(r.etape(&b), Ok(Etape::ChoisirMotDePasse));
    let b = r.choisir_mot_de_passe(&b, A, &mut m).ok().unwrap();
    // Un code sert une fois.
    assert_eq!(r.etape(&b), Ok(Etape::PoserCode));
    assert_eq!(refus(ouvrir(&mut r, "bob", texte.as_bytes(), &mut m)), Refus::Echec);
    let neuf = Code::neuf(&mut m);
    r.poser_code(&b, &neuf, &mut m).unwrap();
    assert!(r.prendre_cles(&b).ok().unwrap().0.fichiers == k.fichiers);
    assert!(ouvrir(&mut r, "bob", neuf.texte().as_bytes(), &mut m).is_ok());
    r.suspendre(&j, "bob", true, &mut m).unwrap();
    assert_eq!(refus(ouvrir(&mut r, "bob", neuf.texte().as_bytes(), &mut m)), Refus::Echec);
}

/// L'ancien code vaut jusqu'à ce que le neuf soit enregistré, et plus du tout ensuite.
#[test]
fn code_de_secours_renouvele() {
    let (mut r, _, mut m, j) = alice();
    let (vieux, k) = installer(&mut r, &j, "bob", false, &mut m);
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    // Ni sans le mot de passe, ni avec le code lui-même.
    r.prendre_cles(&b).ok().unwrap();
    assert_eq!(refus(renouveler(&mut r, &b, A, &mut m)), Refus::Echec);
    assert_eq!(refus(renouveler(&mut r, &b, vieux.texte().as_bytes(), &mut m)), Refus::Echec);
    drop(renouveler(&mut r, &b, B, &mut m).ok().unwrap());
    assert!(ouvrir(&mut r, "bob", vieux.texte().as_bytes(), &mut m).is_ok());
    let (preuve, neuf) = (renouveler(&mut r, &b, B, &mut m).ok().unwrap(), Code::neuf(&mut m));
    // La preuve de bob ne sert pas dans la session d'alice.
    assert_eq!(r.etape(&j), Ok(Etape::Prete));
    let encore = renouveler(&mut r, &b, B, &mut m).ok().unwrap();
    assert_eq!(refus(r.remplacer_code(&j, encore, &neuf, &mut m)), Refus::Interdit);
    r.remplacer_code(&b, preuve, &neuf, &mut m).unwrap();
    assert_eq!(refus(ouvrir(&mut r, "bob", vieux.texte().as_bytes(), &mut m)), Refus::Echec);
    let b = ouvrir(&mut r, "bob", neuf.texte().as_bytes(), &mut m).ok().unwrap();
    let b = r.choisir_mot_de_passe(&b, A, &mut m).ok().unwrap();
    r.poser_code(&b, &Code::neuf(&mut m), &mut m).unwrap();
    assert!(r.prendre_cles(&b).ok().unwrap().0.fichiers == k.fichiers);
}

/// Coupure pendant la première connexion : elle reprend où elle en était.
#[test]
fn premiere_connexion_coupee() {
    let (mut r, cle, mut m, j) = alice();
    r.creer(&j, "bob", P, false, None, &mut m).unwrap();
    let b = ouvrir(&mut r, "bob", P, &mut m).ok().unwrap();
    r.choisir_mot_de_passe(&b, B, &mut m).ok().unwrap();
    let mut r = rouvrir(&cle).ok().unwrap();
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    coffre(&mut r, &b, &mut m);
}

/// Aucune clé en clair sur le support.
#[test]
fn rien_de_secret_sur_le_support() {
    let (mut r, cle, mut m, j) = alice();
    let (code, k) = installer(&mut r, &j, "bob", false, &mut m);
    let image = cle.copie();
    let present = |s: &[u8]| image.windows(s.len()).any(|f| f == s);
    assert!(!present(&*k.fichiers) && !present(&k.coffre) && !present(code.texte().as_bytes()) && !present(B));
}

/// Durée d'un accord : quinze minutes, réglable avec le mot de passe seulement.
#[test]
fn duree_des_accords_par_compte() {
    let (mut r, _, mut m, j) = alice();
    installer(&mut r, &j, "bob", false, &mut m);
    assert_eq!(r.duree(&j), Ok(15));
    assert_eq!(refus(r.choisir_duree(&j, B, 30, &mut m)), Refus::Echec);
    assert_eq!(refus(r.choisir_duree(&j, A, DUREE_MAX + 1, &mut m)), Refus::Saisie);
    r.choisir_duree(&j, A, 0, &mut m).unwrap();
    assert_eq!(r.duree(&j), Ok(0));
    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    assert_eq!(r.duree(&b), Ok(15));
}

#[test]
fn tables_separees_et_gardees() {
    let (mut r, cle, mut m, j) = alice();
    installer(&mut r, &j, "lea", false, &mut m);
    installer(&mut r, &j, "bob", false, &mut m);
    let tables = |r: &Registre<Cle>| r.planning().map(|p| (p.identite.nom, p.suspendu, p.table.to_vec())).collect::<Vec<_>>();
    assert_eq!(refus(r.table(&j, None, &mut m)), Refus::SansTable);
    assert_eq!(refus(r.supprimer_table(&j, None, &mut m)), Refus::SansTable);
    r.deconnecter(&j, true, &mut m).unwrap();

    let l = ouvrir(&mut r, "lea", B, &mut m).ok().unwrap();
    r.prendre_cles(&l).ok().unwrap();
    // Vide n'est pas absente.
    r.poser_table(&l, None, vec![], &mut m).unwrap();
    assert_eq!(r.table(&l, None, &mut m), Ok(&b""[..]));
    r.poser_table(&l, Some("lea"), b"* * * * * a\n".to_vec(), &mut m).unwrap();
    r.deconnecter(&l, true, &mut m).unwrap();

    let b = ouvrir(&mut r, "bob", B, &mut m).ok().unwrap();
    r.prendre_cles(&b).ok().unwrap();
    for nom in ["lea", "alice", "personne"] {
        assert_eq!(refus(r.table(&b, Some(nom), &mut m)), Refus::Interdit);
        assert_eq!(refus(r.poser_table(&b, Some(nom), vec![], &mut m)), Refus::Interdit);
        assert_eq!(refus(r.supprimer_table(&b, Some(nom), &mut m)), Refus::Interdit);
    }
    r.poser_table(&b, None, b"@daily b\n".to_vec(), &mut m).unwrap();
    r.verrouiller(&b, true, &mut m).unwrap();
    assert_eq!(refus(r.table(&b, None, &mut m)), Refus::Interdit);
    assert_eq!(refus(r.poser_table(&b, None, vec![], &mut m)), Refus::Interdit);

    // Gardées après un arrêt, sans que personne se connecte.
    let mut r = rouvrir(&cle).ok().unwrap();
    let voulu = |s| vec![("lea".to_string(), s, b"* * * * * a\n".to_vec()), ("bob".to_string(), false, b"@daily b\n".to_vec())];
    assert_eq!(tables(&r), voulu(false));

    let j = ouvrir(&mut r, "alice", A, &mut m).ok().unwrap();
    r.prendre_cles(&j).ok().unwrap();
    assert_eq!(r.table(&j, Some("lea"), &mut m), Ok(&b"* * * * * a\n"[..]));
    assert_eq!(refus(r.table(&j, Some("personne"), &mut m)), Refus::Absent);
    r.suspendre(&j, "lea", true, &mut m).unwrap();
    assert_eq!(tables(&r), voulu(true));
    r.supprimer_table(&j, Some("bob"), &mut m).unwrap();
    r.supprimer(&j, "lea", &mut m).unwrap();
    assert!(tables(&r).is_empty());
    let actions: Vec<_> = r.etat(&j).unwrap().evenements.iter().map(|e| e.action).collect();
    let nombre = |a| actions.iter().filter(|x| **x == a).count();
    // Un refus par compte visé, sans une écriture à chaque essai.
    assert_eq!([Action::PoserTable, Action::LireTable, Action::SupprimerTable, Action::RefuserTable].map(nombre), [3, 1, 1, 3]);
}

#[test]
fn tables_bornees() {
    let (mut r, cle, mut m, j) = alice();
    assert_eq!(refus(r.poser_table(&j, None, vec![b'#'; TABLE_MAX + 1], &mut m)), Refus::Plein);
    for i in 0..TABLES_MAX / TABLE_MAX {
        let nom = format!("u{i}");
        r.creer(&j, &nom, P, false, None, &mut m).unwrap();
        r.poser_table(&j, Some(&nom), vec![b'#'; TABLE_MAX], &mut m).unwrap();
    }
    assert_eq!(refus(r.poser_table(&j, None, b"#".to_vec(), &mut m)), Refus::Plein);
    // Remplacer ne compte pas deux fois, et le registre reste utilisable.
    r.poser_table(&j, Some("u0"), vec![b'#'; TABLE_MAX - 1], &mut m).unwrap();
    r.poser_table(&j, None, b"#".to_vec(), &mut m).unwrap();
    assert_eq!(rouvrir(&cle).ok().unwrap().planning().count(), TABLES_MAX / TABLE_MAX + 1);
}
