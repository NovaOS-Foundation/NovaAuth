// SPDX-License-Identifier: MIT
//! Codes à 6 chiffres : une application simulée, avec sa propre heure, face à l'horloge d'un PC.
use hmac::{Hmac, Mac};
use novaos_comptes::*;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{cell::RefCell, rc::Rc};

const COUT: Cout = Cout { memoire_kio: 8, passes: 1, voies: 1 };
const A: &[u8] = b"mot de passe a";

#[derive(Clone)]
struct Memoire(Rc<RefCell<Vec<u8>>>);
impl Support for Memoire {
    fn lire(&mut self, i: usize, o: &mut [u8]) -> Resultat<()> {
        o.copy_from_slice(&self.0.borrow()[i * EMPLACEMENT..][..EMPLACEMENT]);
        Ok(())
    }
    fn ecrire(&mut self, i: usize, o: &[u8]) -> Resultat<()> {
        self.0.borrow_mut()[i * EMPLACEMENT..][..EMPLACEMENT].copy_from_slice(o);
        Ok(())
    }
}
/// Heure vraie, avance de l'horloge du PC, et tirages.
struct Monde {
    tirage: u64,
    vraie: u64,
    pc: i64,
    ecoule: u64,
}
impl Monde {
    fn passer(&mut self, s: u64) {
        self.vraie += s;
        self.ecoule += s * 1000;
    }
}
impl Sources for Monde {
    fn alea(&mut self) -> [u8; 16] {
        self.tirage += 1;
        Sha256::digest(self.tirage.to_le_bytes())[..16].try_into().unwrap()
    }
    fn instant(&mut self) -> u64 {
        self.ecoule
    }
    fn heure(&mut self) -> u64 {
        self.vraie.saturating_add_signed(self.pc)
    }
}
/// Ce qu'affiche l'application, à partir du texte montré à l'inscription.
struct Application(Vec<u8>);
impl Application {
    fn lire(texte: &str) -> Self {
        let mut bits = String::new();
        for c in texte.chars().filter(|c| *c != ' ') {
            bits += &format!("{:05b}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(c).unwrap());
        }
        Self((0..20).map(|i| u8::from_str_radix(&bits[8 * i..8 * i + 8], 2).unwrap()).collect())
    }
    fn code(&self, heure: u64) -> Vec<u8> {
        let h = Hmac::<Sha1>::new_from_slice(&self.0).unwrap().chain_update((heure / 30).to_be_bytes()).finalize().into_bytes();
        let o = (h[19] & 15) as usize;
        let n = u32::from_be_bytes(h[o..o + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", n % 1_000_000).into_bytes()
    }
}
struct Scene {
    r: Registre<Memoire>,
    m: Monde,
    j: Jeton,
    code: Code,
    app: Application,
}
/// Alice, avec des codes à 6 chiffres, sur un PC réglé à l'heure de Paris.
fn scene() -> Scene {
    let mut m = Monde { tirage: 0, vraie: 1_798_400_000, pc: 3600, ecoule: 0 };
    let mut r = Registre::ouvrir(Memoire(Rc::new(RefCell::new(image_vierge()))), COUT, &mut m).ok().unwrap();
    let j = r.premier_compte("alice", A, None, &mut m).ok().unwrap();
    let code = Code::neuf(&mut m);
    r.creer_coffre(&j, true, false, Some(&code), &mut m).unwrap();
    r.prendre_cles(&j).ok().unwrap();
    let a = r.confirmer(&j, A, &mut m).ok().unwrap();
    let p = r.renouveler(&j, &a, Seconde::Aucune, &mut m).ok().unwrap();
    let g = r.graine(&j, &p, &mut m).ok().unwrap();
    let app = Application::lire(&g.texte());
    assert!(g.adresse("alice").ends_with(&g.texte().replace(' ', "")));
    assert_eq!(g.eprouver(b"000000", None, &mut m).err(), Some(Refus::Echec));
    assert_eq!(r.totp(&j), Ok(false));
    // Un seul code suffit, même à une heure de décalage.
    let accord = g.eprouver(&app.code(m.vraie), None, &mut m).ok().unwrap();
    r.poser_totp(&j, &a, &p, &accord, None, &mut m).unwrap();
    Scene { r, m, j, code, app }
}
impl Scene {
    fn attente(&mut self) -> Attente {
        let a = self.r.connecter("alice", A, &mut self.m).map_err(|e| panic!("{e:?}")).unwrap();
        assert!(a.exige_code() && !a.exige_cle());
        a
    }
    fn essayer(&mut self, code: &[u8], suivant: Option<&[u8]>) -> Resultat<Jeton> {
        let a = self.attente();
        let c = self.r.verifier_totp(&a, code, suivant, &mut self.m)?;
        self.r.entrer(&a, Seconde::Totp(&c), &mut self.m)
    }
}

#[test]
fn mot_de_passe_et_code() {
    let mut s = scene();
    let a = s.attente();
    assert_eq!(s.r.entrer(&a, Seconde::Aucune, &mut s.m).err(), Some(Refus::Echec), "le mot de passe seul n'entre pas");
    // Le dernier code de l'inscription ne ressert pas, ni un code déjà donné.
    let c = s.app.code(s.m.vraie);
    assert_eq!(s.essayer(&c, None).err(), Some(Refus::DejaServi));
    s.m.passer(60);
    let c = s.app.code(s.m.vraie);
    // Un code accepté ne sert qu'à une connexion, même vérifié deux fois avant.
    let a = s.attente();
    let (x, y) = (s.r.verifier_totp(&a, &c, None, &mut s.m).ok().unwrap(), s.r.verifier_totp(&a, &c, None, &mut s.m).ok().unwrap());
    let j = s.r.entrer(&a, Seconde::Totp(&x), &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::Prete));
    assert_eq!(s.r.entrer(&a, Seconde::Totp(&y), &mut s.m).err(), Some(Refus::Echec));
    assert_eq!(s.essayer(&c, None).err(), Some(Refus::DejaServi));
    s.r = Registre::ouvrir(s.r.support().clone(), COUT, &mut s.m).ok().unwrap();
    assert_eq!(s.essayer(&c, None).err(), Some(Refus::DejaServi), "encore vrai après un redémarrage");
    // Une horloge qui dérive d'un pas, dans chaque sens, est suivie.
    for d in [25, 25, 25, -30, -30, -30] {
        s.m.passer(120);
        s.m.pc += d;
        let c = s.app.code(s.m.vraie);
        s.essayer(&c, None).ok().unwrap();
    }
    // Téléphone perdu : le code de secours, qui en appelle un neuf.
    let a = s.attente();
    let secours = s.code.texte().as_bytes().to_vec();
    let j = s.r.entrer(&a, Seconde::Code(&secours), &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::PoserCode));
    // Mot de passe oublié : le code de secours seul n'entre pas non plus.
    let a = s.r.connecter("alice", &secours, &mut s.m).ok().unwrap();
    assert!(a.exige_code());
    assert_eq!(s.r.entrer(&a, Seconde::Code(&secours), &mut s.m).err(), Some(Refus::Echec));
}

/// L'essai du 28/12 : horloge un peu fausse, codes tapés lentement, l'un d'eux sauté.
#[test]
fn inscription_sur_un_pc_mal_regle() {
    let mut s = scene();
    let a = s.r.confirmer(&s.j, A, &mut s.m).ok().unwrap();
    s.m.passer(60);
    let c = s.app.code(s.m.vraie);
    let c = s.r.verifier_totp(&a, &c, None, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&s.j, &a, Seconde::Totp(&c), &mut s.m).ok().unwrap();
    for (pc, seul) in [(0, true), (45, true), (3600 - 100, true), (-7200 + 100, true), (600, false), (3600 + 1500, false)] {
        for saut in [30, 60, 90, 300] {
            let g = s.r.graine(&s.j, &p, &mut s.m).ok().unwrap();
            let app = Application::lire(&g.texte());
            s.m.pc = pc;
            let un = app.code(s.m.vraie);
            // Tapé juste après avoir changé à l'écran du téléphone.
            s.m.passer(20);
            match g.eprouver(&un, None, &mut s.m) {
                Ok(_) => assert!(seul),
                Err(e) => assert_eq!((e, seul), (Refus::HeureChangee, false)),
            }
            s.m.passer(saut - 20);
            let deux = app.code(s.m.vraie);
            g.eprouver(&un, Some(&deux), &mut s.m).ok().unwrap();
            for (x, y) in [(&un, &un), (&deux, &un)] {
                assert_eq!(g.eprouver(x, Some(y), &mut s.m).err(), Some(Refus::Echec));
            }
            s.m.passer(330);
            assert_eq!(g.eprouver(&un, Some(&app.code(s.m.vraie)), &mut s.m).err(), Some(Refus::Echec), "trop loin l'un de l'autre");
        }
    }
}

#[test]
fn heure_du_pc_changee() {
    let mut s = scene();
    for pc in [7200, 0, -5 * 3600, 3600 + 47] {
        (s.m.pc, s.m.vraie) = (pc, s.m.vraie + 600);
        let un = s.app.code(s.m.vraie);
        let r = s.essayer(&un, None).err();
        if r.is_some() {
            assert_eq!(r, Some(Refus::HeureChangee));
            // Le code suivant a passé pendant la saisie.
            s.m.passer(60);
            let deux = s.app.code(s.m.vraie);
            assert_eq!(s.essayer(&un, Some(&un)).err(), Some(Refus::Echec));
            let j = s.essayer(&un, Some(&deux)).ok().unwrap();
            s.r.deconnecter(&j, true, &mut s.m).unwrap();
        }
        // L'écart est retenu.
        s.m.passer(60);
        let c = s.app.code(s.m.vraie);
        let j = s.essayer(&c, None).ok().unwrap();
        s.r.deconnecter(&j, true, &mut s.m).unwrap();
    }
    // Deux codes vus passer ne resservent pas, même avec l'horloge remise à leur heure.
    let (un, deux) = (s.app.code(s.m.vraie - 60), s.app.code(s.m.vraie - 30));
    s.m.pc -= 60;
    assert!(s.essayer(&un, None).is_err() && s.essayer(&un, Some(&deux)).is_err());
    // Sans heure, aucun code ne vaut.
    s.m.pc = -(s.m.vraie as i64);
    let c = s.app.code(s.m.vraie + 600);
    assert_eq!(s.essayer(&c, None).err(), Some(Refus::SansHeure));
}

#[test]
fn essais_de_codes_ralentis() {
    let mut s = scene();
    s.m.passer(60);
    let juste = s.app.code(s.m.vraie);
    let a = s.attente();
    let mut n = 0;
    while s.r.verifier_totp(&a, b"12", None, &mut s.m).err() == Some(Refus::Echec) {
        n += 1;
        // Redonner le mot de passe n'offre pas d'essais de plus.
        s.attente();
    }
    assert_eq!(n, 3);
    assert!(matches!(s.r.verifier_totp(&a, &juste, None, &mut s.m).err(), Some(Refus::Patienter(_))));
}

#[test]
fn exige_puis_retire() {
    let mut s = scene();
    let j = s.j;
    s.r.exiger(&j, "alice", Methode::Totp, &mut s.m).unwrap();
    assert_eq!(s.r.retrait_totp_possible(&j), Err(Refus::Exigee));
    s.r.creer(&j, "bob", b"mot provisoire", false, Some(Methode::Totp), &mut s.m).unwrap();
    let k = s.r.connecter("bob", b"mot provisoire", &mut s.m).ok().unwrap();
    let b = s.r.entrer(&k, Seconde::Aucune, &mut s.m).ok().unwrap();
    let b = s.r.choisir_mot_de_passe(&b, b"mot de passe b", &mut s.m).ok().unwrap();
    s.r.creer_coffre(&b, true, false, None, &mut s.m).unwrap();
    assert_eq!(s.r.etape(&b), Ok(Etape::InscrireMethode(Methode::Totp)));
    let (a, p) = s.r.inscription_exigee(&b).ok().unwrap();
    let g = s.r.graine(&b, &p, &mut s.m).ok().unwrap();
    let app = Application::lire(&g.texte());
    let accord = g.eprouver(&app.code(s.m.vraie), None, &mut s.m).ok().unwrap();
    s.r.poser_totp(&b, &a, &p, &accord, None, &mut s.m).unwrap();
    assert_eq!(s.r.etape(&b), Ok(Etape::PoserCode));
    s.r.poser_code(&b, &Code::neuf(&mut s.m), &mut s.m).unwrap();
    s.r.prendre_cles(&b).ok().unwrap();
    // Un administrateur libère bob, qui repasse par l'inscription à la connexion suivante.
    s.m.passer(60);
    let a = s.r.confirmer(&j, A, &mut s.m).ok().unwrap();
    let c = s.app.code(s.m.vraie);
    let c = s.r.verifier_totp(&a, &c, None, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&j, &a, Seconde::Totp(&c), &mut s.m).ok().unwrap();
    s.r.liberer_cles(&j, &p, "bob", &mut s.m).unwrap();
    let k = s.r.connecter("bob", b"mot de passe b", &mut s.m).ok().unwrap();
    assert!(!k.exige_code());
    let b = s.r.entrer(&k, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&b), Ok(Etape::InscrireMethode(Methode::Totp)));
    s.r.lever_exigence(&j, &p, "alice", &mut s.m).unwrap();
    s.r.retirer_totp(&j, &p, None, &mut s.m).unwrap();
    assert!(!s.r.connecter("alice", A, &mut s.m).ok().unwrap().exige_code());
}
