// SPDX-License-Identifier: MIT
//! Cartes à puce PIV : la carte d'une YubiKey simulée, puis des cartes qui mentent.
use aes::{Aes192, cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray}};
use des::TdesEde3;
use novaos_comptes::*;
use p256::{PublicKey, SecretKey, elliptic_curve::sec1::ToEncodedPoint};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, rc::Rc};

const COUT: Cout = Cout { memoire_kio: 8, passes: 1, voies: 1 };
const A: &[u8] = b"mot de passe a";
const B: &[u8] = b"mot de passe b";

#[derive(Clone)]
struct Support2(Rc<RefCell<Vec<u8>>>);
impl Support for Support2 {
    fn lire(&mut self, i: usize, o: &mut [u8]) -> Resultat<()> {
        o.copy_from_slice(&self.0.borrow()[i * EMPLACEMENT..][..EMPLACEMENT]);
        Ok(())
    }
    fn ecrire(&mut self, i: usize, o: &[u8]) -> Resultat<()> {
        self.0.borrow_mut()[i * EMPLACEMENT..][..EMPLACEMENT].copy_from_slice(o);
        Ok(())
    }
}
struct Monde(u64);
impl Sources for Monde {
    fn alea(&mut self) -> [u8; 16] {
        self.0 += 1;
        Sha256::digest(self.0.to_le_bytes())[..16].try_into().unwrap()
    }
    /// Assez de temps passe entre deux demandes pour ne jamais attendre.
    fn instant(&mut self) -> u64 {
        self.0 += 1_000_000;
        self.0
    }
    fn heure(&mut self) -> u64 {
        1
    }
}

// --- Carte simulée -----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ruse {
    Aucune,
    SansPiv,
    SecretFaux,
    Rejeu,
    PointFaux,
    CleSansCode,
    AutreCourbe,
    Courte,
    Bavarde,
}
#[derive(Clone)]
struct Puce {
    pin: Vec<u8>,
    puk: Vec<u8>,
    essais: u8,
    ouverte: bool,
    /// 3 : TDES, 10 : AES-192.
    administration: u8,
    administree: bool,
    d_usine: bool,
    /// Témoin attendu pour l'administration.
    temoin: Vec<u8>,
    admise: bool,
    prive: Option<SecretKey>,
    /// YubiKey 5.3 et suivantes.
    decrit: bool,
    code_a_chaque_usage: bool,
    ruse: Ruse,
    vue: Option<Vec<u8>>,
    suite: Vec<u8>,
    verifications: u32,
}
fn t(genre: &[u8], b: &[u8]) -> Vec<u8> {
    let n = if b.len() > 127 { vec![0x81, b.len() as u8] } else { vec![b.len() as u8] };
    [genre, &n, b].concat()
}
fn sous(b: &[u8], genre: u8) -> Option<&[u8]> {
    let mut b = b;
    while !b.is_empty() {
        let n = b[1] as usize;
        if b[0] == genre {
            return Some(&b[2..2 + n]);
        }
        b = &b[2 + n..];
    }
    None
}
impl Puce {
    fn neuve(n: u8) -> Self {
        Self {
            pin: b"123456\xff\xff".to_vec(), puk: b"12345678".to_vec(), essais: 3, ouverte: false, administration: 10, administree: false, d_usine: true,
            temoin: vec![n; 16], admise: false, prive: None, decrit: true, code_a_chaque_usage: false, ruse: Ruse::Aucune, vue: None, suite: vec![], verifications: 0,
        }
    }
    /// Son code est déjà choisi.
    fn prete(n: u8, pin: &[u8; 8]) -> Self {
        Self { pin: pin.to_vec(), puk: pin.to_vec(), d_usine: false, prive: Some(SecretKey::from_slice(&[n; 32]).unwrap()), ..Self::neuve(n) }
    }
    fn chiffrer(&self, b: &[u8], sens: bool) -> Vec<u8> {
        fn un<C: KeyInit + BlockEncrypt + BlockDecrypt>(b: &[u8], sens: bool) -> Vec<u8> {
            let c = C::new_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8].repeat(3)).unwrap();
            let mut b = GenericArray::clone_from_slice(b);
            if sens { c.encrypt_block(&mut b) } else { c.decrypt_block(&mut b) }
            b.to_vec()
        }
        if self.administration == 3 { un::<TdesEde3>(b, sens) } else { un::<Aes192>(b, sens) }
    }
    fn essayer(&mut self, pin: &[u8]) -> u16 {
        self.verifications += 1;
        if self.essais == 0 {
            return 0x6983;
        }
        if pin == self.pin {
            (self.essais, self.ouverte) = (3, true);
            return 0x9000;
        }
        (self.essais, self.ouverte) = (self.essais - 1, false);
        if self.essais == 0 { 0x6983 } else { 0x63c0 | u16::from(self.essais) }
    }
    fn commande(&mut self, c: &[u8]) -> (Vec<u8>, u16) {
        assert_eq!(c[0], 0);
        let (ins, p1, p2) = (c[1], c[2], c[3]);
        let d = if c.len() > 5 { &c[5..5 + c[4] as usize] } else { &[] };
        let vide = |e| (vec![], e);
        match (ins, p1, p2) {
            (0xa4, 4, 0) => {
                (self.ouverte, self.admise) = (false, false);
                vide(if d == [0xa0, 0, 0, 3, 8] && self.ruse != Ruse::SansPiv { 0x9000 } else { 0x6a82 })
            }
            (0xf7, ..) if !self.decrit => vide(0x6d00),
            (0xf7, 0, 0x80) => (t(&[5], &[self.d_usine.into()]).into_iter().chain(t(&[6], &[3, self.essais])).collect(), 0x9000),
            (0xf7, 0, 0x81) => (t(&[5], &[(self.puk == b"12345678").into()]).into_iter().chain(t(&[6], &[3, 3])).collect(), 0x9000),
            (0xf7, 0, 0x9b) => ([t(&[1], &[self.administration]), t(&[2], &[0, 1]), t(&[5], &[(!self.administree).into()])].concat(), 0x9000),
            (0xf7, 0, 0x9d) => match &self.prive {
                None => vide(0x6a88),
                Some(p) => {
                    let mut q = p.public_key().to_encoded_point(false).as_bytes().to_vec();
                    if self.ruse == Ruse::PointFaux {
                        q[40] ^= 1;
                    }
                    let genre = if self.ruse == Ruse::AutreCourbe { 0x14 } else { 0x11 };
                    let code = if self.ruse == Ruse::CleSansCode { 1 } else { 2 };
                    ([t(&[1], &[genre]), t(&[2], &[code, 1]), t(&[3], &[1]), t(&[4], &t(&[0x86], &q))].concat(), 0x9000)
                }
            },
            (0x20, 0, 0x80) if d.is_empty() => vide(if self.essais == 0 { 0x6983 } else { 0x63c0 | u16::from(self.essais) }),
            (0x20, 0, 0x80) => {
                assert_eq!(d.len(), 8);
                let e = self.essayer(d);
                vide(e)
            }
            (0x24, 0, 0x81) => {
                assert_eq!(&self.puk, &d[..8]);
                self.puk = d[8..].to_vec();
                vide(0x9000)
            }
            (0x24, 0, 0x80) => {
                let e = self.essayer(&d[..8]);
                if e == 0x9000 {
                    (self.pin, self.d_usine, self.ouverte) = (d[8..].to_vec(), false, false);
                }
                vide(e)
            }
            (0x87, g, 0x9b) if g == self.administration => {
                let b = sous(d, 0x7c).unwrap();
                let n = if g == 3 { 8 } else { 16 };
                let bloc = &self.temoin[..n];
                if sous(b, 0x80) == Some(&[]) {
                    return (t(&[0x7c], &t(&[0x80], &self.chiffrer(bloc, true))), 0x9000);
                }
                if self.administree || sous(b, 0x80) != Some(bloc) {
                    return vide(0x6982);
                }
                self.admise = true;
                (t(&[0x7c], &t(&[0x82], &self.chiffrer(sous(b, 0x81).unwrap(), true))), 0x9000)
            }
            (0x47, 0, 0x9d) => {
                assert!(self.admise && self.prive.is_none(), "clé remplacée");
                // P-256, code une fois, toucher gardé quinze secondes.
                assert_eq!(d, [0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 2, 0xab, 1, 3]);
                let p = SecretKey::from_slice(&Sha256::digest(&self.temoin)).unwrap();
                let q = p.public_key().to_encoded_point(false).as_bytes().to_vec();
                self.prive = Some(p);
                (t(&[0x7f, 0x49], &t(&[0x86], &q)), 0x9000)
            }
            (0x87, 0x11, 0x9d) => {
                let Some(p) = self.prive.clone().filter(|_| self.ouverte) else { return vide(0x6982) };
                if self.code_a_chaque_usage {
                    self.ouverte = false;
                }
                let b = sous(d, 0x7c).unwrap();
                assert_eq!(sous(b, 0x82), Some(&[][..]));
                let q = PublicKey::from_sec1_bytes(sous(b, 0x85).unwrap()).unwrap();
                let mut x = p256::ecdh::diffie_hellman(p.to_nonzero_scalar(), q.as_affine()).raw_secret_bytes().to_vec();
                match self.ruse {
                    Ruse::SecretFaux => x[0] ^= 1,
                    Ruse::Rejeu => x = self.vue.get_or_insert(x).clone(),
                    Ruse::Courte => x.truncate(31),
                    _ => {}
                }
                (t(&[0x7c], &t(&[0x82], &x)), 0x9000)
            }
            _ => panic!("commande {c:02x?}"),
        }
    }
}
impl Canal for Puce {
    fn echanger(&mut self, c: &[u8]) -> Result<Vec<u8>, Panne> {
        if self.ruse == Ruse::Bavarde && c[1] == 0x87 {
            return Ok([vec![0; 200], vec![0x61, 0]].concat());
        }
        let (mut b, e) = if c[1] == 0xc0 { (std::mem::take(&mut self.suite), 0x9000) } else { self.commande(c) };
        // Réponses en morceaux, comme une vraie carte au-delà de 256 octets.
        if b.len() > 50 {
            self.suite = b.split_off(50);
            b.extend([0x61, self.suite.len() as u8]);
        } else {
            b.extend(e.to_be_bytes());
        }
        Ok(b)
    }
}

// --- Scènes -------------------------------------------------------------------------------

struct Scene {
    r: Registre<Support2>,
    cle: Support2,
    m: Monde,
    j: Jeton,
    fichiers: Vec<u8>,
}
fn scene() -> Scene {
    let (cle, mut m) = (Support2(Rc::new(RefCell::new(image_vierge()))), Monde(0));
    let mut r = Registre::ouvrir(cle.clone(), COUT, &mut m).ok().unwrap();
    let j = r.premier_compte("alice", A, None, &mut m).ok().unwrap();
    let code = Code::neuf(&mut m);
    r.creer_coffre(&j, true, false, Some(&code), &mut m).unwrap();
    let fichiers = r.prendre_cles(&j).ok().unwrap().0.fichiers.to_vec();
    Scene { r, cle, m, j, fichiers }
}
fn ouvrir<'c>(p: &'c mut Puce, pin: &[u8]) -> Result<Carte<'c, Puce>, Panne> {
    let mut c = Carte::ouvrir(p)?;
    if c.code_d_usine() { c.remplacer_code_d_usine(pin)? } else { c.donner_code(pin)? }
    Ok(c)
}
impl Scene {
    fn ajouter(&mut self, nom: &str, pin: &[u8], preuve: Option<&mut Puce>, p: &mut Puce) -> Result<(), String> {
        let (r, m, j) = (&mut self.r, &mut self.m, &self.j);
        r.ajout_possible(j, nom, true).map_err(|e| format!("{e:?}"))?;
        let a = r.confirmer(j, A, m).ok().unwrap();
        let t = preuve.map(|k| a.prouver_carte(&mut ouvrir(k, pin).ok().unwrap(), m).ok().unwrap());
        let q = r.renouveler(j, &a, t.as_ref().map_or(Seconde::Aucune, Seconde::Cle), m).ok().unwrap();
        let mut c = ouvrir(p, pin).map_err(|e| format!("{e:?}"))?;
        let n = a.inscrire_carte(&mut c, m).map_err(|e| format!("{e:?}"))?;
        drop(c);
        assert!(!p.ouverte, "le code ne vaut plus rien ensuite");
        let code = Code::neuf(m);
        r.ajouter_cle(j, &a, &q, nom, n, Some(&code), m).map_err(|e| format!("{e:?}"))
    }
    fn entrer(&mut self, pin: &[u8], p: &mut Puce) -> Result<Jeton, String> {
        let a = self.r.connecter("alice", A, &mut self.m).map_err(|e| format!("{e:?}"))?;
        assert!(a.exige_carte() && a.exige_cle());
        assert_eq!(self.r.entrer(&a, Seconde::Aucune, &mut self.m).err(), Some(Refus::Echec), "le mot de passe seul n'ouvre rien");
        let t = a.prouver_carte(&mut ouvrir(p, pin).map_err(|e| format!("{e:?}"))?, &mut self.m).map_err(|e| format!("{e:?}"))?;
        self.r.entrer(&a, Seconde::Cle(&t), &mut self.m).map_err(|e| format!("{e:?}"))
    }
    fn retrouve(&mut self, j: &Jeton) {
        assert_eq!(self.r.prendre_cles(j).ok().unwrap().0.fichiers.to_vec(), self.fichiers);
        self.r.deconnecter(j, true, &mut self.m).unwrap();
    }
}
fn rate(s: &mut Scene, pin: &[u8], p: &mut Puce) -> String {
    let e = s.entrer(pin, p).err().expect("refus attendu");
    e
}

#[test]
fn neuve_preparee_puis_connexion() {
    for (administration, chaque_fois) in [(10, false), (3, false), (10, true)] {
        let mut s = scene();
        let mut p = Puce { administration, code_a_chaque_usage: chaque_fois, ..Puce::neuve(7) };
        // Un code trop court, ou celui de l'usine, n'est pas choisi.
        for pin in [&b"12345"[..], b"123456", b"12345678", b"123456789", b"12 456", "é1".as_bytes()] {
            assert_eq!(s.ajouter("puce", pin, None, &mut p).err().as_deref(), Some("CodeFaux(Some(3))"));
        }
        s.ajouter("puce", b"246810", None, &mut p).unwrap();
        assert_eq!((&p.pin[..], &p.puk[..], p.d_usine), (&b"246810\xff\xff"[..], &b"246810\xff\xff"[..], false));
        assert_eq!((s.r.cles(&s.j, true).unwrap(), s.r.cles(&s.j, false).unwrap()), (vec!["puce".to_string()], vec![]));
        let j = s.entrer(b"246810", &mut p).unwrap();
        s.retrouve(&j);
        // Chiffres tapés sans Maj, après un redémarrage.
        s.r = Registre::ouvrir(s.cle.clone(), COUT, &mut s.m).ok().unwrap();
        let j = s.entrer("é'(_&à".as_bytes(), &mut p).err();
        assert_eq!(j.as_deref(), Some("CodeFaux(Some(2))"));
        let j = s.entrer("é'-_&à".as_bytes(), &mut p).unwrap();
        s.retrouve(&j);
    }
}

#[test]
fn code_faux_puis_bloque() {
    let mut s = scene();
    let mut p = Puce::prete(5, b"13579000");
    s.ajouter("puce", b"13579000", None, &mut p).unwrap();
    let avant = p.verifications;
    // Impossible, il n'use pas d'essai.
    assert_eq!(rate(&mut s, b"135", &mut p), "CodeFaux(Some(3))");
    assert_eq!(p.verifications, avant);
    assert_eq!(rate(&mut s, b"00000000", &mut p), "CodeFaux(Some(2))");
    assert_eq!(rate(&mut s, b"00000000", &mut p), "CodeFaux(Some(1))");
    assert_eq!(rate(&mut s, b"00000000", &mut p), "CodeBloque");
    assert_eq!(rate(&mut s, b"13579000", &mut p), "CodeBloque");
}

#[test]
fn deux_cartes_et_celle_d_un_autre() {
    let mut s = scene();
    let (mut a, mut b, mut c) = (Puce::prete(5, b"13579000"), Puce::prete(6, b"13579000"), Puce::prete(8, b"13579000"));
    // La seconde ne se décrit pas : sa clé publique se retrouve par le calcul.
    b.decrit = false;
    s.ajouter("a", b"13579000", None, &mut a).unwrap();
    assert_eq!(s.ajouter("a", b"13579000", None, &mut b).err().as_deref(), Some("Existe"));
    let mut double = a.clone();
    assert_eq!(s.ajouter("b", b"13579000", Some(&mut a), &mut double).err().as_deref(), Some("DejaInscrite"));
    s.ajouter("b", b"13579000", Some(&mut a), &mut b).unwrap();
    assert_eq!(rate(&mut s, b"13579000", &mut c), "Inconnue");
    for p in [&mut a, &mut b] {
        let j = s.entrer(b"13579000", p).unwrap();
        s.retrouve(&j);
    }
}

#[test]
fn cartes_refusees_a_l_inscription() {
    let pin = b"13579000";
    let prete = Puce::prete(5, pin);
    for (p, motif) in [
        (Puce { ruse: Ruse::SansPiv, ..prete.clone() }, "Inadaptee"),
        (Puce { ruse: Ruse::CleSansCode, ..prete.clone() }, "Inadaptee"),
        (Puce { ruse: Ruse::AutreCourbe, ..prete.clone() }, "Inadaptee"),
        (Puce { ruse: Ruse::PointFaux, ..prete.clone() }, "Fausse"),
        (Puce { ruse: Ruse::SecretFaux, ..prete.clone() }, "Fausse"),
        (Puce { ruse: Ruse::Courte, ..prete.clone() }, "Fausse"),
        (Puce { ruse: Ruse::Bavarde, ..prete.clone() }, "Fausse"),
        // Vide, mais administrée par une entreprise.
        (Puce { prive: None, administree: true, ..prete.clone() }, "Administree"),
        // Vide et muette sur elle-même : rien n'y est créé.
        (Puce { prive: None, decrit: false, ..prete.clone() }, "Partie"),
        (Puce { essais: 0, ..prete.clone() }, "CodeBloque"),
        (Puce { essais: 0, decrit: false, ..prete }, "CodeBloque"),
    ] {
        let (mut s, mut p) = (scene(), p);
        let avant = p.prive.clone();
        assert_eq!(s.ajouter("puce", pin, None, &mut p).err().as_deref(), Some(motif), "{:?}", p.ruse);
        assert!(p.prive == avant && s.r.cles(&s.j, true).unwrap().is_empty());
    }
}

#[test]
fn carte_inscrite_qui_ment() {
    let mut s = scene();
    let mut p = Puce::prete(5, b"13579000");
    s.ajouter("puce", b"13579000", None, &mut p).unwrap();
    for (ruse, motif) in [(Ruse::SecretFaux, "Inconnue"), (Ruse::Courte, "Fausse"), (Ruse::Bavarde, "Fausse")] {
        p.ruse = ruse;
        assert_eq!(rate(&mut s, b"13579000", &mut p), motif);
    }
    // Une réponse d'hier, pour un autre point.
    p.ruse = Ruse::Rejeu;
    assert_eq!(rate(&mut s, b"13579000", &mut p), "Echec", "juste au premier point, pas au second");
    assert_eq!(rate(&mut s, b"13579000", &mut p), "Inconnue");
    p.ruse = Ruse::Aucune;
    let j = s.entrer(b"13579000", &mut p).unwrap();
    s.retrouve(&j);
}

#[test]
fn exigee_puis_retiree() {
    let mut s = scene();
    let (r, m) = (&mut s.r, &mut s.m);
    r.creer(&s.j, "lea", B, false, Some(Methode::Piv), m).unwrap();
    let j = { let a = r.connecter("lea", B, m).ok().unwrap(); r.entrer(&a, Seconde::Aucune, m).ok().unwrap() };
    let j = r.choisir_mot_de_passe(&j, A, m).ok().unwrap();
    r.creer_coffre(&j, true, false, None, m).unwrap();
    assert_eq!(r.etape(&j).unwrap(), Etape::InscrireMethode(Methode::Piv));
    let (a, q) = r.inscription_exigee(&j).ok().unwrap();
    let mut p = Puce::prete(5, b"13579000");
    let n = a.inscrire_carte(&mut ouvrir(&mut p, b"13579000").ok().unwrap(), m).ok().unwrap();
    r.ajouter_cle(&j, &a, &q, "piv", n, None, m).unwrap();
    assert_eq!(r.etape(&j).unwrap(), Etape::PoserCode);
    r.poser_code(&j, &Code::neuf(m), m).unwrap();
    assert_eq!((r.etape(&j).unwrap(), r.retrait_possible(&j, "piv", true)), (Etape::Prete, Err(Refus::Exigee)));
    assert_eq!(r.retrait_possible(&j, "piv", false), Err(Refus::Absent));
    // Une clé FIDO2 exigée à la place : à inscrire, et la carte ne se retire toujours pas seule.
    r.exiger(&s.j, "lea", Methode::Yubikey, m).unwrap();
    let a = r.connecter("lea", A, m).ok().unwrap();
    let t = a.prouver_carte(&mut ouvrir(&mut p, b"13579000").ok().unwrap(), m).ok().unwrap();
    let k = r.entrer(&a, Seconde::Cle(&t), m).ok().unwrap();
    assert_eq!(r.etape(&k).unwrap(), Etape::InscrireMethode(Methode::Yubikey));
}
