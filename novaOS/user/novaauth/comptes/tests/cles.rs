// SPDX-License-Identifier: MIT
//! Clés de sécurité : une YubiKey simulée, puis des clés qui mentent.
use novaos_comptes::*;
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
};
use aes::{Aes256, cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding}};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, rc::Rc};

const COUT: Cout = Cout { memoire_kio: 8, passes: 1, voies: 1 };
const A: &[u8] = b"mot de passe a";
const B: &[u8] = b"mot de passe b";
const P: &[u8] = b"mot provisoire";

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
type R = Registre<Support2>;

// --- CBOR pour la clé simulée, écrit à part de celui qu'elle éprouve ---------------------

#[derive(Clone, Debug, PartialEq)]
enum V {
    N(i64),
    O(Vec<u8>),
    T(&'static str),
    S(String),
    L(Vec<V>),
    M(Vec<(V, V)>),
    Q(bool),
}
use V::*;
fn tete(v: &mut Vec<u8>, g: u8, n: u64) {
    match n {
        0..24 => v.push(g << 5 | n as u8),
        24..256 => v.extend([g << 5 | 24, n as u8]),
        _ => v.extend([g << 5 | 25, (n >> 8) as u8, n as u8]),
    }
}
fn coder(x: &V, v: &mut Vec<u8>) {
    match x {
        N(n) if *n < 0 => tete(v, 1, (-1 - n) as u64),
        N(n) => tete(v, 0, *n as u64),
        O(b) => { tete(v, 2, b.len() as u64); v.extend(b) }
        T(s) => { tete(v, 3, s.len() as u64); v.extend(s.as_bytes()) }
        S(s) => { tete(v, 3, s.len() as u64); v.extend(s.as_bytes()) }
        L(l) => { tete(v, 4, l.len() as u64); l.iter().for_each(|x| coder(x, v)) }
        M(l) => { tete(v, 5, l.len() as u64); l.iter().for_each(|(a, b)| { coder(a, v); coder(b, v) }) }
        Q(b) => v.push(0xf4 + *b as u8),
    }
}
fn code(x: V) -> Vec<u8> {
    let mut v = vec![];
    coder(&x, &mut v);
    v
}
fn decoder(b: &mut &[u8]) -> V {
    let mut un = || { let x = b[0]; *b = &b[1..]; x as usize };
    let t = un();
    let n = match t & 31 { 24 => un(), 25 => un() << 8 | un(), n => n };
    let mut prendre = |n: usize| { let (a, r) = b.split_at(n); *b = r; a.to_vec() };
    match t >> 5 {
        0 => N(n as i64),
        1 => N(-1 - n as i64),
        2 => O(prendre(n)),
        3 => S(String::from_utf8(prendre(n)).unwrap()),
        4 => L((0..n).map(|_| decoder(b)).collect()),
        5 => M((0..n).map(|_| (decoder(b), decoder(b))).collect()),
        _ => Q(n == 21),
    }
}
impl V {
    fn de(&self, k: V) -> Option<&V> {
        let M(l) = self else { panic!("{self:?}") };
        l.iter().find(|x| x.0 == k).map(|x| &x.1)
    }
    fn o(&self) -> &[u8] {
        let O(b) = self else { panic!("{self:?}") };
        b
    }
}

// --- Clé simulée -------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ruse {
    Aucune,
    SignatureFausse,
    SansToucher,
    AutreDomaine,
    Rejeu,
    CompteurFige,
    SecretFaux,
    SecretNul,
    SansSecret,
    PointHorsCourbe,
    Bavarde,
    Tronquee,
    Vide,
    Erreur(u8),
    AutreIdentifiant,
}
#[derive(Clone)]
struct Yubikey {
    graine: [u8; 32],
    inscrites: Vec<[u8; 64]>,
    compteur: u32,
    protocole: u8,
    accord: SecretKey,
    options: Vec<(V, V)>,
    extension: &'static str,
    versions: Vec<V>,
    ruse: Ruse,
    rejeu: Option<Vec<u8>>,
    demandes: Vec<Vec<u8>>,
}
fn h(p: &[&[u8]]) -> [u8; 32] {
    p.iter().fold(Sha256::new(), |h, b| h.chain_update(b)).finalize().into()
}
fn mac(k: &[u8], b: &[u8]) -> [u8; 32] {
    Hmac::<Sha256>::new_from_slice(k).unwrap().chain_update(b).finalize().into_bytes().into()
}
fn xy(p: &PublicKey) -> (V, V) {
    let b = p.to_encoded_point(false);
    (O(b.as_bytes()[1..33].to_vec()), O(b.as_bytes()[33..].to_vec()))
}
impl Yubikey {
    fn neuve(n: u8, protocole: u8) -> Self {
        Self {
            graine: [n; 32], inscrites: vec![], compteur: 0, protocole, accord: SecretKey::from_slice(&[n + 1; 32]).unwrap(),
            options: vec![(T("rk"), Q(true)), (T("up"), Q(true)), (T("clientPin"), Q(false))], extension: "hmac-secret",
            versions: vec![T("U2F_V2"), T("FIDO_2_0"), T("FIDO_2_1_PRE")], ruse: Ruse::Aucune, rejeu: None, demandes: vec![],
        }
    }
    fn signature(&self, id: &[u8]) -> SigningKey {
        SigningKey::from_slice(&h(&[&self.graine, b"signe", id])).unwrap()
    }
    fn donnees(&mut self, drapeaux: u8) -> Vec<u8> {
        if self.ruse != Ruse::CompteurFige {
            self.compteur += 1;
        }
        let domaine: &[u8] = if self.ruse == Ruse::AutreDomaine { b"ailleurs" } else { b"novaos" };
        let toucher = (self.ruse != Ruse::SansToucher) as u8;
        [&h(&[domaine])[..], &[drapeaux | toucher], &self.compteur.to_be_bytes()].concat()
    }
    fn commande(&mut self, b: &[u8]) -> Vec<u8> {
        let mut reste = &b[1..];
        let ok = |v: V| [vec![0], code(v)].concat();
        match b[0] {
            4 => ok(M(vec![
                (N(1), L(self.versions.clone())), (N(2), L(vec![T("credProtect"), T(self.extension)])), (N(3), O(vec![7; 16])), (N(4), M(self.options.clone())),
                (N(5), N(1200)), (N(6), L(if self.protocole == 2 { vec![N(2), N(1)] } else { vec![N(1)] })),
            ])),
            6 => {
                let d = decoder(&mut reste);
                if d.de(N(1)) != Some(&N(self.protocole.into())) {
                    return vec![0x02];
                }
                assert_eq!(d.de(N(2)), Some(&N(2)));
                let (x, mut y) = xy(&self.accord.public_key());
                if self.ruse == Ruse::PointHorsCourbe {
                    y = x.clone();
                }
                ok(M(vec![(N(1), M(vec![(N(1), N(2)), (N(3), N(-25)), (N(-1), N(1)), (N(-2), x), (N(-3), y)]))]))
            }
            1 => {
                let d = decoder(&mut reste);
                assert!(reste.is_empty() && d.de(N(1)).unwrap().o().len() == 32);
                assert_eq!(d.de(N(6)), Some(&M(vec![(S("hmac-secret".into()), Q(true))])));
                if let Some(L(l)) = d.de(N(5)) && l.iter().any(|c| self.inscrites.iter().any(|i| i[..] == *c.de(S("id".into())).unwrap().o())) {
                    return vec![0x19];
                }
                let n = self.inscrites.len() as u8;
                let id: [u8; 64] = [h(&[&self.graine, b"id", &[n]]), h(&[&self.graine, b"di", &[n]])].concat().try_into().unwrap();
                self.inscrites.push(id);
                let (x, y) = xy(&PublicKey::from(self.signature(&id).verifying_key()));
                let mut a = self.donnees(0xc0);
                a.extend([9; 16]);
                a.extend([0, 64]);
                a.extend(id);
                a.extend(code(M(vec![(N(1), N(2)), (N(3), N(-7)), (N(-1), N(1)), (N(-2), x), (N(-3), y)])));
                a.extend(code(M(vec![(T("hmac-secret"), Q(self.ruse != Ruse::SansSecret))])));
                ok(M(vec![(N(1), T("packed")), (N(2), O(a)), (N(3), M(vec![(T("alg"), N(-7)), (T("sig"), O(vec![1; 70])), (T("x5c"), L(vec![O(vec![2; 700])]))]))]))
            }
            2 => {
                let d = decoder(&mut reste);
                assert_eq!((d.de(N(1)), reste), (Some(&S("novaos".into())), &[][..]));
                let L(l) = d.de(N(3)).unwrap() else { panic!() };
                let id = l.iter().map(|c| c.de(S("id".into())).unwrap().o()).find(|i| self.inscrites.iter().any(|x| x[..] == **i));
                let Some(id) = id else { return vec![0x2e] };
                let e = d.de(N(4)).unwrap().de(S("hmac-secret".into())).unwrap();
                let k = e.de(N(1)).unwrap();
                let point = [&[4][..], k.de(N(-2)).unwrap().o(), k.de(N(-3)).unwrap().o()].concat();
                let point = PublicKey::from_encoded_point(&p256::EncodedPoint::from_bytes(point).unwrap()).unwrap();
                let z = p256::ecdh::diffie_hellman(self.accord.to_nonzero_scalar(), point.as_affine());
                let z = &z.raw_secret_bytes()[..];
                let (km, ka) = if self.protocole == 1 { (h(&[z]), h(&[z])) } else {
                    // HKDF déplié à la main (RFC 5869), un seul bloc.
                    let prk = mac(&[0; 32], z);
                    (mac(&prk, b"CTAP2 HMAC key\x01"), mac(&prk, b"CTAP2 AES key\x01"))
                };
                let (sel, marque) = (e.de(N(2)).unwrap().o(), e.de(N(3)).unwrap().o());
                let (large, iv) = if self.protocole == 1 { (16, [0; 16]) } else { (32, sel[..16].try_into().unwrap()) };
                if marque != &mac(&km, sel)[..large] {
                    return vec![0x33];
                }
                assert_eq!(e.de(N(4)).is_some(), self.protocole == 2);
                let mut s = sel[sel.len() - 32..].to_vec();
                cbc::Decryptor::<Aes256>::new(&ka.into(), &iv.into()).decrypt_padded_mut::<NoPadding>(&mut s).unwrap();
                let mut r = mac(&h(&[&self.graine, b"aleatoire", id]), &s);
                match self.ruse {
                    Ruse::SecretFaux => r[0] ^= 1,
                    Ruse::SecretNul => r = [0; 32],
                    _ => {}
                }
                let iv = if self.protocole == 1 { [0; 16] } else { [5; 16] };
                cbc::Encryptor::<Aes256>::new(&ka.into(), &iv.into()).encrypt_padded_mut::<NoPadding>(&mut r, 32).unwrap();
                let r = if self.protocole == 1 { r.to_vec() } else { [&iv[..], &r].concat() };
                let id = id.to_vec();
                let mut a = self.donnees(0x80);
                a.extend(code(M(if self.ruse == Ruse::SansSecret { vec![] } else { vec![(T("hmac-secret"), O(r))] })));
                let mut signe = h(&[&a, d.de(N(2)).unwrap().o()]);
                if self.ruse == Ruse::SignatureFausse {
                    signe[0] ^= 1;
                }
                let sig: Signature = self.signature(&id).sign_prehash(&signe).unwrap();
                let rendu = if self.ruse == Ruse::AutreIdentifiant { vec![3; 64] } else { id };
                ok(M(vec![(N(1), M(vec![(T("id"), O(rendu)), (T("type"), T("public-key"))])), (N(2), O(a)), (N(3), O(sig.to_der().as_bytes().to_vec()))]))
            }
            c => panic!("commande {c}"),
        }
    }
}
impl Canal for Yubikey {
    fn echanger(&mut self, b: &[u8]) -> Result<Vec<u8>, Panne> {
        self.demandes.push(b.to_vec());
        let mut r = self.commande(b);
        if matches!(b[0], 1 | 2) {
            match self.ruse {
                Ruse::Bavarde => r.push(0),
                Ruse::Tronquee => drop(r.pop()),
                Ruse::Vide => r.clear(),
                Ruse::Erreur(c) => r = vec![c],
                Ruse::Rejeu if b[0] == 2 => r = self.rejeu.clone().unwrap_or(r),
                _ => {}
            }
            if b[0] == 2 {
                self.rejeu.get_or_insert(r.clone());
            }
        }
        Ok(r)
    }
}

// --- Scènes -------------------------------------------------------------------------------

struct Scene {
    r: R,
    cle: Support2,
    m: Monde,
    j: Jeton,
    code: Code,
    fichiers: Vec<u8>,
}
/// Alice, administratrice, sans clé de sécurité.
fn scene() -> Scene {
    let (cle, mut m) = (Support2(Rc::new(RefCell::new(image_vierge()))), Monde(0));
    let mut r = Registre::ouvrir(cle.clone(), COUT, &mut m).ok().unwrap();
    let j = r.premier_compte("alice", A, None, &mut m).ok().unwrap();
    let code = Code::neuf(&mut m);
    r.creer_coffre(&j, true, false, Some(&code), &mut m).unwrap();
    let fichiers = r.prendre_cles(&j).ok().unwrap().0.fichiers.to_vec();
    Scene { r, cle, m, j, code, fichiers }
}
impl Scene {
    /// Ajoute une clé avec la preuve que donne `preuve`, s'il en faut une.
    fn ajouter(&mut self, j: &Jeton, mot: &[u8], preuve: Option<&mut Yubikey>, neuve: &mut Yubikey, nom: &str) -> Result<(), String> {
        let (r, m) = (&mut self.r, &mut self.m);
        r.ajout_possible(j, nom, false).map_err(|e| format!("{e:?}"))?;
        let a = r.confirmer(j, mot, m).map_err(|e| format!("{e:?}"))?;
        assert_eq!(a.exige_cle(), preuve.is_some());
        let t = preuve.map(|k| a.prouver(k, m).ok().unwrap());
        let p = r.renouveler(j, &a, t.as_ref().map_or(Seconde::Aucune, Seconde::Cle), m).map_err(|e| format!("{e:?}"))?;
        let n = a.inscrire(neuve, "alice", |_| (), m).map_err(|e| format!("{e:?}"))?;
        let code = Code::neuf(m);
        if !a.exige_cle() {
            // Sans code neuf, l'ancien resterait seul à tout ouvrir : refusé.
            let mut double = neuve.clone();
            let autre = a.inscrire(&mut double, "alice", |_| (), m).ok().unwrap();
            assert_eq!(r.ajouter_cle(j, &a, &p, nom, autre, None, m), Err(Refus::Interdit));
            self.code = Code::lire(code.texte().as_bytes()).unwrap();
        }
        let code = (!a.exige_cle()).then_some(&code);
        r.ajouter_cle(j, &a, &p, nom, n, code, m).map_err(|e| format!("{e:?}"))
    }
    fn avec_cle(&mut self, nom: &str, mot: &[u8], k: &mut Yubikey) -> Result<Jeton, String> {
        let a = self.r.connecter(nom, mot, &mut self.m).map_err(|e| format!("{e:?}"))?;
        assert!(a.exige_cle());
        assert_eq!(self.r.entrer(&a, Seconde::Aucune, &mut self.m).err(), Some(Refus::Echec), "le mot de passe seul n'ouvre rien");
        let t = a.prouver(k, &mut self.m).map_err(|e| format!("{e:?}"))?;
        self.r.entrer(&a, Seconde::Cle(&t), &mut self.m).map_err(|e| format!("{e:?}"))
    }
    fn avec_code(&mut self, mot: &[u8], code: &[u8]) -> Resultat<Jeton> {
        let a = self.r.connecter("alice", mot, &mut self.m)?;
        self.r.entrer(&a, Seconde::Code(code), &mut self.m)
    }
    fn fichiers(&mut self, j: &Jeton) -> bool {
        self.r.prendre_cles(j).ok().unwrap().0.fichiers[..] == self.fichiers
    }
    fn relire(&mut self) {
        self.r = Registre::ouvrir(Support2(Rc::new(RefCell::new(self.cle.0.borrow().clone()))), COUT, &mut self.m).ok().unwrap();
    }
    fn code(&self) -> Vec<u8> {
        self.code.texte().as_bytes().to_vec()
    }
}

#[test]
fn deux_preuves_sur_trois_et_jamais_une() {
    for protocole in [1, 2] {
        let mut s = scene();
        let (mut un, mut deux) = (Yubikey::neuve(1, protocole), Yubikey::neuve(2, protocole));
        let ancien = s.code();
        let j = s.j;
        s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
        let mut meme = un.clone();
        assert_eq!(s.ajouter(&j, A, Some(&mut un), &mut meme, "encore"), Err("DejaInscrite".into()));
        assert_eq!(s.ajouter(&j, A, Some(&mut un), &mut deux, "bureau"), Err("Existe".into()));
        s.ajouter(&j, A, Some(&mut un), &mut deux, "secours").unwrap();
        assert_eq!(s.r.cles(&j, false).unwrap(), ["bureau", "secours"]);
        // Dans la session, un mot de passe redemandé n'exige pas de toucher à nouveau.
        let surprotege = s.r.ouvrir_surprotege(&j, A, 7, &mut s.m).ok().unwrap();
        s.relire();
        for k in [&mut un, &mut deux] {
            let j = s.avec_cle("alice", A, k).unwrap();
            assert_eq!(s.r.etape(&j), Ok(Etape::Prete));
            assert!(s.fichiers(&j));
            assert!(*s.r.ouvrir_surprotege(&j, A, 7, &mut s.m).ok().unwrap() == *surprotege);
        }
        // L'ancien code ne vaut plus rien, ni seul ni avec le mot de passe.
        assert_eq!(s.r.connecter("alice", &ancien, &mut s.m).err(), Some(Refus::Echec));
        assert_eq!(s.avec_code(A, &ancien).err(), Some(Refus::Echec));
        // Deux fois la même preuve n'en font pas deux.
        let code = s.code();
        assert_eq!(s.avec_code(&code, &code).err(), Some(Refus::Echec));
        assert_eq!(s.avec_code(A, A).err(), Some(Refus::Echec));
        // Clé d'un autre.
        assert_eq!(s.avec_cle("alice", A, &mut Yubikey::neuve(3, protocole)).err(), Some("Inconnue".into()));
    }
}

#[test]
fn cle_perdue_puis_retiree() {
    let mut s = scene();
    let (mut un, mut deux) = (Yubikey::neuve(1, 2), Yubikey::neuve(2, 2));
    let j = s.j;
    s.ajouter(&j, A, None, &mut un, "perdue").unwrap();
    let vieux = s.code();
    let j = s.avec_code(A, &vieux).ok().unwrap();
    // Rien avant un code neuf ; interrompu, l'ancien vaut encore.
    assert_eq!((s.r.etape(&j), s.r.prendre_cles(&j).err()), (Ok(Etape::PoserCode), Some(Refus::Interdit)));
    let j = s.avec_code(A, &vieux).ok().unwrap();
    s.code = Code::neuf(&mut s.m);
    s.r.poser_code(&j, &s.code, &mut s.m).unwrap();
    assert!(s.fichiers(&j));
    assert_eq!(s.avec_code(A, &vieux).err(), Some(Refus::Echec));
    // Remplacer la clé perdue, prouvée par le code qui sert encore une fois.
    let a = s.r.confirmer(&j, A, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&j, &a, Seconde::Code(&s.code.texte().as_bytes().to_vec()), &mut s.m).ok().unwrap();
    assert!(p.code_use());
    let n = a.inscrire(&mut deux, "alice", |_| (), &mut s.m).ok().unwrap();
    let neuf = Code::neuf(&mut s.m);
    s.r.ajouter_cle(&j, &a, &p, "neuve", n, Some(&neuf), &mut s.m).unwrap();
    s.code = neuf;
    let a = s.r.confirmer(&j, A, &mut s.m).ok().unwrap();
    let t = a.prouver(&mut deux, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&j, &a, Seconde::Cle(&t), &mut s.m).ok().unwrap();
    assert_eq!(s.r.retirer_cle(&j, &a, &p, "absente", None, &mut s.m), Err(Refus::Absent));
    s.r.retirer_cle(&j, &a, &p, "perdue", None, &mut s.m).unwrap();
    assert_eq!(s.avec_cle("alice", A, &mut un).err(), Some("Inconnue".into()));
    let k = s.avec_cle("alice", A, &mut deux).unwrap();
    assert!(s.fichiers(&k));
    // La dernière clé partie, le mot de passe suffit de nouveau, avec un code neuf.
    let a = s.r.confirmer(&j, A, &mut s.m).ok().unwrap();
    let t = a.prouver(&mut deux, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&j, &a, Seconde::Cle(&t), &mut s.m).ok().unwrap();
    assert_eq!(s.r.retirer_cle(&j, &a, &p, "neuve", None, &mut s.m), Err(Refus::Interdit));
    let neuf = Code::neuf(&mut s.m);
    s.r.retirer_cle(&j, &a, &p, "neuve", Some(&neuf), &mut s.m).unwrap();
    assert_eq!(s.r.connecter("alice", &s.code(), &mut s.m).err(), Some(Refus::Echec));
    for mot in [A, neuf.texte().as_bytes()] {
        let a = s.r.connecter("alice", mot, &mut s.m).ok().unwrap();
        assert!(!a.exige_cle());
        s.r.entrer(&a, Seconde::Aucune, &mut s.m).ok().unwrap();
    }
    assert!(s.r.ouvrir_surprotege(&j, A, 1, &mut s.m).is_ok());
}

#[test]
fn mot_de_passe_oublie_change_ou_impose() {
    let mut s = scene();
    let mut un = Yubikey::neuve(1, 2);
    let alice = s.j;
    s.ajouter(&alice, A, None, &mut un, "bureau").unwrap();
    // Oublié : code et clé, puis un mot de passe et un code neufs.
    let vieux = s.code();
    assert_eq!(s.r.connecter("alice", &vieux, &mut s.m).ok().unwrap().exige_cle(), true);
    let j = s.avec_cle("alice", &vieux, &mut un).unwrap();
    let j = s.r.choisir_mot_de_passe(&j, B, &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::PoserCode));
    s.code = Code::neuf(&mut s.m);
    s.r.poser_code(&j, &s.code, &mut s.m).unwrap();
    assert!(s.fichiers(&j));
    assert_eq!(s.avec_cle("alice", A, &mut un).err(), Some("Echec".into()));
    // Changé dans la session, sans toucher la clé.
    let j = s.r.changer_mot_de_passe(&j, B, A, &mut s.m).ok().unwrap();
    assert!(s.fichiers(&j));
    let j = s.avec_cle("alice", A, &mut un).unwrap();
    assert!(s.fichiers(&j));
    // Imposé par un autre administrateur : la clé reste exigée, l'ancien mot de passe aussi.
    s.r.creer(&j, "chef", P, true, None, &mut s.m).unwrap();
    let a = s.r.connecter("chef", P, &mut s.m).ok().unwrap();
    let c = s.r.entrer(&a, Seconde::Aucune, &mut s.m).ok().unwrap();
    let c = s.r.choisir_mot_de_passe(&c, B, &mut s.m).ok().unwrap();
    s.r.creer_coffre(&c, true, false, Some(&Code::neuf(&mut s.m)), &mut s.m).unwrap();
    s.r.prendre_cles(&c).ok().unwrap();
    s.r.imposer_mot_de_passe(&c, B, "alice", P, &mut s.m).unwrap();
    let j = s.avec_cle("alice", P, &mut un).unwrap();
    let j = s.r.choisir_mot_de_passe(&j, B, &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::RouvrirCoffre));
    assert_eq!(s.r.rouvrir_coffre(&j, P, &mut s.m), Err(Refus::Echec));
    assert_eq!(s.r.rouvrir_coffre(&j, A, &mut s.m), Ok(true));
    assert!(s.fichiers(&j));
    // Clés libérées : l'administrateur entre peut-être, ses fichiers restent fermés.
    let a = s.r.confirmer(&c, B, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&c, &a, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert_eq!(s.r.liberer_cles(&c, &p, "chef", &mut s.m), Err(Refus::SansCle));
    s.r.liberer_cles(&c, &p, "alice", &mut s.m).unwrap();
    s.r.imposer_mot_de_passe(&c, B, "alice", P, &mut s.m).unwrap();
    s.relire();
    let a = s.r.connecter("alice", P, &mut s.m).ok().unwrap();
    assert!(!a.exige_cle());
    let j = s.r.entrer(&a, Seconde::Aucune, &mut s.m).ok().unwrap();
    let j = s.r.choisir_mot_de_passe(&j, A, &mut s.m).ok().unwrap();
    assert_eq!(s.r.rouvrir_coffre(&j, B, &mut s.m), Ok(false), "une seule preuve");
    assert_eq!(s.r.etape(&j), Ok(Etape::RouvrirCoffre));
    let code = s.code();
    assert_eq!(s.r.rouvrir_coffre(&j, &code, &mut s.m), Ok(true));
    assert_eq!(s.r.etape(&j), Ok(Etape::PoserCode));
    s.r.poser_code(&j, &Code::neuf(&mut s.m), &mut s.m).unwrap();
    assert!(s.fichiers(&j));
    let a = s.r.connecter("alice", A, &mut s.m).ok().unwrap();
    let j = s.r.entrer(&a, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert!(s.fichiers(&j), "coffre redevenu simple");
}

#[test]
fn coffre_abandonne_avec_ses_cles() {
    let mut s = scene();
    let mut un = Yubikey::neuve(1, 1);
    let j = s.j;
    s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
    s.r.creer(&j, "chef", P, true, None, &mut s.m).unwrap();
    let a = s.r.connecter("chef", P, &mut s.m).ok().unwrap();
    let c = s.r.entrer(&a, Seconde::Aucune, &mut s.m).ok().unwrap();
    let c = s.r.choisir_mot_de_passe(&c, B, &mut s.m).ok().unwrap();
    s.r.creer_coffre(&c, false, false, Some(&Code::neuf(&mut s.m)), &mut s.m).unwrap();
    s.r.prendre_cles(&c).ok().unwrap();
    s.r.imposer_mot_de_passe(&c, B, "alice", P, &mut s.m).unwrap();
    let j = s.avec_cle("alice", P, &mut un).unwrap();
    let j = s.r.choisir_mot_de_passe(&j, B, &mut s.m).ok().unwrap();
    s.r.creer_coffre(&j, true, true, Some(&Code::neuf(&mut s.m)), &mut s.m).unwrap();
    assert!(!s.fichiers(&j) && s.r.cles(&j, false).unwrap().is_empty());
    assert!(!s.r.connecter("alice", B, &mut s.m).ok().unwrap().exige_cle());
}

#[test]
fn verrou_exige_les_deux() {
    let mut s = scene();
    let (mut un, mut autre) = (Yubikey::neuve(1, 2), Yubikey::neuve(9, 2));
    let j = s.j;
    s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
    assert_eq!(s.r.reprendre(&j, A, &mut s.m).err(), Some(Refus::Interdit), "pas verrouillée");
    s.r.verrouiller(&j, true, &mut s.m).unwrap();
    assert_eq!(s.r.reprendre(&j, B, &mut s.m).err(), Some(Refus::Echec));
    let code = s.code();
    assert_eq!(s.r.reprendre(&j, &code, &mut s.m).err(), Some(Refus::Echec));
    let a = s.r.reprendre(&j, A, &mut s.m).ok().unwrap();
    assert_eq!(s.r.deverrouiller(&j, &a, Seconde::Aucune, true, &mut s.m), Err(Refus::Echec));
    assert_eq!(s.r.deverrouiller(&j, &a, Seconde::Code(&code), true, &mut s.m), Err(Refus::Interdit));
    assert_eq!(a.prouver(&mut autre, &mut s.m).err(), Some(Panne::Inconnue));
    assert!(s.r.cles(&j, false).is_err());
    let t = a.prouver(&mut un, &mut s.m).ok().unwrap();
    s.r.deverrouiller(&j, &a, Seconde::Cle(&t), true, &mut s.m).unwrap();
    assert_eq!(s.r.cles(&j, false).unwrap().len(), 1);
    // Une preuve déjà prise ne vaut plus après un changement de mot de passe.
    let a = s.r.connecter("alice", A, &mut s.m).ok().unwrap();
    let t = a.prouver(&mut un, &mut s.m).ok().unwrap();
    s.r.changer_mot_de_passe(&j, A, B, &mut s.m).ok().unwrap();
    assert_eq!(s.r.entrer(&a, Seconde::Cle(&t), &mut s.m).err(), Some(Refus::Interdit));
}

#[test]
fn cles_qui_mentent() {
    use Ruse::*;
    for protocole in [1, 2] {
        let mut s = scene();
        let mut un = Yubikey::neuve(1, protocole);
        let j = s.j;
        s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
        s.avec_cle("alice", A, &mut un).unwrap();
        let avant = un.clone();
        for (ruse, attendu) in [
            (CompteurFige, "Fausse"), (SignatureFausse, "Fausse"), (SansToucher, "Fausse"), (AutreDomaine, "Fausse"), (Rejeu, "Fausse"), (SecretFaux, "Echec"),
            (SecretNul, "Fausse"), (SansSecret, "Fausse"), (PointHorsCourbe, "Fausse"), (Bavarde, "Fausse"), (Tronquee, "Fausse"), (Vide, "Fausse"),
            (AutreIdentifiant, "Fausse"), (Erreur(0x2e), "Inconnue"), (Erreur(0x2d), "Annulee"), (Erreur(0x2f), "Partie"), (Erreur(0x7f), "Fausse"),
        ] {
            un.ruse = ruse;
            assert_eq!(s.avec_cle("alice", A, &mut un).err().as_deref(), Some(attendu), "{ruse:?}");
        }
        // Une copie de la clé, restée en arrière.
        un.ruse = Aucune;
        s.avec_cle("alice", A, &mut un).unwrap();
        let mut copie = avant;
        assert_eq!(s.avec_cle("alice", A, &mut copie).err(), Some("Fausse".into()));
        // Même graine, autre clé de signature : le secret seul ne suffit pas.
        let mut voleuse = Yubikey::neuve(4, protocole);
        (voleuse.inscrites, voleuse.compteur) = (un.inscrites.clone(), 1000);
        assert_eq!(s.avec_cle("alice", A, &mut voleuse).err(), Some("Fausse".into()));
    }
}

#[test]
fn inscriptions_refusees() {
    use Ruse::*;
    let mut s = scene();
    let a = s.r.confirmer(&s.j, A, &mut s.m).ok().unwrap();
    for ruse in [SignatureFausse, SansToucher, AutreDomaine, CompteurFige, SecretNul, SansSecret, Bavarde, Tronquee, Vide] {
        let mut k = Yubikey::neuve(1, 2);
        // Un compteur figé à un : la seconde preuve ne l'a pas fait avancer.
        (k.ruse, k.compteur) = (ruse, 1);
        assert_eq!(a.inscrire(&mut k, "alice", |_| (), &mut s.m).err(), Some(Panne::Fausse), "{ruse:?}");
    }
    let refuse = |f: &dyn Fn(&mut Yubikey), m: &mut Monde| {
        let mut k = Yubikey::neuve(1, 2);
        f(&mut k);
        a.inscrire(&mut k, "alice", |_| (), m).err()
    };
    let m = &mut s.m;
    assert_eq!(refuse(&|k| k.versions = vec![T("U2F_V2")], m), Some(Panne::Inadaptee));
    assert_eq!(refuse(&|k| k.extension = "autre", m), Some(Panne::Inadaptee));
    assert_eq!(refuse(&|k| k.options.push((T("alwaysUv"), Q(true))), m), Some(Panne::Fausse), "options hors d'ordre");
    assert_eq!(refuse(&|k| k.options = vec![(T("alwaysUv"), Q(true))], m), Some(Panne::Inadaptee));
    assert_eq!(refuse(&|k| k.options = vec![(T("clientPin"), Q(true))], m), Some(Panne::CodePin));
    assert_eq!(refuse(&|k| k.options = vec![(T("clientPin"), Q(true)), (T("makeCredUvNotRqd"), Q(true))], m), None);
    // Sans compteur du tout, une clé reste permise.
    let mut k = Yubikey::neuve(1, 2);
    k.ruse = CompteurFige;
    assert!(a.inscrire(&mut k, "alice", |_| (), &mut s.m).is_ok());
    assert!(k.demandes.iter().all(|d| d.len() <= 1024));
}

/// Tout octet changé dans une réponse est refusé ou sans effet, sans jamais paniquer.
#[test]
fn reponses_abimees() {
    struct Abimee(Yubikey, usize, u8);
    impl Canal for Abimee {
        fn echanger(&mut self, b: &[u8]) -> Result<Vec<u8>, Panne> {
            let mut r = self.0.echanger(b)?;
            let n = r.len();
            if self.1 < n {
                r[self.1] ^= self.2;
            }
            self.1 = self.1.wrapping_sub(n);
            Ok(r)
        }
    }
    let mut s = scene();
    let mut un = Yubikey::neuve(1, 2);
    let j = s.j;
    s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
    let a = s.r.connecter("alice", A, &mut s.m).ok().unwrap();
    for i in 0..500 {
        for masque in [1, 0x20, 0xff] {
            let _ = a.prouver(&mut Abimee(un.clone(), i, masque), &mut s.m);
            let _ = a.inscrire(&mut Abimee(Yubikey::neuve(5, 2), i, masque), "alice", |_| (), &mut s.m);
        }
    }
    // Une annonce de quatre milliards d'éléments, et des tables emboîtées sans fin.
    for b in [vec![0, 0xba, 0xff, 0xff, 0xff, 0xff], [vec![0], vec![0xa1; 4000]].concat(), [vec![0, 0xa1, 0x18, 0x20], vec![0x81; 4000]].concat()] {
        struct Fixe(Vec<u8>);
        impl Canal for Fixe {
            fn echanger(&mut self, _: &[u8]) -> Result<Vec<u8>, Panne> {
                Ok(self.0.clone())
            }
        }
        assert_eq!(a.prouver(&mut Fixe(b), &mut s.m).err(), Some(Panne::Fausse));
    }
}

#[test]
fn registre_modifie_n_ouvre_pas_les_fichiers() {
    let mut s = scene();
    let mut un = Yubikey::neuve(1, 2);
    let j = s.j;
    s.ajouter(&j, A, None, &mut un, "bureau").unwrap();
    // Rien de ce que la clé a rendu, ni la part gardée, n'est lisible sur le support.
    let b = s.cle.0.borrow().clone();
    let code = s.code();
    for secret in [&s.fichiers[..], &un.graine, &code, &h(&[&un.graine, b"aleatoire", &un.inscrites[0]])] {
        assert!(!b.windows(secret.len().min(32)).any(|w| w == &secret[..secret.len().min(32)]));
    }
}

#[test]
fn methode_exigee_par_un_administrateur() {
    let mut s = scene();
    let j = s.j;
    let mut une = Yubikey::neuve(1, 2);
    s.r.creer(&j, "bob", P, false, Some(Methode::Yubikey), &mut s.m).unwrap();
    // Première connexion : son mot de passe, son coffre, puis la clé. Rien d'autre n'est permis.
    let k = s.r.connecter("bob", P, &mut s.m).ok().unwrap();
    let b = s.r.entrer(&k, Seconde::Aucune, &mut s.m).ok().unwrap();
    let b = s.r.choisir_mot_de_passe(&b, B, &mut s.m).ok().unwrap();
    assert_eq!(s.r.inscription_due(&b), Ok(true));
    s.r.creer_coffre(&b, true, false, None, &mut s.m).unwrap();
    assert_eq!((s.r.etape(&b), s.r.prendre_cles(&b).err()), (Ok(Etape::InscrireMethode(Methode::Yubikey)), Some(Refus::Interdit)));
    assert_eq!(s.r.poser_code(&b, &Code::neuf(&mut s.m), &mut s.m), Err(Refus::Interdit));
    // Abandonnée ici, la connexion suivante y revient : le mot de passe seul n'entre pas.
    let k = s.r.connecter("bob", B, &mut s.m).ok().unwrap();
    let b = s.r.entrer(&k, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&b), Ok(Etape::InscrireMethode(Methode::Yubikey)));
    let (a, p) = s.r.inscription_exigee(&b).ok().unwrap();
    let n = a.inscrire(&mut une, "bob", |_| (), &mut s.m).ok().unwrap();
    s.r.ajouter_cle(&b, &a, &p, "yubikey", n, None, &mut s.m).unwrap();
    assert_eq!(s.r.etape(&b), Ok(Etape::PoserCode));
    s.r.poser_code(&b, &Code::neuf(&mut s.m), &mut s.m).unwrap();
    let siens = s.r.prendre_cles(&b).ok().unwrap().0.fichiers.to_vec();
    let b = s.avec_cle("bob", B, &mut une).unwrap();
    assert!(s.r.prendre_cles(&b).ok().unwrap().0.fichiers[..] == siens);
    // La dernière clé ne se retire pas, et seul un administrateur lève l'exigence.
    assert_eq!(s.r.retrait_possible(&b, "yubikey", false), Err(Refus::Exigee));
    let a = s.r.confirmer(&b, B, &mut s.m).ok().unwrap();
    let t = a.prouver(&mut une, &mut s.m).ok().unwrap();
    let p = s.r.renouveler(&b, &a, Seconde::Cle(&t), &mut s.m).ok().unwrap();
    let neuf = Code::neuf(&mut s.m);
    assert_eq!(s.r.retirer_cle(&b, &a, &p, "yubikey", Some(&neuf), &mut s.m), Err(Refus::Exigee));
    assert_eq!(s.r.lever_exigence(&b, &p, "bob", &mut s.m), Err(Refus::Interdit));
    assert_eq!(s.r.exiger(&b, "alice", Methode::Yubikey, &mut s.m), Err(Refus::Interdit));
    let a2 = s.r.confirmer(&j, A, &mut s.m).ok().unwrap();
    let p2 = s.r.renouveler(&j, &a2, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert_eq!(s.r.lever_exigence(&j, &p, "bob", &mut s.m), Err(Refus::Interdit), "preuve d'un autre");
    s.r.lever_exigence(&j, &p2, "bob", &mut s.m).unwrap();
    s.r.retirer_cle(&b, &a, &p, "yubikey", Some(&neuf), &mut s.m).unwrap();

    // Exigée après coup d'un compte à simple mot de passe : sa session continue, la suivante l'inscrit.
    let vieux = s.code();
    s.r.exiger(&j, "alice", Methode::Yubikey, &mut s.m).unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::Prete));
    s.relire();
    let k = s.r.connecter("alice", A, &mut s.m).ok().unwrap();
    let j = s.r.entrer(&k, Seconde::Aucune, &mut s.m).ok().unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::InscrireMethode(Methode::Yubikey)));
    assert!(s.r.qui(&j).is_err() && s.r.etat(&j).is_err(), "aucun pouvoir avant l'inscription");
    let (a, p) = s.r.inscription_exigee(&j).ok().unwrap();
    let mut autre = Yubikey::neuve(4, 1);
    let n = a.inscrire(&mut autre, "alice", |_| (), &mut s.m).ok().unwrap();
    s.r.ajouter_cle(&j, &a, &p, "yubikey", n, None, &mut s.m).unwrap();
    // L'ancien code est mort avec les anciennes enveloppes, même interrompu ici.
    let j = s.avec_cle("alice", A, &mut autre).unwrap();
    assert_eq!(s.r.etape(&j), Ok(Etape::PoserCode));
    assert_eq!(s.avec_code(A, &vieux).err(), Some(Refus::Echec));
    s.code = Code::neuf(&mut s.m);
    let code = Code::lire(s.code.texte().as_bytes()).unwrap();
    s.r.poser_code(&j, &code, &mut s.m).unwrap();
    assert!(s.fichiers(&j), "les fichiers d'avant s'ouvrent encore");
}
