// SPDX-License-Identifier: MIT
//! Carte à puce PIV (NIST SP 800-73-4) d'une clé de sécurité : inscription, puis preuve par
//! son code PIN.
//!
//! La carte sait multiplier un point de la courbe P-256 par une clé privée qui n'en sort
//! jamais. Un point neuf prouve qu'elle est là maintenant. Un autre point, gardé par le
//! registre depuis l'inscription, lui fait rendre toujours le même secret : il ouvre une
//! part du coffre, comme celui d'une clé FIDO2.
//!
//! Contrairement à FIDO2, le code PIN et ce secret passent en clair sur le câble USB.
use crate::{
    Id, Sources,
    coffre::{Cle, deriver, maitre_neuf},
    fido::{Canal, CleNeuve, Essai, Inscrite, Panne, Touche, point},
};
use aes::{Aes192, cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray}};
use alloc::vec::Vec;
use des::TdesEde3;
use p256::{PublicKey, SecretKey, ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const APPLICATION: &[u8] = &[0xa0, 0, 0, 3, 8];
const VERIFIER: u8 = 0x20;
const CHANGER: u8 = 0x24;
const FABRIQUER: u8 = 0x47;
const CALCULER: u8 = 0x87;
const SELECT: u8 = 0xa4;
const SUITE: u8 = 0xc0;
/// Propre aux YubiKey depuis la 5.3 : ce qu'elles savent d'un code ou d'une clé.
const DECRIRE: u8 = 0xf7;

const CODE_PIN: u8 = 0x80;
const CODE_PUK: u8 = 0x81;
/// Clé d'administration, qui permet d'en fabriquer une autre.
const ADMINISTRATION: u8 = 0x9b;
/// « Key Management », l'emplacement prévu pour ouvrir ce qui est chiffré.
const EMPLACEMENT: u8 = 0x9d;
const P256: u8 = 0x11;
const USINE_PIN: &[u8; 8] = b"123456\xff\xff";
const USINE_PUK: &[u8; 8] = b"12345678";
const USINE_ADMINISTRATION: [u8; 24] = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];
/// Plus longue réponse utile, en plusieurs morceaux.
const REPONSE_MAX: usize = 1024;

const BON: u16 = 0x9000;
const NON_PERMIS: u16 = 0x6982;
const BLOQUE: u16 = 0x6983;
const ABSENT: u16 = 0x6a88;

/// Valeur de `genre` dans une suite d'objets BER-TLV.
fn objet(mut b: &[u8], genre: u16) -> Option<&[u8]> {
    while let Some((&g, suite)) = b.split_first() {
        let (g, suite) = if g & 0x1f == 0x1f { (u16::from(g) << 8 | u16::from(*suite.first()?), &suite[1..]) } else { (g.into(), suite) };
        let (&n, suite) = suite.split_first()?;
        let (n, suite) = match n {
            0..=0x7f => (usize::from(n), suite),
            0x81 => (usize::from(*suite.first()?), &suite[1..]),
            0x82 => (usize::from(u16::from_be_bytes([*suite.first()?, *suite.get(1)?])), &suite[2..]),
            _ => return None,
        };
        let (v, suite) = suite.split_at_checked(n)?;
        if g == genre {
            return Some(v);
        }
        b = suite;
    }
    None
}
fn poser(v: &mut Vec<u8>, genre: u8, b: &[u8]) {
    v.extend([genre, b.len() as u8]);
    v.extend(b);
}

/// Code PIN de 6 à 8 signes, complété comme la norme le veut. Des chiffres tapés sans Maj
/// sur un clavier AZERTY sont compris.
fn code_pin(saisie: &[u8]) -> Option<Zeroizing<[u8; 8]>> {
    const RANGEE: &str = "à&é\"'(-è_ç";
    let mut code = Zeroizing::new([0xff; 8]);
    let texte = core::str::from_utf8(saisie).ok()?;
    if !(6..=8).contains(&texte.chars().count()) {
        return None;
    }
    let en_chiffres = texte.chars().all(|c| c.is_ascii_digit() || RANGEE.contains(c));
    for (o, c) in code.iter_mut().zip(texte.chars()) {
        *o = match RANGEE.chars().position(|r| r == c) {
            Some(n) if en_chiffres => b'0' + n as u8,
            _ => u8::try_from(c).ok().filter(u8::is_ascii_graphic)?,
        };
    }
    Some(code)
}

/// Carte ouverte. Son code PIN ne vaut plus rien une fois cette valeur rendue.
pub struct Carte<'c, C: Canal> {
    canal: &'c mut C,
    pin: Option<Zeroizing<[u8; 8]>>,
    essais: Option<u8>,
    usine: bool,
}
impl<C: Canal> Drop for Carte<'_, C> {
    fn drop(&mut self) {
        if self.pin.is_some() {
            // Choisir une application ferme ce que le code avait ouvert. Clé partie : rien à fermer.
            let _ = self.choisir();
        }
    }
}
impl<'c, C: Canal> Carte<'c, C> {
    pub fn ouvrir(canal: &'c mut C) -> Essai<Self> {
        let mut c = Self { canal, pin: None, essais: None, usine: false };
        if c.choisir()? != BON {
            return Err(Panne::Inadaptee);
        }
        match c.commander(DECRIRE, 0, CODE_PIN, &[])? {
            (BON, b) => {
                c.usine = objet(&b, 5).is_some_and(|v| v != [0]);
                c.essais = objet(&b, 6).and_then(|v| v.get(1)).copied();
            }
            // Question de la norme, qui n'use pas d'essai.
            _ => c.essais = match c.commander(VERIFIER, 0, CODE_PIN, &[])?.0 {
                BLOQUE => Some(0),
                e if e & 0xfff0 == 0x63c0 => Some(e as u8 & 15),
                _ => None,
            },
        }
        if c.essais == Some(0) { Err(Panne::CodeBloque) } else { Ok(c) }
    }
    pub fn canal(&mut self) -> &mut C {
        self.canal
    }
    /// Essais restants, si la carte le dit. Elle se bloque après le dernier.
    pub fn essais(&self) -> Option<u8> {
        self.essais
    }
    /// Son code est encore celui de l'usine, que tout le monde connaît.
    pub fn code_d_usine(&self) -> bool {
        self.usine
    }

    fn choisir(&mut self) -> Essai<u16> {
        Ok(self.commander(SELECT, 4, 0, APPLICATION)?.0)
    }
    /// Commande courte. Rend l'état et la réponse entière.
    fn commander(&mut self, ins: u8, p1: u8, p2: u8, donnees: &[u8]) -> Essai<(u16, Zeroizing<Vec<u8>>)> {
        let mut c = Zeroizing::new(Vec::with_capacity(5 + donnees.len() + 1));
        c.extend([0, ins, p1, p2]);
        if !donnees.is_empty() {
            c.push(u8::try_from(donnees.len()).map_err(|_| Panne::Inadaptee)?);
            c.extend(donnees);
        }
        // Une réponse de toute longueur. Un code n'en attend aucune.
        if !matches!(ins, VERIFIER | CHANGER) {
            c.push(0);
        }
        // Réservé d'avance : un secret déplacé laisserait une copie.
        let mut tout = Zeroizing::new(Vec::with_capacity(REPONSE_MAX));
        loop {
            let r = Zeroizing::new(self.canal.echanger(&c)?);
            let (b, etat) = r.split_last_chunk::<2>().ok_or(Panne::Fausse)?;
            if tout.len() + b.len() > REPONSE_MAX {
                return Err(Panne::Fausse);
            }
            tout.extend_from_slice(b);
            match etat {
                [0x61, _] if b.is_empty() && !tout.is_empty() => return Err(Panne::Fausse),
                [0x61, reste] => {
                    c.clear();
                    c.extend([0, SUITE, 0, 0, *reste]);
                }
                _ => return Ok((u16::from_be_bytes(*etat), tout)),
            }
        }
    }

    /// Donne le code PIN. `CodeFaux` porte les essais restants.
    pub fn donner_code(&mut self, saisie: &[u8]) -> Essai<()> {
        // Un code impossible n'use pas d'essai.
        let pin = code_pin(saisie).ok_or(Panne::CodeFaux(self.essais))?;
        let etat = self.commander(VERIFIER, 0, CODE_PIN, &*pin)?.0;
        self.juger_code(etat)?;
        self.pin = Some(pin);
        Ok(())
    }
    fn juger_code(&mut self, etat: u16) -> Essai<()> {
        self.essais = match etat {
            BON => return Ok(()),
            BLOQUE | 0x63c0 => return Err(Panne::CodeBloque),
            e if e & 0xfff0 == 0x63c0 => Some(e as u8 & 15),
            _ => return Err(Panne::Fausse),
        };
        Err(Panne::CodeFaux(self.essais))
    }
    /// Remplace le code d'usine. Le code de déblocage, s'il est aussi celui de l'usine,
    /// devient le même : qui prend la clé ne peut pas s'en servir pour choisir un autre PIN.
    pub fn remplacer_code_d_usine(&mut self, saisie: &[u8]) -> Essai<()> {
        let pin = code_pin(saisie).filter(|p| **p != *USINE_PIN && **p != *USINE_PUK).ok_or(Panne::CodeFaux(self.essais))?;
        let deux = |ancien: &[u8; 8]| Zeroizing::new([*ancien, *pin].concat());
        let (etat, b) = self.commander(DECRIRE, 0, CODE_PUK, &[])?;
        if etat != BON || objet(&b, 5).is_none_or(|v| v != [0]) {
            let etat = self.commander(CHANGER, 0, CODE_PUK, &deux(USINE_PUK))?.0;
            if etat != BON {
                return Err(Panne::Administree);
            }
        }
        let etat = self.commander(CHANGER, 0, CODE_PIN, &deux(USINE_PIN))?.0;
        self.juger_code(etat)?;
        self.usine = false;
        let etat = self.commander(VERIFIER, 0, CODE_PIN, &*pin)?.0;
        self.juger_code(etat)?;
        self.pin = Some(pin);
        Ok(())
    }

    /// Abscisse de ce point multiplié par la clé privée de la carte.
    fn multiplier(&mut self, p: &PublicKey) -> Essai<Cle> {
        let mut dedans = Vec::from([0x82, 0]);
        poser(&mut dedans, 0x85, p.to_encoded_point(false).as_bytes());
        let mut c = Vec::new();
        poser(&mut c, 0x7c, &dedans);
        let mut r = self.commander(CALCULER, P256, EMPLACEMENT, &c)?;
        // Une clé peut exiger son code à chaque usage.
        if r.0 == NON_PERMIS && let Some(pin) = self.pin.clone() {
            let etat = self.commander(VERIFIER, 0, CODE_PIN, &*pin)?.0;
            self.juger_code(etat)?;
            r = self.commander(CALCULER, P256, EMPLACEMENT, &c)?;
        }
        match r.0 {
            BON => {}
            // Pas touchée à temps.
            NON_PERMIS => return Err(Panne::Partie),
            _ => return Err(Panne::Inadaptee),
        }
        let x = objet(&r.1, 0x7c).and_then(|b| objet(b, 0x82)).filter(|x| x.len() == 32).ok_or(Panne::Fausse)?;
        let mut s = Zeroizing::new([0; 32]);
        s.copy_from_slice(x);
        Ok(s)
    }
    /// Prouve à la carte, et lui fait prouver, la clé d'administration d'usine.
    fn administrer(&mut self) -> Essai<()> {
        let (etat, b) = self.commander(DECRIRE, 0, ADMINISTRATION, &[])?;
        if etat != BON || objet(&b, 5).is_none_or(|v| v == [0]) {
            return Err(Panne::Administree);
        }
        let genre = objet(&b, 1).and_then(|v| v.first()).copied().unwrap_or(3);
        match genre {
            3 => self.administrer_par::<TdesEde3>(genre),
            10 => self.administrer_par::<Aes192>(genre),
            _ => Err(Panne::Administree),
        }
    }
    fn administrer_par<A: KeyInit + BlockEncrypt + BlockDecrypt>(&mut self, genre: u8) -> Essai<()> {
        let a = A::new_from_slice(&USINE_ADMINISTRATION).map_err(|_| Panne::Administree)?;
        let n = A::block_size();
        let echange = |b: &[u8], g| objet(b, 0x7c).and_then(|b| objet(b, g)).filter(|v| v.len() == n).map(|v| GenericArray::clone_from_slice(v)).ok_or(Panne::Fausse);
        let (etat, b) = self.commander(CALCULER, genre, ADMINISTRATION, &[0x7c, 2, 0x80, 0])?;
        if etat != BON {
            return Err(Panne::Administree);
        }
        let mut temoin = echange(&b, 0x80)?;
        a.decrypt_block(&mut temoin);
        // Un défi quelconque suffit : une carte qui triche n'a rien à y gagner.
        let mut defi = temoin.clone();
        defi.iter_mut().for_each(|o| *o ^= 0x5a);
        let (mut dedans, mut c) = (Vec::new(), Vec::new());
        poser(&mut dedans, 0x80, &temoin);
        poser(&mut dedans, 0x81, &defi);
        poser(&mut c, 0x7c, &dedans);
        let (etat, b) = self.commander(CALCULER, genre, ADMINISTRATION, &c)?;
        a.encrypt_block(&mut defi);
        if etat != BON || !bool::from(echange(&b, 0x82)?.ct_eq(&defi)) {
            return Err(Panne::Administree);
        }
        Ok(())
    }
    /// Clé publique de l'emplacement. Vide, une clé y est fabriquée : un code et un toucher
    /// pour s'en servir. Une clé qui s'y trouve déjà n'est jamais remplacée.
    fn publique(&mut self) -> Essai<PublicKey> {
        let (etat, b) = self.commander(DECRIRE, 0, EMPLACEMENT, &[])?;
        let lue = match etat {
            BON => {
                // Une clé qui se passe du code PIN ne prouverait que sa présence.
                let code = objet(&b, 2).and_then(|v| v.first()).is_some_and(|c| *c != 1);
                if objet(&b, 1) != Some(&[P256]) || !code {
                    return Err(Panne::Inadaptee);
                }
                objet(&b, 4).and_then(|b| objet(b, 0x86)).map(<[u8]>::to_vec)
            }
            ABSENT => {
                self.administrer()?;
                let (etat, b) = self.commander(FABRIQUER, 0, EMPLACEMENT, &[0xac, 9, 0x80, 1, P256, 0xaa, 1, 2, 0xab, 1, 3])?;
                if etat != BON {
                    return Err(Panne::Inadaptee);
                }
                objet(&b, 0x7f49).and_then(|b| objet(b, 0x86)).map(<[u8]>::to_vec)
            }
            // Autre marque : elle ne décrit pas ses clés, mais multiplier le générateur rend
            // l'abscisse de la clé publique. Le signe de l'ordonnée ne change aucun calcul.
            _ => {
                let mut p = Vec::from([2]);
                p.extend(&*self.multiplier(&PublicKey::from_affine(p256::AffinePoint::GENERATOR).map_err(|_| Panne::Fausse)?)?);
                Some(p)
            }
        };
        PublicKey::from_sec1_bytes(&lue.ok_or(Panne::Fausse)?).map_err(|_| Panne::Fausse)
    }
}

fn nombre_neuf(src: &mut impl Sources) -> SecretKey {
    loop {
        // Hors de l'intervalle : une chance sur 2^32.
        if let Ok(s) = SecretKey::from_slice(&*maitre_neuf(src)) {
            return s;
        }
    }
}
fn commun(prive: &SecretKey, publique: &PublicKey) -> Cle {
    let s = diffie_hellman(prive.to_nonzero_scalar(), publique.as_affine());
    let mut c = Zeroizing::new([0; 32]);
    c.copy_from_slice(s.raw_secret_bytes());
    c
}
fn coordonnees(p: &PublicKey) -> [u8; 64] {
    p.to_encoded_point(false).as_bytes()[1..].try_into().expect("point non réduit")
}
fn secret(abscisse: &Cle, compte: Id) -> Cle {
    deriver(&**abscisse, &compte, b"carte a puce")
}

/// Carte de ce compte, son code déjà donné.
pub(crate) fn prouver(carte: &mut Carte<'_, impl Canal>, compte: Id, cles: &[Inscrite], src: &mut impl Sources) -> Essai<Touche> {
    // Un point jamais vu : une réponse d'hier ne vaut rien.
    let neuf = nombre_neuf(src);
    let rendu = carte.multiplier(&neuf.public_key())?;
    let cle = cles.iter().find(|k| point(&k.publique).is_some_and(|q| commun(&neuf, &q)[..].ct_eq(&rendu[..]).into())).ok_or(Panne::Inconnue)?;
    let garde = cle.identifiant[..].try_into().ok().and_then(point).ok_or(Panne::Fausse)?;
    let abscisse = carte.multiplier(&garde)?;
    Ok(Touche { compte, identifiant: cle.identifiant.clone(), compteur: 0, secret: secret(&abscisse, compte) })
}
/// Carte neuve pour ce compte, son code déjà donné. Elle prouve aussitôt qu'elle saura le
/// rouvrir.
pub(crate) fn inscrire(carte: &mut Carte<'_, impl Canal>, compte: Id, cles: &[Inscrite], src: &mut impl Sources) -> Essai<CleNeuve> {
    let q = carte.publique()?;
    let publique = coordonnees(&q);
    if cles.iter().any(|k| k.publique[..32] == publique[..32]) {
        return Err(Panne::DejaInscrite);
    }
    let garde = nombre_neuf(src);
    let attendu = commun(&garde, &q);
    let rendu = carte.multiplier(&garde.public_key())?;
    if !bool::from(attendu[..].ct_eq(&rendu[..])) {
        return Err(Panne::Fausse);
    }
    let inscrite = Inscrite { carte: true, identifiant: coordonnees(&garde.public_key()).into(), publique, compteur: 0 };
    Ok(CleNeuve { inscrite, secret: secret(&rendu, compte) })
}
