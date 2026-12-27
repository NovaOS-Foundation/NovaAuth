// SPDX-License-Identifier: MIT
//! Clés de sécurité FIDO2 (CTAP 2.1) : inscription, puis preuve de présence.
//!
//! Une preuve réunit deux choses. La clé signe un défi neuf, ce que le registre vérifie avec
//! la clé publique gardée à l'inscription. Elle rend aussi, chiffré pour ce module seul, un
//! secret qui ne sort d'elle qu'après un toucher (extension hmac-secret) : il ouvre une part
//! du coffre. Sans lui, un registre modifié n'ouvre aucun fichier.
//!
//! Tout ce que rend une clé est vérifié ici. Le pilote et le noyau ne font que le transporter.
use crate::{
    Id, Sources,
    cbor::{Ecrit, Lu, Nom},
    coffre::{Cle, deriver, maitre_neuf},
};
use aes::{Aes256, cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding}};
use alloc::vec::Vec;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::{
    EncodedPoint, PublicKey, SecretKey,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Domaine auquel les clés lient leurs identifiants.
const DOMAINE: &str = "novaos";
/// Clés par compte.
pub const CLES_MAX: usize = 4;
/// Identifiant rendu par la clé. Quatre tiennent avec le reste dans les 1024 octets que
/// toute clé accepte.
pub(crate) const IDENTIFIANT_MAX: usize = 128;
/// Plus long message admis par une clé qui n'en dit rien (CTAP 2.1 §6.4).
const MESSAGE_MIN: usize = 1024;

const INSCRIRE: u8 = 1;
const PROUVER: u8 = 2;
const DECRIRE: u8 = 4;
const CODE: u8 = 6;

/// Pourquoi une clé n'a rien prouvé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Panne {
    /// Abandon de l'utilisateur.
    Annulee,
    /// Clé retirée, muette, ou pas touchée à temps.
    Partie,
    /// Sans FIDO2, sans hmac-secret, ou qui exige son propre code à chaque usage.
    Inadaptee,
    /// Elle exige son code PIN pour une inscription FIDO2.
    CodePin,
    /// Code PIN de carte à puce refusé, et ses essais restants si elle les dit.
    CodeFaux(Option<u8>),
    /// Trop d'essais : son code de déblocage est à donner sur un autre système.
    CodeBloque,
    /// Carte à puce sans clé utilisable, et dont l'administration n'est plus celle d'usine.
    Administree,
    DejaInscrite,
    /// Elle ne reconnaît aucun des identifiants du compte.
    Inconnue,
    /// Réponse mal formée, mal signée ou rejouée.
    Fausse,
}
pub(crate) type Essai<T> = Result<T, Panne>;

/// Porte une commande CTAP2 à la clé et rend sa réponse entière.
pub trait Canal {
    fn echanger(&mut self, commande: &[u8]) -> Essai<Vec<u8>>;
}

/// Clé inscrite, telle que le registre la garde. Rien de secret, sauf sous enveloppe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Inscrite {
    /// Carte à puce PIV. `identifiant` est alors le point qui lui fait rendre son secret.
    pub carte: bool,
    pub identifiant: Vec<u8>,
    /// Coordonnées x puis y.
    pub publique: [u8; 64],
    pub compteur: u32,
}
/// Clé neuve et son secret, prêts à être ajoutés à un compte.
pub struct CleNeuve {
    pub(crate) inscrite: Inscrite,
    pub(crate) secret: Cle,
}
/// Présence prouvée d'une clé du compte. Seul ce module en fabrique.
pub struct Touche {
    pub(crate) compte: Id,
    pub(crate) identifiant: Vec<u8>,
    pub(crate) compteur: u32,
    pub(crate) secret: Cle,
}

pub(crate) fn point(publique: &[u8; 64]) -> Option<PublicKey> {
    let p = EncodedPoint::from_affine_coordinates(publique[..32].into(), publique[32..].into(), false);
    // Refuse un point hors de la courbe.
    PublicKey::from_encoded_point(&p).into()
}
pub(crate) fn publique_valide(publique: &[u8; 64]) -> bool {
    point(publique).is_some()
}
/// Clé COSE sur P-256. `alg` : -7 pour signer, -25 pour l'accord de clé.
fn lire_cose(l: &mut Lu, alg: i32) -> Option<[u8; 64]> {
    let (mut vus, mut b) = (0, [0; 64]);
    l.table(|nom, l| {
        let Nom::N(n) = nom else { return None };
        match n {
            1 => (l.entier()? == 2).then_some(())?,
            3 => (l.entier()? == alg).then_some(())?,
            -1 => (l.entier()? == 1).then_some(())?,
            -2 => b[..32].copy_from_slice(l.octets().filter(|x| x.len() == 32)?),
            -3 => b[32..].copy_from_slice(l.octets().filter(|y| y.len() == 32)?),
            _ => return None,
        }
        vus += 1;
        Some(())
    })?;
    (vus == 5 && publique_valide(&b)).then_some(b)
}

type Mac256 = Hmac<Sha256>;
fn authentifier(cle: &[u8], b: &[u8]) -> [u8; 32] {
    Mac256::new_from_slice(cle).expect("toute longueur").chain_update(b).finalize().into_bytes().into()
}

/// Ce que la clé dit d'elle-même. Une clé qui ment n'obtient rien de plus.
struct Portrait {
    /// Protocole de l'accord de clé (CTAP 2.1 §6.5) : 2 de préférence, 1 sinon.
    protocole: u8,
    code_exige: bool,
    message_max: usize,
}
fn reponse(b: &[u8]) -> Essai<Lu<'_>> {
    // CTAP 2.1 §8.2.
    match b.split_first().ok_or(Panne::Fausse)? {
        (0, reste) => Ok(Lu(reste)),
        (0x19, _) => Err(Panne::DejaInscrite),
        (0x2e | 0x22, _) => Err(Panne::Inconnue),
        (0x2d, _) => Err(Panne::Annulee),
        // Délai passé sans toucher, ou refus à la clé.
        (0x05 | 0x27 | 0x2f | 0x3a, _) => Err(Panne::Partie),
        // Son code est exigé.
        (0x33 | 0x35 | 0x36 | 0x3f, _) => Err(Panne::CodePin),
        (0x01 | 0x2b | 0x26 | 0x14 | 0x39, _) => Err(Panne::Inadaptee),
        _ => Err(Panne::Fausse),
    }
}
/// Une réponse entière : rien ne doit suivre.
fn lire<'a, T>(l: Lu<'a>, f: impl FnOnce(&mut Lu<'a>) -> Option<T>) -> Essai<T> {
    let mut l = l;
    f(&mut l).filter(|_| l.0.is_empty()).ok_or(Panne::Fausse)
}
fn decrire(canal: &mut impl Canal) -> Essai<Portrait> {
    let b = canal.echanger(&[DECRIRE])?;
    let (mut fido2, mut hmac, mut toujours, mut code, mut libre) = (false, false, false, false, false);
    let (mut deux, mut un, mut listes, mut message_max) = (false, false, false, MESSAGE_MIN);
    lire(reponse(&b)?, |l| l.table(|nom, l| {
        match nom {
            Nom::N(1) => for _ in 0..l.tableau()? {
                fido2 |= l.texte()?.starts_with("FIDO_2_");
            },
            Nom::N(2) => for _ in 0..l.tableau()? {
                hmac |= l.texte()? == "hmac-secret";
            },
            Nom::N(4) => l.table(|nom, l| {
                let v = l.booleen()?;
                match nom {
                    Nom::T("alwaysUv") => toujours = v,
                    Nom::T("clientPin") => code = v,
                    Nom::T("makeCredUvNotRqd") => libre = v,
                    _ => {}
                }
                Some(())
            })?,
            Nom::N(5) => message_max = usize::try_from(l.entier()?).ok()?,
            Nom::N(6) => {
                listes = true;
                for _ in 0..l.tableau()? {
                    match l.entier()? {
                        1 => un = true,
                        2 => deux = true,
                        _ => {}
                    }
                }
            }
            _ => l.sauter()?,
        }
        Some(())
    }))?;
    // Sans liste, le premier protocole est le seul (CTAP 2.0).
    let protocole = if deux { 2 } else if un || !listes { 1 } else { return Err(Panne::Inadaptee) };
    if !fido2 || !hmac || toujours {
        return Err(Panne::Inadaptee);
    }
    Ok(Portrait { protocole, code_exige: code && !libre, message_max: message_max.max(MESSAGE_MIN) })
}

/// Accord de clé propre à une seule preuve : le secret voyage chiffré, même devant un pilote
/// USB pris en main.
struct Accord {
    protocole: u8,
    /// Clé publique de ce côté, à joindre à la demande.
    ici: [u8; 64],
    hmac: Cle,
    aes: Cle,
}
impl Accord {
    fn conclure(canal: &mut impl Canal, protocole: u8, src: &mut impl Sources) -> Essai<Self> {
        let mut c = Ecrit(Vec::from([CODE]));
        c.table(2).entier(1).entier(protocole.into()).entier(2).entier(2);
        let b = canal.echanger(&c.0)?;
        let mut la = None;
        lire(reponse(&b)?, |l| l.table(|nom, l| {
            match nom {
                Nom::N(1) => la = Some(lire_cose(l, -25)?),
                _ => l.sauter()?,
            }
            Some(())
        }))?;
        let la = la.and_then(|b| point(&b)).ok_or(Panne::Fausse)?;
        // Un tirage hors de l'intervalle est refait ; sa chance est de 2^-32.
        let moi = loop {
            if let Ok(k) = SecretKey::from_slice(&*maitre_neuf(src)) {
                break k;
            }
        };
        let z = p256::ecdh::diffie_hellman(moi.to_nonzero_scalar(), la.as_affine());
        let p = moi.public_key().to_encoded_point(false);
        let ici = p.as_bytes()[1..].try_into().expect("deux coordonnées");
        let (mut hmac, mut aes) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
        if protocole == 1 {
            hmac.copy_from_slice(&Sha256::digest(z.raw_secret_bytes()));
            *aes = *hmac;
        } else {
            let h = Hkdf::<Sha256>::new(Some(&[0; 32]), z.raw_secret_bytes());
            h.expand(b"CTAP2 HMAC key", &mut *hmac).expect("32 octets");
            h.expand(b"CTAP2 AES key", &mut *aes).expect("32 octets");
        }
        Ok(Self { protocole, ici, hmac, aes })
    }
    /// Sel chiffré, puis son authentification.
    fn chiffrer(&self, sel: &[u8; 32], src: &mut impl Sources) -> (Vec<u8>, Vec<u8>) {
        let iv = if self.protocole == 1 { [0; 16] } else { src.alea() };
        let mut b = *sel;
        cbc::Encryptor::<Aes256>::new((&*self.aes).into(), (&iv).into()).encrypt_padded_mut::<NoPadding>(&mut b, 32).expect("deux blocs");
        let mut v = Vec::new();
        if self.protocole != 1 {
            v.extend(iv);
        }
        v.extend(b);
        let marque = authentifier(&*self.hmac, &v);
        (v, marque[..if self.protocole == 1 { 16 } else { 32 }].to_vec())
    }
    fn dechiffrer(&self, b: &[u8]) -> Option<Cle> {
        let (iv, b) = if self.protocole == 1 { (&[0; 16][..], b) } else { b.split_at_checked(16)? };
        let mut s: Cle = Zeroizing::new(b.try_into().ok()?);
        cbc::Decryptor::<Aes256>::new_from_slices(&*self.aes, iv).ok()?.decrypt_padded_mut::<NoPadding>(&mut *s).ok()?;
        Some(s)
    }
}

/// Entête d'une réponse (WebAuthn §6.1) : domaine, toucher et compteur. Rend la suite.
fn entete<'a>(b: &'a [u8], attestee: bool) -> Option<(u32, Lu<'a>)> {
    let (tete, suite) = b.split_first_chunk::<37>()?;
    let drapeaux = tete[32];
    let juste = tete[..32] == Sha256::digest(DOMAINE)[..]
        // Touchée ; identifiant présent selon le cas ; extensions présentes.
        && drapeaux & 1 != 0 && (drapeaux & 0x40 != 0) == attestee && drapeaux & 0x80 != 0;
    juste.then_some((u32::from_be_bytes(tete[33..].try_into().ok()?), Lu(suite)))
}
fn descripteurs<'a>(c: &mut Ecrit, cles: impl ExactSizeIterator<Item = &'a Inscrite>) {
    c.tableau(cles.len());
    for k in cles {
        c.table(2).texte("id").octets(&k.identifiant).texte("type").texte("public-key");
    }
}
/// Le sel n'est pas secret : la clé le mêle à une valeur qu'elle seule connaît, propre à
/// cette inscription.
fn sel(domaine: Id, compte: Id) -> [u8; 32] {
    *deriver(&domaine, &compte, b"sel des cles de securite")
}
fn defi(domaine: Id, compte: Id, src: &mut impl Sources) -> [u8; 32] {
    Sha256::new().chain_update(b"NovaAuth/defi/1").chain_update(domaine).chain_update(compte)
        .chain_update(src.alea()).chain_update(src.alea()).finalize().into()
}

/// Compte pour lequel une clé doit répondre.
pub(crate) struct Demandeur<'a> {
    pub domaine: Id,
    pub compte: Id,
    pub cles: &'a [Inscrite],
}
impl Demandeur<'_> {
    /// Une clé du compte, touchée maintenant.
    pub fn prouver(&self, canal: &mut impl Canal, src: &mut impl Sources) -> Essai<Touche> {
        let portrait = decrire(canal)?;
        let accord = Accord::conclure(canal, portrait.protocole, src)?;
        let (chiffre, marque) = accord.chiffrer(&sel(self.domaine, self.compte), src);
        let defi = defi(self.domaine, self.compte, src);
        let mut c = Ecrit(Vec::from([PROUVER]));
        c.table(4).entier(1).texte(DOMAINE).entier(2).octets(&defi).entier(3);
        descripteurs(&mut c, self.cles.iter());
        c.entier(4).table(1).texte("hmac-secret").table(if accord.protocole == 1 { 3 } else { 4 });
        c.entier(1).table(5).entier(1).entier(2).entier(3).entier(-25).entier(-1).entier(1);
        c.entier(-2).octets(&accord.ici[..32]).entier(-3).octets(&accord.ici[32..]);
        c.entier(2).octets(&chiffre).entier(3).octets(&marque);
        if accord.protocole != 1 {
            c.entier(4).entier(accord.protocole.into());
        }
        if c.0.len() > portrait.message_max {
            return Err(Panne::Inadaptee);
        }
        let b = canal.echanger(&c.0)?;
        let (mut id, mut donnees, mut signature) = (None, None, None);
        lire(reponse(&b)?, |l| l.table(|nom, l| {
            match nom {
                Nom::N(1) => l.table(|nom, l| {
                    if nom == Nom::T("id") { id = Some(l.octets()?) } else { l.sauter()? }
                    Some(())
                })?,
                Nom::N(2) => donnees = Some(l.octets()?),
                Nom::N(3) => signature = Some(l.octets()?),
                _ => l.sauter()?,
            }
            Some(())
        }))?;
        // La clé peut taire l'identifiant quand un seul était proposé.
        let cle = match (id, self.cles) {
            (Some(id), l) => l.iter().find(|k| k.identifiant == id),
            (None, [seule]) => Some(seule),
            _ => None,
        }.ok_or(Panne::Fausse)?;
        let (donnees, signature) = donnees.zip(signature).ok_or(Panne::Fausse)?;
        let signe = Sha256::new().chain_update(donnees).chain_update(defi).finalize();
        let publique = point(&cle.publique).ok_or(Panne::Fausse)?;
        let signature = Signature::from_der(signature).map_err(|_| Panne::Fausse)?;
        VerifyingKey::from(publique).verify_prehash(&signe, &signature).map_err(|_| Panne::Fausse)?;
        // Signées, mais encore à lire.
        let (compteur, suite) = entete(donnees, false).ok_or(Panne::Fausse)?;
        // Une copie de la clé finirait par rendre un compteur déjà vu. Zéro : elle n'en a pas.
        if (compteur, cle.compteur) != (0, 0) && compteur <= cle.compteur {
            return Err(Panne::Fausse);
        }
        let mut secret = None;
        lire(suite, |l| l.table(|nom, l| {
            if nom == Nom::T("hmac-secret") { secret = Some(accord.dechiffrer(l.octets()?)?) } else { l.sauter()? }
            Some(())
        }))?;
        let secret = secret.ok_or(Panne::Fausse)?;
        // Une clé sans valeur propre rendrait la même chose pour tous.
        if bool::from(secret[..].ct_eq(&[0; 32])) {
            return Err(Panne::Fausse);
        }
        Ok(Touche { compte: self.compte, identifiant: cle.identifiant.clone(), compteur, secret })
    }

    /// Clé neuve, touchée deux fois : l'inscription, puis une première preuve, sans laquelle
    /// rien ne dirait qu'elle saura rouvrir le compte. `avant` précède la seconde.
    pub fn inscrire<C: Canal>(&self, canal: &mut C, nom: &str, avant: impl FnOnce(&mut C), src: &mut impl Sources) -> Essai<CleNeuve> {
        let portrait = decrire(canal)?;
        if portrait.code_exige {
            return Err(Panne::CodePin);
        }
        let defi = defi(self.domaine, self.compte, src);
        let mut c = Ecrit(Vec::from([INSCRIRE]));
        c.table(if self.cles.is_empty() { 5 } else { 6 }).entier(1).octets(&defi);
        c.entier(2).table(1).texte("id").texte(DOMAINE);
        c.entier(3).table(2).texte("id").octets(&self.compte).texte("name").texte(nom);
        c.entier(4).tableau(1).table(2).texte("alg").entier(-7).texte("type").texte("public-key");
        if !self.cles.is_empty() {
            c.entier(5);
            descripteurs(&mut c, self.cles.iter());
        }
        c.entier(6).table(1).texte("hmac-secret").vrai();
        if c.0.len() > portrait.message_max {
            return Err(Panne::Inadaptee);
        }
        let b = canal.echanger(&c.0)?;
        // L'attestation du fabricant n'est pas lue : NovaOS ne choisit pas les marques.
        let mut donnees = None;
        lire(reponse(&b)?, |l| l.table(|nom, l| {
            if nom == Nom::N(2) { donnees = Some(l.octets()?) } else { l.sauter()? }
            Some(())
        }))?;
        let inscrite = (|| {
            let (compteur, mut l) = entete(donnees?, true)?;
            let (tete, suite) = l.0.split_first_chunk::<18>()?;
            let n = usize::from(u16::from_be_bytes([tete[16], tete[17]]));
            let (identifiant, suite) = suite.split_at_checked(n).filter(|_| (1..=IDENTIFIANT_MAX).contains(&n))?;
            l = Lu(suite);
            let publique = lire_cose(&mut l, -7)?;
            let mut secret = false;
            l.table(|nom, l| {
                if nom == Nom::T("hmac-secret") { secret = l.booleen()? } else { l.sauter()? }
                Some(())
            })?;
            (l.0.is_empty() && secret).then(|| Inscrite { carte: false, identifiant: identifiant.into(), publique, compteur })
        })().ok_or(Panne::Fausse)?;
        if self.cles.iter().any(|k| k.identifiant == inscrite.identifiant || k.publique == inscrite.publique) {
            return Err(Panne::DejaInscrite);
        }
        avant(canal);
        let seule = [inscrite];
        let t = Demandeur { cles: &seule, ..*self }.prouver(canal, src)?;
        let [mut inscrite] = seule;
        inscrite.compteur = t.compteur;
        Ok(CleNeuve { inscrite, secret: t.secret })
    }
}
