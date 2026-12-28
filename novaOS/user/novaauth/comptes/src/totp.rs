// SPDX-License-Identifier: MIT
//! Codes à 6 chiffres d'une application (TOTP, RFC 6238 : HMAC-SHA1, 30 secondes).
//!
//! Le registre ne garde aucun secret lisible : celui de l'application se déduit de la clé
//! maîtresse du compte, qu'ouvre déjà une première preuve. Ce code protège donc la connexion.
//! Il n'ajoute rien aux fichiers chiffrés, contrairement à une clé de sécurité.
//!
//! L'horloge d'un PC n'est pas sûre : Windows la met à l'heure locale, et la change deux
//! fois par an. L'écart avec l'heure des applications est mesuré par un code, ou par deux
//! s'il est inhabituel, puis corrigé à chaque connexion.
use crate::{Id, Refus, Resultat, Sources, coffre::{Cle, deriver}};
use alloc::{format, string::String};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

const PAS_S: u64 = 30;
/// Quatorze heures : le fuseau le plus éloigné.
const ECART_MAX: i64 = 14 * 3600 / PAS_S as i64;
const HEURE: i64 = 3600 / PAS_S as i64;
/// Deux minutes de part et d'autre : horloges mal réglées, saisie lente.
const JEU: i64 = 4;
/// Codes que l'application a pu montrer entre les deux donnés : cinq minutes.
const SAUT: u64 = 10;
const SECRET: usize = 20;
const SIGNES: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Ce que le registre garde. Rien de secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Totp {
    pub sel: [u8; 16],
    /// Pas de 30 secondes entre l'horloge de ce PC et l'heure des applications.
    pub ecart: i32,
    /// Dernier pas accepté : un code vu ne ressert pas.
    pub dernier: u64,
}
/// Secret neuf, à montrer une seule fois.
pub struct Graine {
    pub(crate) sel: [u8; 16],
    secret: Zeroizing<[u8; SECRET]>,
}
/// L'application a le bon secret, et l'écart de son heure est connu.
pub struct Accord(pub(crate) Totp);
/// Code juste donné maintenant. Seul le registre en fabrique.
pub struct CodeJuste {
    pub(crate) compte: Id,
    pub(crate) neuf: Totp,
}

fn secret(maitre: &Cle, sel: &[u8; 16]) -> Zeroizing<[u8; SECRET]> {
    let mut s = Zeroizing::new([0; SECRET]);
    s.copy_from_slice(&deriver(&**maitre, sel, b"codes a six chiffres")[..SECRET]);
    s
}
fn code(secret: &[u8; SECRET], pas: u64) -> u32 {
    let h = Hmac::<Sha1>::new_from_slice(secret).expect("toute longueur").chain_update(pas.to_be_bytes()).finalize().into_bytes();
    let o = usize::from(h[19] & 15);
    (u32::from_be_bytes(h[o..o + 4].try_into().expect("quatre octets")) & 0x7fff_ffff) % 1_000_000
}
/// Six chiffres. Ceux d'un clavier AZERTY demandent Maj : « & » vaut 1, « é » vaut 2.
fn lire(saisie: &[u8]) -> Option<u32> {
    let (mut v, mut n) = (0, 0);
    for c in core::str::from_utf8(saisie).ok()?.chars().filter(|c| *c != ' ') {
        let c = c.to_digit(10).or_else(|| "à&é\"'(-è_ç".chars().position(|t| t == c).map(|p| p as u32))?;
        (v, n) = (v * 10 + c, n + 1);
        if n > 6 {
            return None;
        }
    }
    (n == 6).then_some(v)
}
fn maintenant(src: &mut impl Sources) -> Resultat<i64> {
    // Zéro : le PC n'a pas d'heure.
    i64::try_from(src.heure() / PAS_S).ok().filter(|p| *p > ECART_MAX).ok_or(Refus::SansHeure)
}

impl Graine {
    pub(crate) fn neuve(maitre: &Cle, src: &mut impl Sources) -> Self {
        let sel = src.alea();
        Self { sel, secret: secret(maitre, &sel) }
    }
    /// Secret à taper dans l'application, par groupes de quatre.
    pub fn texte(&self) -> Zeroizing<String> {
        let mut t = Zeroizing::new(String::with_capacity(40));
        for (i, bloc) in self.secret.chunks(5).enumerate() {
            let v = bloc.iter().fold(0u64, |v, o| v << 8 | u64::from(*o));
            for k in 0..8 {
                if k % 4 == 0 && i + k != 0 {
                    t.push(' ');
                }
                t.push(SIGNES[(v >> (35 - 5 * k) & 31) as usize] as char);
            }
        }
        t
    }
    /// Adresse que lit l'application dans un code QR.
    pub fn adresse(&self, compte: &str) -> Zeroizing<String> {
        let t = self.texte();
        let mut a = Zeroizing::new(String::with_capacity(128));
        a.push_str(&format!("otpauth://totp/NovaOS:{compte}?issuer=NovaOS&secret="));
        t.chars().filter(|c| *c != ' ').for_each(|c| a.push(c));
        a
    }
    /// Un code suffit si l'horloge du PC est juste, à un nombre entier d'heures près. Sinon,
    /// `HeureChangee` en demande un second, plus récent, à donner dans `deux`.
    pub fn eprouver(&self, un: &[u8], deux: Option<&[u8]>, src: &mut impl Sources) -> Resultat<Accord> {
        let (ici, t) = (maintenant(src)?, Totp { sel: self.sel, ecart: 0, dernier: 0 });
        if let Some(deux) = deux {
            return accorder(&t, &self.secret, un, deux, ici).map(Accord);
        }
        let lu = lire(un).ok_or(Refus::Echec)?;
        let mut vus = (-ECART_MAX..=ECART_MAX).filter(|e| code(&self.secret, (ici + e) as u64) == lu);
        let e = vus.next().ok_or(Refus::Echec)?;
        // Deux heures possibles : le second code tranche.
        if vus.next().is_some() || (e + JEU).rem_euclid(HEURE) > 2 * JEU {
            return Err(Refus::HeureChangee);
        }
        Ok(Accord(Totp { ecart: e as i32, dernier: (ici + e) as u64, ..t }))
    }
}
/// Écart où le second code vient peu après le premier, le plus proche de l'ancien. Un ou
/// plusieurs codes ont pu passer entre les deux, le temps de les taper.
fn accorder(t: &Totp, secret: &[u8; SECRET], un: &[u8], deux: &[u8], ici: i64) -> Resultat<Totp> {
    let (un, deux) = lire(un).zip(lire(deux)).ok_or(Refus::Echec)?;
    (-ECART_MAX..=ECART_MAX).filter(|e| {
        let p = (ici + e) as u64;
        code(secret, p) == deux && (1..=SAUT).any(|d| p - d > t.dernier && code(secret, p - d) == un)
    }).min_by_key(|e| (e - i64::from(t.ecart)).abs()).map(|e| Totp { ecart: e as i32, dernier: (ici + e) as u64, ..*t }).ok_or(Refus::Echec)
}
impl Totp {
    /// Un code suffit s'il est proche de l'heure attendue. Loin, l'horloge du PC a pu changer :
    /// `HeureChangee` en demande un plus récent, à donner dans `deux`.
    pub(crate) fn verifier(&self, maitre: &Cle, un: &[u8], deux: Option<&[u8]>, src: &mut impl Sources) -> Resultat<Self> {
        let (ici, secret) = (maintenant(src)?, secret(maitre, &self.sel));
        if let Some(deux) = deux {
            return accorder(self, &secret, un, deux, ici);
        }
        let lu = lire(un).ok_or(Refus::Echec)?;
        let e = i64::from(self.ecart);
        let pres = [0, -1, 1, -2, 2].map(|d| (ici + e + d) as u64);
        if let Some(p) = pres.into_iter().find(|p| *p > self.dernier && code(&secret, *p) == lu) {
            return Ok(Self { ecart: (p as i64 - ici) as i32, dernier: p, ..*self });
        }
        if code(&secret, self.dernier) == lu {
            return Err(Refus::DejaServi);
        }
        let loin = (-ECART_MAX..=ECART_MAX).map(|e| (ici + e) as u64).any(|p| p > self.dernier && code(&secret, p) == lu);
        Err(if loin { Refus::HeureChangee } else { Refus::Echec })
    }
    pub(crate) fn coherent(&self) -> bool {
        i64::from(self.ecart).abs() <= ECART_MAX + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vecteurs_de_la_rfc_6238() {
        // Annexe B, derniers chiffres des codes à huit.
        for (heure, attendu) in [(59, 287082), (1111111109, 81804), (1111111111, 50471), (1234567890, 5924), (2000000000, 279037), (20000000000, 353130)] {
            assert_eq!(code(b"12345678901234567890", heure / PAS_S), attendu);
        }
        let g = Graine { sel: [0; 16], secret: Zeroizing::new(*b"12345678901234567890") };
        assert_eq!(&**g.texte(), "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ");
        assert_eq!(&**g.adresse("theo"), "otpauth://totp/NovaOS:theo?issuer=NovaOS&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!((lire(b"050 471"), lire("à(à'è&".as_bytes()), lire(b"50471"), lire(b"0504711"), lire(b"05047a")), (Some(50471), Some(50471), None, None, None));
    }
}
