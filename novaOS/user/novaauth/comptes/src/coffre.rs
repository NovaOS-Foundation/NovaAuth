// SPDX-License-Identifier: MIT
//! Coffre d'un compte : une clé maîtresse tirée au hasard, gardée seulement sous
//! enveloppes. Chaque enveloppe s'ouvre avec un moyen différent : le mot de passe, ou
//! le code de secours. D'autres moyens (clé FIDO2, carte PIV) seront d'autres sceaux
//! sur la même clé maîtresse, sans toucher aux fichiers.
//!
//! Un administrateur peut retirer un coffre, jamais l'ouvrir.
use crate::{Id, Refus, Resultat, Sources, mot_de_passe::{Cout, Scelleur}};
use alloc::{string::String, vec::Vec};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(crate) type Cle = Zeroizing<[u8; 32]>;
pub(crate) const ENVELOPPES_MAX: usize = 4;

/// Une sous-clé par usage. `sel` et `usage` ne sont pas secrets.
pub(crate) fn deriver(cle: &[u8], sel: &[u8], usage: &[u8]) -> Cle {
    let mut c = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(sel), cle).expand_multi_info(&[b"NovaAuth/coffre/1/", usage], &mut *c).expect("32 octets");
    c
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sceau {
    /// Réglages du calcul : ils peuvent être ceux d'un mot de passe remplacé depuis.
    Mot { cout: Cout, sel: [u8; 16] },
    Code,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Enveloppe {
    pub sceau: Sceau,
    pub nonce: [u8; 24],
    pub marque: [u8; 16],
    pub cle: [u8; 32],
}
/// Lie une enveloppe à son compte et à son moyen : elle ne s'ouvre nulle part ailleurs.
fn contexte(domaine: Id, compte: Id, sceau: &Sceau) -> [u8; 33] {
    let mut b = [0; 33];
    b[..16].copy_from_slice(&domaine);
    b[16..32].copy_from_slice(&compte);
    b[32] = match sceau {
        Sceau::Mot { .. } => 1,
        Sceau::Code => 2,
    };
    b
}
impl Enveloppe {
    pub fn fermer(maitre: &Cle, avec: &Cle, sceau: Sceau, domaine: Id, compte: Id, src: &mut impl Sources) -> Self {
        let mut nonce = [0; 24];
        nonce[..16].copy_from_slice(&src.alea());
        nonce[16..].copy_from_slice(&src.alea()[..8]);
        let mut cle = **maitre;
        let marque = XChaCha20Poly1305::new((&**avec).into())
            .encrypt_in_place_detached((&nonce).into(), &contexte(domaine, compte, &sceau), &mut cle).expect("32 octets").into();
        Self { sceau, nonce, marque, cle }
    }
    pub fn ouvrir(&self, avec: &Cle, domaine: Id, compte: Id) -> Option<Cle> {
        let mut cle = Zeroizing::new(self.cle);
        XChaCha20Poly1305::new((&**avec).into())
            .decrypt_in_place_detached((&self.nonce).into(), &contexte(domaine, compte, &self.sceau), &mut *cle, (&self.marque).into()).ok()?;
        Some(cle)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Coffre {
    pub enveloppes: Vec<Enveloppe>,
}
impl Coffre {
    /// Remplace l'enveloppe du même genre.
    pub fn poser(&mut self, e: Enveloppe) {
        self.enveloppes.retain(|v| core::mem::discriminant(&v.sceau) != core::mem::discriminant(&e.sceau));
        self.enveloppes.push(e);
    }
    pub fn mot(&self) -> Option<(&Enveloppe, Cout, [u8; 16])> {
        self.enveloppes.iter().find_map(|e| match e.sceau {
            Sceau::Mot { cout, sel } => Some((e, cout, sel)),
            Sceau::Code => None,
        })
    }
    pub fn code(&self) -> Option<&Enveloppe> {
        self.enveloppes.iter().find(|e| e.sceau == Sceau::Code)
    }
    pub fn coherent(&self) -> bool {
        (1..=ENVELOPPES_MAX).contains(&self.enveloppes.len())
            && self.mot().is_none_or(|(_, c, _)| c.admis())
            && self.enveloppes.iter().enumerate().all(|(i, e)| {
                self.enveloppes[..i].iter().all(|a| core::mem::discriminant(&a.sceau) != core::mem::discriminant(&e.sceau))
            })
    }
    pub fn ouvrir_mot(&self, s: &Scelleur, domaine: Id, compte: Id) -> Option<Cle> {
        self.mot().filter(|(_, cout, sel)| (*cout, *sel) == (s.cout, s.sel)).and_then(|(e, ..)| e.ouvrir(&s.cle, domaine, compte))
    }
}

/// Ce que le service de fichiers reçoit pour une session : jamais la clé maîtresse.
#[derive(Clone)]
pub struct Cles {
    pub fichiers: Zeroizing<[u8; 32]>,
    /// Distingue ce coffre d'un autre du même compte. Sans valeur secrète.
    pub coffre: [u8; 4],
}
impl Cles {
    pub(crate) fn de(maitre: &Cle) -> Self {
        let id = deriver(&**maitre, &[], b"identifiant");
        Self { fichiers: deriver(&**maitre, &[], b"fichiers"), coffre: id[..4].try_into().unwrap() }
    }
}
/// Clé d'une seule racine surprotégée : l'ouvrir n'ouvre aucune autre donnée.
pub(crate) fn surprotegee(maitre: &Cle, racine: u64) -> Cle {
    deriver(&*deriver(&**maitre, &[], b"surprotege"), &racine.to_le_bytes(), b"racine")
}

// --- Code de secours ------------------------------------------------------------------

/// 128 bits au hasard et dix de contrôle, sans I, L, O ni U.
const SIGNES: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LONGUEUR: usize = 28;
/// Signes par groupe à l'écran.
const GROUPE: usize = 4;

pub struct Code([u8; 16]);
impl Drop for Code {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl Code {
    pub fn neuf(src: &mut impl Sources) -> Self {
        Self(src.alea())
    }
    fn controle(&self) -> u128 {
        let h = Sha256::new().chain_update(b"NovaAuth/code/1").chain_update(self.0).finalize();
        u128::from(u16::from_be_bytes([h[0], h[1]]) & 0xfff)
    }
    /// Sept groupes de quatre signes : 128 bits, puis 12 de contrôle.
    pub fn texte(&self) -> Zeroizing<String> {
        let (v, c) = (u128::from_be_bytes(self.0), self.controle());
        let mut t = Zeroizing::new(String::with_capacity(LONGUEUR + LONGUEUR / GROUPE));
        for i in 0..LONGUEUR {
            if i != 0 && i % GROUPE == 0 {
                t.push('-');
            }
            // 140 bits, cinq par cinq en partant du haut.
            let bas = 135 - 5 * i;
            let n = if bas >= 12 { v >> (bas - 12) } else { v << (12 - bas) | c >> bas };
            t.push(SIGNES[(n & 31) as usize] as char);
        }
        t
    }
    /// Majuscules, minuscules, espaces et tirets sont acceptés. `None` : ce n'est pas un code.
    pub fn lire(saisie: &[u8]) -> Option<Self> {
        let (mut haut, mut bas, mut n) = (0u128, 0u128, 0);
        for &o in saisie.iter().filter(|o| !matches!(o, b' ' | b'-')) {
            let o = match o.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                o => o,
            };
            let v = SIGNES.iter().position(|s| *s == o)? as u128;
            n += 1;
            if n > LONGUEUR {
                return None;
            }
            haut = haut << 5 | bas >> 123;
            bas = bas << 5 | v;
        }
        let c = Self((haut << 116 | bas >> 12).to_be_bytes());
        (n == LONGUEUR && haut >> 12 == 0 && c.controle() == bas & 0xfff).then_some(c)
    }
    pub(crate) fn cle(&self) -> Cle {
        deriver(&self.0, &[], b"code de secours")
    }
}

pub(crate) fn maitre_neuf(src: &mut impl Sources) -> Cle {
    let mut m = Zeroizing::new([0; 32]);
    m[..16].copy_from_slice(&src.alea());
    m[16..].copy_from_slice(&src.alea());
    m
}
pub(crate) fn exige(ouvert: Option<Cle>) -> Resultat<Cle> {
    ouvert.ok_or(Refus::Echec)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixe(u8);
    impl Sources for Fixe {
        fn alea(&mut self) -> [u8; 16] {
            self.0 = self.0.wrapping_mul(73).wrapping_add(41);
            core::array::from_fn(|i| self.0.wrapping_add((i * i * 7) as u8))
        }
        fn instant(&mut self) -> u64 {
            0
        }
        fn heure(&mut self) -> u64 {
            0
        }
    }
    #[test]
    fn code_relu_et_fautes_refusees() {
        for v in [[0; 16], [0xff; 16], Fixe(3).alea()] {
            let t = Code(v).texte();
            assert_eq!(t.len(), 34);
            assert_eq!(Code::lire(t.as_bytes()).unwrap().0, v);
            assert_eq!(Code::lire(t.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l").as_bytes()).unwrap().0, v);
            for i in (0..34).filter(|i| i % 5 != 4) {
                let mut b = t.as_bytes().to_vec();
                b[i] = if b[i] == b'7' { b'8' } else { b'7' };
                assert!(Code::lire(&b).is_none_or(|c| c.0 != v));
                b.remove(i);
                assert!(Code::lire(&b).is_none());
            }
        }
        assert!(Code::lire(b"mot de passe a").is_none());
    }
    #[test]
    fn enveloppe_liee_a_son_compte() {
        let mut s = Fixe(1);
        let (m, k) = (maitre_neuf(&mut s), maitre_neuf(&mut s));
        let e = Enveloppe::fermer(&m, &k, Sceau::Code, [1; 16], [2; 16], &mut s);
        assert_eq!(e.ouvrir(&k, [1; 16], [2; 16]), Some(m.clone()));
        assert!(e.ouvrir(&k, [1; 16], [3; 16]).is_none() && e.ouvrir(&k, [3; 16], [2; 16]).is_none() && e.ouvrir(&m, [1; 16], [2; 16]).is_none());
        let autre = Enveloppe { sceau: Sceau::Mot { cout: Cout::ORDINAIRE, sel: [1; 16] }, ..e };
        assert!(autre.ouvrir(&k, [1; 16], [2; 16]).is_none());
        let c = Cles::de(&m);
        assert!(*c.fichiers != *m && *surprotegee(&m, 1) != *surprotegee(&m, 2) && *surprotegee(&m, 1) != *c.fichiers);
    }
}
