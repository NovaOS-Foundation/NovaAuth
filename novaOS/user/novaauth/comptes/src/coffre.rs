// SPDX-License-Identifier: MIT
//! Coffre d'un compte : une clé maîtresse tirée au hasard, gardée seulement sous
//! enveloppes. Chaque enveloppe s'ouvre avec un moyen différent : le mot de passe, le code
//! de secours, ou une clé de sécurité. Dès qu'un compte a une clé, il faut deux moyens sur
//! les trois. En changer ne touche pas aux fichiers.
//!
//! Un administrateur peut retirer un coffre, jamais l'ouvrir.
use crate::{
    Id, Refus, Resultat, Sources,
    etat::nom_valide,
    fido::{CLES_MAX, CleNeuve, IDENTIFIANT_MAX, Inscrite, Touche, publique_valide},
    mot_de_passe::{Cout, Scelleur},
};
use alloc::{string::String, vec::Vec};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(crate) type Cle = Zeroizing<[u8; 32]>;
pub(crate) const ENVELOPPES_MAX: usize = 5;

/// Une sous-clé par usage. `sel` et `usage` ne sont pas secrets.
pub(crate) fn deriver(cle: &[u8], sel: &[u8], usage: &[u8]) -> Cle {
    let mut c = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(sel), cle).expand_multi_info(&[b"NovaAuth/coffre/1/", usage], &mut *c).expect("32 octets");
    c
}

/// Les trois preuves d'un compte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moyen {
    Mot,
    Code,
    Cle,
}
use Moyen::{Cle as ParCle, Code as ParCode, Mot as ParMot};
/// Deux preuves distinctes quelconques ouvrent un coffre renforcé.
pub(crate) const PAIRES: [(Moyen, Moyen); 3] = [(ParMot, ParCle), (ParMot, ParCode), (ParCle, ParCode)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sceau {
    /// Réglages du calcul : ils peuvent être ceux d'un mot de passe remplacé depuis.
    Mot { cout: Cout, sel: [u8; 16] },
    Code,
    /// Rang dans `PAIRES`. Leur présence dit que le coffre est renforcé.
    Paire(u8),
    /// Secret d'une clé de sécurité.
    Cle,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Enveloppe {
    pub sceau: Sceau,
    pub nonce: [u8; 24],
    pub marque: [u8; 16],
    pub cle: [u8; 32],
}
/// Domaine et compte.
pub(crate) type Lien = (Id, Id);
/// Lie une enveloppe à son compte, à son moyen et à ce qu'elle porte (`part`, ou la clé
/// maîtresse) : elle ne s'ouvre nulle part ailleurs.
fn contexte(lien: Lien, sceau: &Sceau, part: bool) -> [u8; 33] {
    let mut b = [0; 33];
    b[..16].copy_from_slice(&lien.0);
    b[16..32].copy_from_slice(&lien.1);
    b[32] = u8::from(part) << 7 | match sceau {
        Sceau::Mot { .. } => 1,
        Sceau::Code => 2,
        Sceau::Cle => 3,
        // Deux au plus, exigé par `coherent`.
        Sceau::Paire(n) => 4 + (n & 3),
    };
    b
}
impl Enveloppe {
    pub fn fermer(contenu: &Cle, avec: &Cle, sceau: Sceau, part: bool, lien: Lien, src: &mut impl Sources) -> Self {
        let mut nonce = [0; 24];
        nonce[..16].copy_from_slice(&src.alea());
        nonce[16..].copy_from_slice(&src.alea()[..8]);
        let mut cle = **contenu;
        let marque = XChaCha20Poly1305::new((&**avec).into())
            .encrypt_in_place_detached((&nonce).into(), &contexte(lien, &sceau, part), &mut cle).expect("32 octets").into();
        Self { sceau, nonce, marque, cle }
    }
    pub fn ouvrir(&self, avec: &Cle, part: bool, lien: Lien) -> Option<Cle> {
        let mut cle = Zeroizing::new(self.cle);
        XChaCha20Poly1305::new((&**avec).into())
            .decrypt_in_place_detached((&self.nonce).into(), &contexte(lien, &self.sceau, part), &mut *cle, (&self.marque).into()).ok()?;
        Some(cle)
    }
}

/// Ce que les preuves données ont ouvert, chacune pour elle-même.
#[derive(Clone, Default)]
pub(crate) struct Parts {
    pub mot: Option<Cle>,
    pub code: Option<Cle>,
    pub cle: Option<Cle>,
}
impl Parts {
    fn de(&self, m: Moyen) -> Option<&Cle> {
        match m {
            ParMot => self.mot.as_ref(),
            ParCode => self.code.as_ref(),
            ParCle => self.cle.as_ref(),
        }
    }
}
/// Part d'un moyen dans un coffre renforcé. Seule, elle n'apprend rien de la clé maîtresse.
pub(crate) fn part(maitre: &Cle, m: Moyen) -> Cle {
    deriver(&**maitre, &[], match m {
        ParMot => b"part du mot de passe",
        ParCode => b"part du code de secours",
        ParCle => b"part des cles de securite",
    })
}
fn reunir(a: &Cle, b: &Cle) -> Cle {
    let mut k = Zeroizing::new([0; 64]);
    k[..32].copy_from_slice(&**a);
    k[32..].copy_from_slice(&**b);
    deriver(&*k, &[], b"deux preuves")
}

/// Clé de sécurité du compte. Son enveloppe porte la part commune à toutes ses clés.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleGardee {
    pub nom: String,
    pub inscrite: Inscrite,
    pub enveloppe: Enveloppe,
}

/// Sans clé de sécurité, le mot de passe ou le code ouvre la clé maîtresse. Avec, le coffre
/// est renforcé : chacun n'ouvre plus qu'une part, et il en faut deux.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Coffre {
    pub enveloppes: Vec<Enveloppe>,
    pub cles: Vec<CleGardee>,
}
impl Coffre {
    pub fn renforce(&self) -> bool {
        self.enveloppes.iter().any(|e| matches!(e.sceau, Sceau::Paire(_)))
    }
    fn contenu(&self, maitre: &Cle, m: Moyen) -> Cle {
        if self.renforce() { part(maitre, m) } else { maitre.clone() }
    }
    /// Remplace l'enveloppe du même genre.
    fn poser(&mut self, e: Enveloppe) {
        self.enveloppes.retain(|v| match (v.sceau, e.sceau) {
            (Sceau::Paire(a), Sceau::Paire(b)) => a != b,
            (a, b) => core::mem::discriminant(&a) != core::mem::discriminant(&b),
        });
        self.enveloppes.push(e);
    }
    pub fn poser_mot(&mut self, maitre: &Cle, s: &Scelleur, lien: Lien, src: &mut impl Sources) {
        let sceau = Sceau::Mot { cout: s.cout, sel: s.sel };
        self.poser(Enveloppe::fermer(&self.contenu(maitre, ParMot), &s.cle, sceau, self.renforce(), lien, src));
    }
    pub fn poser_code(&mut self, maitre: &Cle, code: &Code, lien: Lien, src: &mut impl Sources) {
        self.poser(Enveloppe::fermer(&self.contenu(maitre, ParCode), &code.cle(), Sceau::Code, self.renforce(), lien, src));
    }
    pub fn oublier_code(&mut self) {
        self.enveloppes.retain(|e| e.sceau != Sceau::Code);
    }
    /// Ajoute une clé. La première renforce le coffre : les anciennes enveloppes, qui
    /// ouvraient tout, disparaissent. Mot de passe et code sont à poser de nouveau.
    pub fn ajouter(&mut self, maitre: &Cle, nom: &str, neuve: CleNeuve, lien: Lien, src: &mut impl Sources) {
        if !self.renforce() {
            self.enveloppes.clear();
            for (n, (a, b)) in PAIRES.into_iter().enumerate() {
                self.poser(Enveloppe::fermer(maitre, &reunir(&part(maitre, a), &part(maitre, b)), Sceau::Paire(n as u8), false, lien, src));
            }
        }
        let enveloppe = Enveloppe::fermer(&part(maitre, ParCle), &sceller_cle(&neuve.secret), Sceau::Cle, true, lien, src);
        self.cles.push(CleGardee { nom: nom.into(), inscrite: neuve.inscrite, enveloppe });
    }
    /// Plus de clé : le coffre redevient simple. Mot de passe et code sont à poser de nouveau.
    pub fn simplifier(&mut self) {
        self.cles.clear();
        self.enveloppes.clear();
    }
    pub fn mot(&self) -> Option<(&Enveloppe, Cout, [u8; 16])> {
        self.enveloppes.iter().find_map(|e| match e.sceau {
            Sceau::Mot { cout, sel } => Some((e, cout, sel)),
            _ => None,
        })
    }
    pub fn code(&self) -> Option<&Enveloppe> {
        self.enveloppes.iter().find(|e| e.sceau == Sceau::Code)
    }
    /// Les clés du compte sont des cartes à puce. Il n'a jamais des deux genres.
    pub fn a_cartes(&self) -> bool {
        self.cles.first().is_some_and(|k| k.inscrite.carte)
    }
    pub fn coherent(&self) -> bool {
        let paires = self.enveloppes.iter().filter(|e| matches!(e.sceau, Sceau::Paire(_))).count();
        let genre = |e: &Enveloppe| contexte(Lien::default(), &e.sceau, false)[32];
        (1..=ENVELOPPES_MAX).contains(&self.enveloppes.len())
            && self.mot().is_none_or(|(_, c, _)| c.admis())
            && matches!(paires, 0 | 3) && (self.cles.is_empty() || paires == 3)
            && self.enveloppes.iter().enumerate().all(|(i, e)| e.sceau != Sceau::Cle && !matches!(e.sceau, Sceau::Paire(3..)) && self.enveloppes[..i].iter().all(|a| genre(a) != genre(e)))
            && self.cles.len() <= CLES_MAX
            && self.cles.iter().enumerate().all(|(i, k)| {
                k.inscrite.carte == self.a_cartes() && nom_valide(&k.nom) && k.enveloppe.sceau == Sceau::Cle && (1..=IDENTIFIANT_MAX).contains(&k.inscrite.identifiant.len())
                    && publique_valide(&k.inscrite.publique)
                    && self.cles[..i].iter().all(|a| a.nom != k.nom && a.inscrite.identifiant != k.inscrite.identifiant)
            })
    }
    /// Ce qu'ouvre un mot de passe : une part, ou tout dans un coffre simple.
    pub fn ouvrir_mot(&self, s: &Scelleur, lien: Lien) -> Option<Cle> {
        self.mot().filter(|(_, cout, sel)| (*cout, *sel) == (s.cout, s.sel)).and_then(|(e, ..)| e.ouvrir(&s.cle, self.renforce(), lien))
    }
    pub fn ouvrir_code(&self, saisie: &[u8], lien: Lien) -> Option<Cle> {
        self.code()?.ouvrir(&Code::lire(saisie)?.cle(), self.renforce(), lien)
    }
    pub fn ouvrir_cle(&self, t: &Touche, lien: Lien) -> Option<Cle> {
        let k = self.cles.iter().find(|k| k.inscrite.identifiant == t.identifiant)?;
        k.enveloppe.ouvrir(&sceller_cle(&t.secret), true, lien)
    }
    /// La clé maîtresse, si les preuves données suffisent.
    pub fn maitre(&self, parts: &Parts, lien: Lien) -> Option<Cle> {
        if !self.renforce() {
            return parts.mot.clone().or_else(|| parts.code.clone());
        }
        self.enveloppes.iter().find_map(|e| {
            let Sceau::Paire(n) = e.sceau else { return None };
            let (a, b) = *PAIRES.get(usize::from(n))?;
            e.ouvrir(&reunir(parts.de(a)?, parts.de(b)?), false, lien)
        })
    }
}
fn sceller_cle(secret: &Cle) -> Cle {
    deriver(&**secret, &[], b"enveloppe de la cle de securite")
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
        let ici = ([1; 16], [2; 16]);
        let e = Enveloppe::fermer(&m, &k, Sceau::Code, false, ici, &mut s);
        assert_eq!(e.ouvrir(&k, false, ici), Some(m.clone()));
        assert!(e.ouvrir(&k, false, ([1; 16], [3; 16])).is_none() && e.ouvrir(&k, false, ([3; 16], [2; 16])).is_none() && e.ouvrir(&m, false, ici).is_none());
        assert!(e.ouvrir(&k, true, ici).is_none(), "une part n'est pas la clé maîtresse");
        let autre = Enveloppe { sceau: Sceau::Mot { cout: Cout::ORDINAIRE, sel: [1; 16] }, ..e };
        assert!(autre.ouvrir(&k, false, ici).is_none());
        let c = Cles::de(&m);
        assert!(*c.fichiers != *m && *surprotegee(&m, 1) != *surprotegee(&m, 2) && *surprotegee(&m, 1) != *c.fichiers);
    }
}
