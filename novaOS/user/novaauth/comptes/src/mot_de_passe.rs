// SPDX-License-Identifier: MIT
//! Argon2id (RFC 9106). Le coût est gardé avec chaque empreinte, dans des bornes.
//!
//! Le résultat du calcul n'est jamais gardé. Il donne deux valeurs séparées : la
//! preuve, écrite dans le registre, et la clé qui ouvre le coffre du compte. Lire la
//! première n'apprend rien sur la seconde.
use crate::{Refus, Resultat, coffre::{self, Cle}};
use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const MOT_DE_PASSE_MIN: usize = 8;
pub const MOT_DE_PASSE_MAX: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cout {
    pub memoire_kio: u32,
    pub passes: u32,
    pub voies: u32,
}
impl Cout {
    /// Second profil recommandé par la RFC 9106 : 64 Mio, trois passes, quatre voies.
    pub const ORDINAIRE: Self = Self { memoire_kio: 65_536, passes: 3, voies: 4 };

    /// Vérifié avant toute allocation, aussi pour une valeur relue du support.
    pub(crate) fn admis(self) -> bool {
        (1..=4).contains(&self.voies) && (1..=10).contains(&self.passes) && (8 * self.voies..=65_536).contains(&self.memoire_kio)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Empreinte {
    pub cout: Cout,
    pub sel: [u8; 16],
    pub valeur: [u8; 32],
}

/// Mémoire du calcul, gardée d'un mot de passe à l'autre et effacée après chacun.
/// La rendre à chaque fois coûterait au noyau autant de retraits que de pages.
#[derive(Default)]
pub(crate) struct Atelier(Vec<Block>);

fn deriver(mot: &[u8], sel: &[u8; 16], cout: Cout, atelier: &mut Atelier) -> Resultat<Cle> {
    if !cout.admis() {
        return Err(Refus::Illisible);
    }
    let p = Params::new(cout.memoire_kio, cout.passes, cout.voies, Some(32)).map_err(|_| Refus::Illisible)?;
    let n = p.block_count();
    let blocs = &mut atelier.0;
    blocs.try_reserve_exact(n.saturating_sub(blocs.len())).map_err(|_| Refus::Memoire)?;
    blocs.resize(n.max(blocs.len()), Block::default());
    let blocs = &mut blocs[..n];
    let mut sortie = Zeroizing::new([0; 32]);
    let r = Argon2::new(Algorithm::Argon2id, Version::V0x13, p).hash_password_into_with_memory(mot, sel, &mut *sortie, &mut *blocs);
    for b in blocs {
        b.zeroize();
    }
    r.map_err(|_| Refus::Saisie)?;
    Ok(sortie)
}

/// Ce qu'un mot de passe prouvé permet : fermer et ouvrir l'enveloppe qui lui revient.
#[derive(Clone)]
pub(crate) struct Scelleur {
    pub cout: Cout,
    pub sel: [u8; 16],
    pub cle: Cle,
}

fn separer(mot: &[u8], sel: [u8; 16], cout: Cout, atelier: &mut Atelier) -> Resultat<([u8; 32], Scelleur)> {
    let r = deriver(mot, &sel, cout, atelier)?;
    let preuve = *coffre::deriver(&*r, &[], b"preuve du mot de passe");
    Ok((preuve, Scelleur { cout, sel, cle: coffre::deriver(&*r, &[], b"enveloppe du mot de passe") }))
}

impl Empreinte {
    pub fn neuve(mot: &[u8], sel: [u8; 16], cout: Cout, atelier: &mut Atelier) -> Resultat<(Self, Scelleur)> {
        if !(MOT_DE_PASSE_MIN..=MOT_DE_PASSE_MAX).contains(&mot.len()) || sel == [0; 16] {
            return Err(Refus::Saisie);
        }
        let (valeur, s) = separer(mot, sel, cout, atelier)?;
        Ok((Self { cout, sel, valeur }, s))
    }
    /// `None` : le mot de passe est faux.
    pub fn correspond(&self, mot: &[u8], atelier: &mut Atelier) -> Resultat<Option<Scelleur>> {
        if mot.len() > MOT_DE_PASSE_MAX {
            return Ok(None);
        }
        let (v, s) = separer(mot, self.sel, self.cout, atelier)?;
        Ok(bool::from(v.ct_eq(&self.valeur)).then_some(s))
    }
}
/// Clé d'une enveloppe fermée avec un mot de passe remplacé depuis.
pub(crate) fn sceller(mot: &[u8], sel: [u8; 16], cout: Cout, atelier: &mut Atelier) -> Resultat<Cle> {
    if mot.len() > MOT_DE_PASSE_MAX {
        return Err(Refus::Echec);
    }
    separer(mot, sel, cout, atelier).map(|(_, s)| s.cle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valeur donnée par la bibliothèque C de référence (argon2-cffi), mêmes réglages.
    #[test]
    fn vecteur_de_reference() {
        let mut a = Atelier::default();
        // Deux fois : la mémoire gardée ne change pas le résultat, et ne garde rien.
        for _ in 0..2 {
            let v = deriver(b"mot de passe a", &[7; 16], Cout::ORDINAIRE, &mut a).unwrap();
            let hexa: alloc::string::String = v.iter().map(|o| alloc::format!("{o:02x}")).collect();
            assert_eq!(hexa, "dc7590fbaecf7db43660a07ebeb44d0bbc33fa66b52e36546683aadbc6a8cb5b");
            assert!(a.0.len() == 65_536 && a.0.iter().all(|b| b.as_ref().iter().all(|m| *m == 0)));
        }
    }
    #[test]
    fn cout_borne() {
        for c in [(65_537, 3, 4), (0, 3, 4), (64, 0, 1), (64, 11, 1), (64, 1, 0), (64, 1, 5), (31, 1, 4)] {
            let c = Cout { memoire_kio: c.0, passes: c.1, voies: c.2 };
            assert_eq!(deriver(b"mot de passe a", &[7; 16], c, &mut Atelier::default()).err(), Some(Refus::Illisible));
        }
    }
}
