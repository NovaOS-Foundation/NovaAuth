// SPDX-License-Identifier: MIT
//! Deux emplacements écrits à tour de rôle. Une coupure n'abîme que le plus
//! ancien : le registre relu est l'ancien entier ou le nouveau entier.
use crate::{Etat, Refus, Resultat};
use alloc::{vec, vec::Vec};
use sha2::{Digest, Sha256};

/// Octets d'un emplacement, multiple de 4096.
pub const EMPLACEMENT: usize = 256 * 1024;
const MAGIE: &[u8; 8] = b"NVCPT005";
/// Magie, génération, longueur, empreinte.
const ENTETE: usize = 8 + 8 + 4 + 32;

/// Partition des comptes. `ecrire` ne rend `Ok` qu'après vidage et relecture
/// identique de tout ce qui porte le registre dans l'emplacement.
pub trait Support {
    fn lire(&mut self, emplacement: usize, octets: &mut [u8]) -> Resultat<()>;
    fn ecrire(&mut self, emplacement: usize, octets: &[u8]) -> Resultat<()>;
    /// Faux tant que le support est retiré.
    fn present(&self) -> bool {
        true
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lu {
    pub etat: Etat,
    pub generation: u64,
    /// L'autre emplacement est illisible : une écriture a été coupée.
    pub repris: bool,
}

fn empreinte(generation: u64, corps: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NovaAuth/comptes/5");
    h.update(generation.to_le_bytes());
    h.update((corps.len() as u64).to_le_bytes());
    h.update(corps);
    h.finalize().into()
}

fn composer(etat: &Etat, generation: u64) -> Resultat<Vec<u8>> {
    let corps = etat.ecrire();
    if ENTETE + corps.len() > EMPLACEMENT {
        return Err(Refus::Plein);
    }
    let mut v = Vec::with_capacity(EMPLACEMENT);
    v.extend(MAGIE);
    v.extend(generation.to_le_bytes());
    v.extend((corps.len() as u32).to_le_bytes());
    v.extend(empreinte(generation, &corps));
    v.extend(corps);
    v.resize(EMPLACEMENT, 0);
    Ok(v)
}

/// Contenu d'une partition neuve, posé par le constructeur de la clé : elle seule
/// permet le premier compte. Une partition vide ou effacée est refusée.
pub fn image_vierge() -> Vec<u8> {
    let mut v = composer(&Etat::default(), 0).expect("registre vide");
    v.resize(2 * EMPLACEMENT, 0);
    v
}

fn ouvrir(b: &[u8]) -> Resultat<(u64, Etat)> {
    let mauvais = Refus::Illisible;
    if b.len() != EMPLACEMENT || &b[..8] != MAGIE {
        return Err(mauvais);
    }
    let generation = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let n = u32::from_le_bytes(b[16..20].try_into().unwrap()) as usize;
    let corps = b[ENTETE..].get(..n).ok_or(mauvais)?;
    if empreinte(generation, corps)[..] != b[20..ENTETE] {
        return Err(mauvais);
    }
    let etat = Etat::relire(corps)?;
    // Le registre vide n'existe qu'à la génération zéro.
    if etat.comptes.is_empty() != (generation == 0) {
        return Err(mauvais);
    }
    Ok((generation, etat))
}

pub fn lire(s: &mut impl Support) -> Resultat<Lu> {
    let mut lus: [Option<(u64, Etat)>; 2] = [None, None];
    let mut vides = [false; 2];
    let mut b = vec![0; EMPLACEMENT];
    for i in 0..2 {
        s.lire(i, &mut b)?;
        vides[i] = b.iter().all(|o| *o == 0);
        lus[i] = ouvrir(&b).ok();
        // La parité dit où chaque génération a été écrite.
        if lus[i].as_ref().is_some_and(|(g, _)| g % 2 != i as u64) {
            return Err(Refus::Illisible);
        }
    }
    let [a, b] = lus;
    let (choisi, autre, autre_vide) = match (a, b) {
        (None, None) if vides == [true; 2] => return Err(Refus::NonPrepare),
        (None, None) => return Err(Refus::Illisible),
        (Some(a), None) => (a, None, vides[1]),
        (None, Some(b)) => (b, None, vides[0]),
        (Some(a), Some(b)) if a.0 > b.0 => (a, Some(b.0), false),
        (Some(a), Some(b)) => (b, Some(a.0), false),
    };
    // Une génération zéro à côté d'un emplacement abîmé n'est pas un support
    // neuf si un compte a pu y être écrit : seul un premier essai coupé l'est,
    // et il n'a jamais été annoncé réussi.
    if autre.is_some_and(|g| g + 1 != choisi.0) {
        return Err(Refus::Illisible);
    }
    // Un emplacement vide n'est normal qu'avant la première écriture.
    if autre_vide && choisi.0 != 0 {
        return Err(Refus::Illisible);
    }
    Ok(Lu { etat: choisi.1, generation: choisi.0, repris: autre.is_none() && !autre_vide })
}

pub(crate) fn publier(s: &mut impl Support, etat: &Etat, generation: u64) -> Resultat<()> {
    if !etat.coherent() || etat.comptes.is_empty() {
        return Err(Refus::Interdit);
    }
    let b = composer(etat, generation)?;
    // Passé ce point, seule une relecture dirait lequel des deux est en place.
    s.ecrire((generation % 2) as usize, &b).map_err(|_| Refus::Incertain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `boot/novalogs/cle.py` pose la même partition et contrôle la même empreinte.
    #[test]
    fn partition_neuve_de_la_cle() {
        let hexa: alloc::string::String = Sha256::digest(image_vierge()).iter().map(|o| alloc::format!("{o:02x}")).collect();
        assert_eq!(hexa, "a08d0821cacff96b8fa33837f9663538d51a52b3672f0ba7e4138c64c4b6d3e2");
    }
}
