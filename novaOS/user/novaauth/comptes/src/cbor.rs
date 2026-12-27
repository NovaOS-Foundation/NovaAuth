// SPDX-License-Identifier: MIT
//! La part de CBOR qu'utilise CTAP2 (CTAP 2.1 §8) : entiers, octets, textes, tableaux, tables
//! et booléens, de longueur définie. Ce que rend une clé de sécurité est hostile par défaut :
//! toute forme non canonique est refusée, rien n'est alloué d'après une longueur annoncée.
use alloc::vec::Vec;

/// CTAP 2.1 §8 : quatre niveaux au plus dans un message ; une attestation en ajoute.
const NIVEAUX: u8 = 8;

#[derive(Default)]
pub(crate) struct Ecrit(pub Vec<u8>);
impl Ecrit {
    fn tete(&mut self, genre: u8, n: usize) -> &mut Self {
        let g = genre << 5;
        match n {
            0..=23 => self.0.push(g | n as u8),
            24..=0xff => self.0.extend([g | 24, n as u8]),
            _ => {
                self.0.push(g | 25);
                self.0.extend(u16::try_from(n).expect("message court").to_be_bytes());
            }
        }
        self
    }
    pub fn entier(&mut self, n: i32) -> &mut Self {
        if n < 0 { self.tete(1, (-1 - n) as usize) } else { self.tete(0, n as usize) }
    }
    pub fn octets(&mut self, b: &[u8]) -> &mut Self {
        self.tete(2, b.len()).0.extend(b);
        self
    }
    pub fn texte(&mut self, s: &str) -> &mut Self {
        self.tete(3, s.len()).0.extend(s.as_bytes());
        self
    }
    pub fn tableau(&mut self, n: usize) -> &mut Self {
        self.tete(4, n)
    }
    pub fn table(&mut self, n: usize) -> &mut Self {
        self.tete(5, n)
    }
    pub fn vrai(&mut self) -> &mut Self {
        self.0.push(0xf5);
        self
    }
}

/// Clé d'une table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nom<'a> {
    N(i32),
    T(&'a str),
}

/// Ce qui reste à lire. `None` : forme refusée.
#[derive(Clone, Copy)]
pub(crate) struct Lu<'a>(pub &'a [u8]);
impl<'a> Lu<'a> {
    fn prendre(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    /// Genre et nombre joint, sous sa forme la plus courte.
    fn tete(&mut self) -> Option<(u8, u32)> {
        let t = self.prendre(1)?[0];
        let (n, min) = match t & 31 {
            n @ 0..=23 => (n.into(), 0),
            24 => (self.prendre(1)?[0].into(), 24),
            25 => (u16::from_be_bytes(self.prendre(2)?.try_into().ok()?).into(), 0x100),
            26 => (u32::from_be_bytes(self.prendre(4)?.try_into().ok()?), 0x1_0000),
            _ => return None,
        };
        // Les valeurs simples (genre 7) n'ont pas d'autre forme que la courte ici.
        (n >= min).then_some((t >> 5, n))
    }
    fn genre(&mut self, voulu: u8) -> Option<u32> {
        self.tete().filter(|(g, _)| *g == voulu).map(|(_, n)| n)
    }
    pub fn entier(&mut self) -> Option<i32> {
        let (g, n) = self.tete()?;
        let n = i32::try_from(n).ok()?;
        match g {
            0 => Some(n),
            1 => Some(-1 - n),
            _ => None,
        }
    }
    pub fn octets(&mut self) -> Option<&'a [u8]> {
        let n = self.genre(2)?;
        self.prendre(n as usize)
    }
    pub fn texte(&mut self) -> Option<&'a str> {
        let n = self.genre(3)?;
        core::str::from_utf8(self.prendre(n as usize)?).ok()
    }
    pub fn tableau(&mut self) -> Option<u32> {
        self.genre(4)
    }
    pub fn booleen(&mut self) -> Option<bool> {
        match self.prendre(1)?[0] {
            0xf4 => Some(false),
            0xf5 => Some(true),
            _ => None,
        }
    }
    /// Saute une valeur entière, quelle qu'elle soit.
    pub fn sauter(&mut self) -> Option<()> {
        self.sauter_a(NIVEAUX)
    }
    fn sauter_a(&mut self, niveaux: u8) -> Option<()> {
        let (g, n) = self.tete()?;
        match g {
            2 | 3 => self.prendre(n as usize).map(|_| ()),
            // Une longueur mensongère s'arrête à la fin des octets : chaque tour en lit un.
            4 | 5 => (0..u64::from(n) * u64::from(g - 3)).try_for_each(|_| self.sauter_a(niveaux.checked_sub(1)?)),
            6 => self.sauter_a(niveaux.checked_sub(1)?),
            _ => Some(()),
        }
    }
    /// Parcourt une table. `f` lit la valeur, et rend `None` pour refuser le tout. Une clé
    /// répétée ou hors d'ordre est refusée : deux lecteurs n'y verraient pas la même chose.
    pub fn table(&mut self, mut f: impl FnMut(Nom<'a>, &mut Self) -> Option<()>) -> Option<()> {
        let n = self.genre(5)?;
        let mut avant: &[u8] = &[];
        for _ in 0..n {
            let debut = self.0;
            let nom = match debut.first()? >> 5 {
                3 => Nom::T(self.texte()?),
                _ => Nom::N(self.entier()?),
            };
            let ecrit = &debut[..debut.len() - self.0.len()];
            // CTAP 2.1 §8 : genre d'abord, puis longueur, puis valeur.
            let rang = |b: &[u8]| (b.first().map(|t| t >> 5), b.len());
            if !avant.is_empty() && (rang(avant), avant) >= (rang(ecrit), ecrit) {
                return None;
            }
            avant = ecrit;
            f(nom, self)?;
        }
        Some(())
    }
}
