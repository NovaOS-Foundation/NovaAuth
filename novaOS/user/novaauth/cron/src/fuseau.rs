// SPDX-License-Identifier: MIT
//! Heure d'un autre lieu, pour `CRON_TZ`. Un nom est cherché dans la table de l'IANA, puis lu
//! comme une règle POSIX (« CET-1CEST,M3.5.0,M10.5.0/3 »). Inconnu, il vaut UTC, comme avec la
//! bibliothèque C de Linux.
//!
//! `fuseaux.txt` vient du domaine public : pour chaque nom de tzdata, sa règle en vigueur.
//! Les anciennes règles n'y sont pas, cron n'en a jamais besoin.

const NOMS: &str = include_str!("fuseaux.txt");
const JOUR: i64 = 86_400;

/// Date et heure telles que cron les compare, comptées comme `struct tm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    pub annee: i64,
    /// De 1 à 12.
    pub mois: u32,
    pub jour: u32,
    /// Dimanche est 0.
    pub semaine: u32,
    pub heure: u32,
    pub minute: u32,
    pub seconde: u32,
}

/// Jours depuis 1970 du premier jour d'un mois du calendrier grégorien.
fn jours(annee: i64, mois: u32) -> i64 {
    // L'année commence en mars : le jour bissextile vient en dernier.
    let (a, m) = if mois > 2 { (annee, mois - 3) } else { (annee - 1, mois + 9) };
    365 * a + a.div_euclid(4) - a.div_euclid(100) + a.div_euclid(400) + i64::from((153 * m + 2) / 5) - 719_468
}
fn bissextile(a: i64) -> bool {
    a % 4 == 0 && a % 100 != 0 || a % 400 == 0
}

/// Date civile d'un nombre de secondes depuis 1970, sans fuseau.
pub fn date(secondes: i64) -> Date {
    let (n, reste) = (secondes.div_euclid(JOUR), secondes.rem_euclid(JOUR) as u32);
    let mut annee = 1970 + n.div_euclid(366);
    while jours(annee + 1, 1) <= n {
        annee += 1;
    }
    let mut mois = 12;
    while jours(annee, mois) > n {
        mois -= 1;
    }
    Date {
        annee,
        mois,
        jour: (n - jours(annee, mois)) as u32 + 1,
        semaine: (n + 4).rem_euclid(7) as u32,
        heure: reste / 3600,
        minute: reste / 60 % 60,
        seconde: reste % 60,
    }
}

#[derive(Clone, Copy)]
enum Quand {
    /// De 1 à 365, sans jamais compter le 29 février.
    Julien(i64),
    /// De 0 à 365.
    Rang(i64),
    Mois(u32, i64, i64),
}
/// Jour d'un changement d'heure, et l'heure locale d'avant le changement.
#[derive(Clone, Copy)]
struct Bascule(Quand, i64);
impl Bascule {
    /// Secondes locales depuis 1970.
    fn en(&self, annee: i64) -> i64 {
        let janvier = jours(annee, 1);
        let jour = match self.0 {
            Quand::Julien(n) => janvier + n - 1 + i64::from(n >= 60 && bissextile(annee)),
            Quand::Rang(n) => janvier + n,
            Quand::Mois(m, semaine, jour) => {
                let premier = jours(annee, m);
                let suivant = if m == 12 { jours(annee + 1, 1) } else { jours(annee, m + 1) };
                let mut j = premier + (jour - (premier + 4)).rem_euclid(7) + 7 * (semaine - 1);
                while j >= suivant {
                    j -= 7;
                }
                j
            }
        };
        jour * JOUR + self.1
    }
}

/// Décalages en secondes à l'est de Greenwich.
#[derive(Clone, Copy)]
struct Regle {
    hiver: i64,
    ete: Option<(i64, Bascule, Bascule)>,
}

struct Lecture<'a>(&'a [u8]);
impl Lecture<'_> {
    fn prendre(&mut self, c: u8) -> bool {
        let oui = self.0.first() == Some(&c);
        self.0 = &self.0[usize::from(oui)..];
        oui
    }
    fn nom(&mut self) -> Option<()> {
        let n = if self.prendre(b'<') {
            let n = self.0.iter().position(|&c| c == b'>')?;
            self.0[..n].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-')).then_some(())?;
            self.0 = &self.0[n + 1..];
            return (n >= 3).then_some(());
        } else {
            self.0.iter().take_while(|c| c.is_ascii_alphabetic()).count()
        };
        self.0 = &self.0[n..];
        (n >= 3).then_some(())
    }
    fn nombre(&mut self, max: i64) -> Option<i64> {
        let n = self.0.iter().take_while(|c| c.is_ascii_digit()).count();
        let v = self.0[..n].iter().fold(0i64, |v, c| v.saturating_mul(10).saturating_add((c - b'0').into()));
        self.0 = &self.0[n..];
        (n != 0 && v <= max).then_some(v)
    }
    /// « hh[:mm[:ss]] » avec un signe.
    fn duree(&mut self, max: i64) -> Option<i64> {
        let signe = if self.prendre(b'-') { -1 } else { 1 };
        if signe == 1 {
            self.prendre(b'+');
        }
        let mut s = self.nombre(max)? * 3600;
        if self.prendre(b':') {
            s += self.nombre(59)? * 60;
            if self.prendre(b':') {
                s += self.nombre(59)?;
            }
        }
        Some(signe * s)
    }
    fn bascule(&mut self) -> Option<Bascule> {
        let quand = if self.prendre(b'J') {
            Quand::Julien(self.nombre(365).filter(|n| *n != 0)?)
        } else if self.prendre(b'M') {
            let m = self.nombre(12).filter(|n| *n != 0)?;
            self.prendre(b'.').then_some(())?;
            let s = self.nombre(5).filter(|n| *n != 0)?;
            self.prendre(b'.').then_some(())?;
            Quand::Mois(m as u32, s, self.nombre(6)?)
        } else {
            Quand::Rang(self.nombre(365)?)
        };
        Some(Bascule(quand, if self.prendre(b'/') { self.duree(167)? } else { 7200 }))
    }
}

impl Regle {
    fn lire(texte: &[u8]) -> Option<Self> {
        let mut l = Lecture(texte);
        l.nom()?;
        let hiver = -l.duree(24)?;
        if l.0.is_empty() {
            return Some(Self { hiver, ete: None });
        }
        l.nom()?;
        let ete = if matches!(l.0.first(), None | Some(b',')) { hiver + 3600 } else { -l.duree(24)? };
        let (debut, fin) = if l.0.is_empty() {
            // Sans règle, celle des États-Unis.
            (Bascule(Quand::Mois(3, 2, 0), 7200), Bascule(Quand::Mois(11, 1, 0), 7200))
        } else {
            l.prendre(b',').then_some(())?;
            let debut = l.bascule()?;
            l.prendre(b',').then_some(())?;
            (debut, l.bascule()?)
        };
        l.0.is_empty().then_some(Self { hiver, ete: Some((ete, debut, fin)) })
    }
    fn decalage(&self, utc: i64) -> i64 {
        let Some((ete, debut, fin)) = self.ete else { return self.hiver };
        let annee = date(utc + self.hiver).annee;
        let (a, b) = (debut.en(annee) - self.hiver, fin.en(annee) - ete);
        let en_ete = if a <= b { a <= utc && utc < b } else { !(b <= utc && utc < a) };
        if en_ete { ete } else { self.hiver }
    }
}

/// Date locale dans le fuseau `tz`, d'une heure UTC en secondes.
pub fn locale(tz: &[u8], utc: i64) -> Date {
    let tz = tz.strip_prefix(b":").unwrap_or(tz);
    let connu = NOMS.lines().filter_map(|l| l.split_once(' ')).find(|(n, _)| n.as_bytes() == tz);
    let regle = connu.map_or(tz, |(_, r)| r.as_bytes());
    date(utc + Regle::lire(regle).map_or(0, |r| r.decalage(utc)))
}
