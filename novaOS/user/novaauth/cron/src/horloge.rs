// SPDX-License-Identifier: MIT
//! Boucle de cron : quelles minutes traiter quand l'heure avance, saute ou recule, et quelles
//! commandes y lancer. Mêmes seuils et mêmes attentes que `cron.c` de cronie.
//!
//! NovaOS n'a pas de fuseau : l'heure du PC est celle de la table. `CRON_TZ` seul en change.
use crate::{fuseau::{self, Date}, table::{Entree, valeur}};

const HEURE: i64 = 60;

/// Temps en minutes depuis 1970.
pub struct Horloge {
    /// Dernière minute traitée. N'avance pas tant que l'heure est revenue en arrière.
    virtuelle: i64,
    /// Minute du dernier réveil.
    reveil: i64,
    /// Attente en cours : heure lue la dernière fois, et secondes qui restent.
    sommeil: Option<(i64, i64)>,
    rattrapage: Rattrapage,
    /// Les dix secondes laissées aux commandes de la minute d'avant sont passées.
    repose: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rattrapage {
    Aucun,
    /// Quelques minutes de retard : chacune est traitée en entier.
    Tout,
    /// Jusqu'à trois heures : seulement les lignes à heure fixe.
    Fixes,
}

/// Minute à traiter. `libres` : les lignes dont la minute ou l'heure commence par « * ».
/// `fixes` : les autres.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Passage {
    pub minute: i64,
    pub libres: bool,
    pub fixes: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// Secondes à laisser passer, même si l'heure change entre-temps.
    Attendre(u64),
    Traiter(Passage),
}

impl Horloge {
    /// Cron part à la minute en cours, déjà passée pour lui : sa première est la suivante.
    pub fn partir(secondes: i64) -> Self {
        let m = secondes.div_euclid(60);
        Self { virtuelle: m, reveil: m, sommeil: None, rattrapage: Rattrapage::Aucun, repose: false }
    }

    /// Ce que cron fait à cette heure. `lances` : la dernière minute traitée a lancé des commandes.
    pub fn suite(&mut self, secondes: i64, lances: bool) -> Suite {
        if self.rattrapage != Rattrapage::Aucun {
            if lances && !self.repose {
                self.repose = true;
                return Suite::Attendre(10);
            }
            return Suite::Traiter(self.rattraper(secondes));
        }
        let m = secondes.div_euclid(60);
        loop {
            let attendre = self.attente(secondes);
            if attendre != 0 {
                return Suite::Attendre(attendre);
            }
            if m != self.reveil {
                break;
            }
        }
        self.reveil = m;
        let libres = Passage { minute: m, libres: true, fixes: false };
        match m - self.virtuelle {
            1..=5 => {
                self.rattrapage = Rattrapage::Tout;
                Suite::Traiter(self.rattraper(secondes))
            }
            n if n > 5 && n <= 3 * HEURE => {
                self.rattrapage = Rattrapage::Fixes;
                Suite::Traiter(libres)
            }
            n if n <= 0 && n >= -3 * HEURE => Suite::Traiter(libres),
            _ => {
                // L'heure a été changée : ce qui a été sauté n'est pas rattrapé.
                self.virtuelle = m;
                Suite::Traiter(Passage { minute: m, libres: true, fixes: true })
            }
        }
    }

    /// Traite la minute manquée suivante.
    fn rattraper(&mut self, secondes: i64) -> Passage {
        self.repose = false;
        self.virtuelle += 1;
        let tout = self.rattrapage == Rattrapage::Tout;
        // Un long rattrapage s'interrompt à chaque minute : les autres lignes ont leur tour.
        if self.virtuelle >= self.reveil || !tout && secondes.div_euclid(60) != self.reveil {
            self.rattrapage = Rattrapage::Aucun;
        }
        Passage { minute: self.virtuelle, libres: tout, fixes: true }
    }

    /// Secondes jusqu'à la minute suivante, zéro s'il est temps ou si l'heure a sauté.
    fn attente(&mut self, secondes: i64) -> u64 {
        let reste = match self.sommeil {
            Some((lu, reste)) => reste - (secondes - lu),
            None => Some((self.reveil + 1) * 60 - secondes).filter(|n| *n != 0).unwrap_or(1),
        };
        let attendre = (1..65).contains(&reste);
        self.sommeil = attendre.then_some((secondes, reste));
        if attendre { reste as u64 } else { 0 }
    }
}

/// La ligne est à lancer pendant ce passage.
pub fn due(e: &Entree, p: &Passage) -> bool {
    let secondes = (p.minute - e.retard) * 60;
    let d = match valeur(&e.environnement, "CRON_TZ").filter(|tz| !tz.is_empty()) {
        Some(tz) => fuseau::locale(tz, secondes),
        None => fuseau::date(secondes),
    };
    let libre = e.minute_libre || e.heure_libre;
    convient(e, &d) && if libre { p.libres } else { p.fixes }
}

fn convient(e: &Entree, d: &Date) -> bool {
    let bit = |champ: u64, n: u32| champ >> n & 1 != 0;
    let (jour, semaine) = (bit(e.jours, d.jour - 1), bit(e.semaine, d.semaine));
    bit(e.minutes, d.minute) && bit(e.heures, d.heure) && bit(e.mois, d.mois - 1)
        // Deux champs restreints : l'un ou l'autre suffit.
        && if e.jour_libre || e.semaine_libre { jour && semaine } else { jour || semaine }
}
