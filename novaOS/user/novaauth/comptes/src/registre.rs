// SPDX-License-Identifier: MIT
//! Règles : qui peut faire quoi, et les sessions ouvertes. Chaque changement est
//! écrit puis confirmé sur le support avant de prendre effet.
use crate::{
    Id, Refus, Resultat,
    etat::{Action, Compte, Etat, Evenement, GROUPES_MAX, Groupe, Statut, UTILISATEURS_MAX, nom_valide},
    magasin::{self, Support},
    mot_de_passe::{Atelier, Cout, Empreinte},
};
use alloc::{string::String, vec::Vec};
use subtle::ConstantTimeEq;

pub const SESSIONS_MAX: usize = 8;
/// Essais sans attente, puis une seconde, doublée à chaque essai manqué.
const ESSAIS_LIBRES: u32 = 3;
const ATTENTE_MAX_MS: u64 = 300_000;
const RETARD_MAX: usize = 32;

/// Ce que l'appelant fournit à chaque demande.
pub trait Sources {
    /// Aléa du noyau, prêt.
    fn alea(&mut self) -> [u8; 16];
    /// Millisecondes depuis le démarrage, jamais en arrière.
    fn instant(&mut self) -> u64;
    /// Heure de la machine, ou zéro.
    fn heure(&mut self) -> u64;
}

/// Preuve d'une session, à garder par le programme qui l'a ouverte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Jeton(Id);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identite {
    pub id: Id,
    pub nom: String,
    pub administrateur: bool,
    /// Principal en premier.
    pub groupes: Vec<String>,
}

struct Session {
    jeton: Id,
    compte: Id,
    epoque: u64,
    verrouillee: bool,
}

#[derive(Clone, Copy)]
struct Essais {
    /// Zéro : noms inconnus, comptés ensemble.
    compte: Id,
    manques: u32,
    a_noter: u32,
    libre: u64,
}

pub struct Registre<S: Support> {
    support: S,
    etat: Etat,
    generation: u64,
    cout: Cout,
    atelier: Atelier,
    sessions: Vec<Session>,
    essais: Vec<Essais>,
    /// Traces sans support présent, jointes à la prochaine écriture.
    retard: Vec<Evenement>,
    ferme: bool,
    pub repris: bool,
}

impl<S: Support> Registre<S> {
    pub fn ouvrir(mut support: S, cout: Cout) -> Resultat<Self> {
        let lu = magasin::lire(&mut support)?;
        Ok(Self {
            support, etat: lu.etat, generation: lu.generation, cout, atelier: Atelier::default(), sessions: Vec::new(), essais: Vec::new(),
            retard: Vec::new(), ferme: false, repris: lu.repris,
        })
    }
    /// Aucun compte : le premier peut être créé, et rien d'autre.
    pub fn vierge(&self) -> bool {
        !self.ferme && self.etat.comptes.is_empty()
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn rendre(self) -> S {
        self.support
    }
    pub fn support(&self) -> &S {
        &self.support
    }
    /// Faux après une écriture non confirmée : il faut relire le support.
    pub fn sur(&self) -> bool {
        !self.ferme
    }

    fn changer(&mut self, f: impl FnOnce(&mut Etat) -> Resultat<()>) -> Resultat<()> {
        if self.ferme {
            return Err(Refus::Incertain);
        }
        let mut neuf = self.etat.clone();
        f(&mut neuf)?;
        let g = self.generation.checked_add(1).ok_or(Refus::Plein)?;
        if let Err(e) = magasin::publier(&mut self.support, &neuf, g) {
            if e == Refus::Incertain {
                self.ferme = true;
                self.sessions.clear();
            }
            return Err(e);
        }
        (self.etat, self.generation) = (neuf, g);
        // Une époque dépassée ferme les sessions, celle de l'auteur comprise.
        let etat = &self.etat;
        self.sessions.retain(|s| etat.compte(s.compte).is_some_and(|c| c.statut == Statut::Actif && c.epoque == s.epoque));
        Ok(())
    }

    fn session(&self, j: &Jeton) -> Resultat<usize> {
        if self.ferme {
            return Err(Refus::Incertain);
        }
        self.sessions.iter().position(|s| s.jeton.ct_eq(&j.0).into()).ok_or(Refus::Interdit)
    }
    fn auteur(&self, j: &Jeton) -> Resultat<&Compte> {
        let s = &self.sessions[self.session(j)?];
        if s.verrouillee {
            return Err(Refus::Interdit);
        }
        self.etat.compte(s.compte).ok_or(Refus::Interdit)
    }
    fn administrateur(&self, j: &Jeton) -> Resultat<Id> {
        let c = self.auteur(j)?;
        if c.administrateur { Ok(c.id) } else { Err(Refus::Interdit) }
    }

    /// Une seule fois par support : après, il y a toujours un administrateur. Rend
    /// sa session : celui qui vient de choisir le mot de passe n'a pas à le prouver.
    pub fn premier_compte(&mut self, nom: &str, mot: &[u8], src: &mut impl Sources) -> Resultat<Jeton> {
        if !self.vierge() {
            return Err(if self.ferme { Refus::Incertain } else { Refus::Interdit });
        }
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        let e = Empreinte::neuve(mot, src.alea(), self.cout, &mut self.atelier)?;
        let (domaine, id, groupe, heure) = (src.alea(), src.alea(), src.alea(), src.heure());
        self.changer(|s| {
            s.domaine = domaine;
            s.groupes.push(Groupe { id: groupe, nom: nom.into(), membres: Vec::new() });
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur: true, groupe, epoque: 1, empreinte: Some(e) });
            s.noter(Evenement { heure, action: Action::PremierCompte, auteur: id, cible: id, nombre: 1 });
            Ok(())
        })?;
        // Cette seconde écriture remplace l'emplacement neuf : l'autre abîmé, il
        // permettrait sinon un nouveau premier compte.
        self.tracer(Action::Ouvrir, id, id, heure, |_| Ok(()))?;
        self.ouvrir_session(id, src)
    }
    /// Session d'un compte dont la preuve et la trace sont déjà faites.
    fn ouvrir_session(&mut self, id: Id, src: &mut impl Sources) -> Resultat<Jeton> {
        let epoque = self.etat.compte(id).ok_or(Refus::Interdit)?.epoque;
        let jeton = src.alea();
        self.sessions.push(Session { jeton, compte: id, epoque, verrouillee: false });
        Ok(Jeton(jeton))
    }

    /// Même travail et même réponse que le compte existe ou non.
    fn verifier(&mut self, compte: Option<Id>, mot: &[u8], src: &mut impl Sources) -> Resultat<Id> {
        let cle = compte.unwrap_or_default();
        let maintenant = src.instant();
        let i = match self.essais.iter().position(|e| e.compte == cle) {
            Some(i) => i,
            None => {
                self.essais.push(Essais { compte: cle, manques: 0, a_noter: 0, libre: 0 });
                self.essais.len() - 1
            }
        };
        if maintenant < self.essais[i].libre {
            return Err(Refus::Patienter(self.essais[i].libre - maintenant));
        }
        let c = compte.and_then(|id| self.etat.compte(id));
        let bon = match c.and_then(|c| c.empreinte.as_ref()) {
            Some(e) => e.correspond(mot, &mut self.atelier)?,
            None => {
                let leurre = Empreinte { cout: self.cout, sel: [1; 16], valeur: [0; 32] };
                leurre.correspond(mot, &mut self.atelier)?;
                false
            }
        };
        if let Some(c) = c.filter(|c| bon && c.statut == Statut::Actif) {
            let id = c.id;
            let e = &mut self.essais[i];
            (e.manques, e.libre) = (0, 0);
            return Ok(id);
        }
        // Compté à la fin du calcul : l'attente ne se confond pas avec lui.
        let fin = src.instant();
        let e = &mut self.essais[i];
        e.manques = e.manques.saturating_add(1);
        e.a_noter = e.a_noter.saturating_add(1);
        if let Some(n) = e.manques.checked_sub(ESSAIS_LIBRES) {
            e.libre = fin + (1000 << n.min(20)).min(ATTENTE_MAX_MS);
        }
        Err(Refus::Echec)
    }
    /// Essais manqués en attente, joints à la prochaine écriture acceptée : un
    /// inconnu devant le clavier ne peut pas user le support.
    fn essais_a_noter(&self, heure: u64) -> Vec<Evenement> {
        self.essais.iter().filter(|e| e.a_noter != 0).map(|e| Evenement {
            heure, action: Action::EssaisManques, auteur: [0; 16], cible: e.compte, nombre: e.a_noter,
        }).collect()
    }
    fn tracer(&mut self, action: Action, auteur: Id, cible: Id, heure: u64, f: impl FnOnce(&mut Etat) -> Resultat<()>) -> Resultat<()> {
        let manques = self.essais_a_noter(heure);
        let retard = self.retard.clone();
        self.changer(|s| {
            f(s)?;
            retard.into_iter().for_each(|e| s.noter(e));
            manques.into_iter().for_each(|e| s.noter(e));
            s.noter(Evenement { heure, action, auteur, cible, nombre: 1 });
            Ok(())
        })?;
        self.essais.iter_mut().for_each(|e| e.a_noter = 0);
        self.retard.clear();
        Ok(())
    }
    /// Trace d'une session. Sans support, elle attend : retirer la clé ne doit ni
    /// empêcher de verrouiller, ni enfermer dehors celui qui a le bon mot de passe.
    fn tracer_session(&mut self, action: Action, id: Id, present: bool, src: &mut impl Sources) -> Resultat<()> {
        let heure = src.heure();
        if present {
            return self.tracer(action, id, id, heure, |_| Ok(()));
        }
        if self.retard.len() < RETARD_MAX {
            self.retard.push(Evenement { heure, action, auteur: id, cible: id, nombre: 1 });
        }
        Ok(())
    }

    pub fn connecter(&mut self, nom: &str, mot: &[u8], src: &mut impl Sources) -> Resultat<Jeton> {
        if self.ferme {
            return Err(Refus::Incertain);
        }
        if self.sessions.len() == SESSIONS_MAX {
            return Err(Refus::Plein);
        }
        let cible = self.etat.nomme(nom).map(|c| c.id);
        let id = self.verifier(cible, mot, src)?;
        let heure = src.heure();
        // Pas de session sans sa trace.
        self.tracer(Action::Ouvrir, id, id, heure, |_| Ok(()))?;
        self.ouvrir_session(id, src)
    }
    /// Le verrou prend effet même si sa trace ne peut pas être écrite.
    pub fn verrouiller(&mut self, j: &Jeton, present: bool, src: &mut impl Sources) -> Resultat<()> {
        let i = self.session(j)?;
        if self.sessions[i].verrouillee {
            return Ok(());
        }
        self.sessions[i].verrouillee = true;
        let id = self.sessions[i].compte;
        self.tracer_session(Action::Verrouiller, id, present, src)
    }
    /// `present` : le support est là. Sinon la trace attend la prochaine écriture.
    pub fn deverrouiller(&mut self, j: &Jeton, mot: &[u8], present: bool, src: &mut impl Sources) -> Resultat<()> {
        let i = self.session(j)?;
        if !self.sessions[i].verrouillee {
            return Err(Refus::Interdit);
        }
        let id = self.verifier(Some(self.sessions[i].compte), mot, src)?;
        self.tracer_session(Action::Deverrouiller, id, present, src)?;
        let i = self.session(j)?;
        self.sessions[i].verrouillee = false;
        Ok(())
    }
    /// La session est fermée même si sa trace ne peut pas être écrite.
    pub fn deconnecter(&mut self, j: &Jeton, present: bool, src: &mut impl Sources) -> Resultat<()> {
        let i = self.session(j)?;
        let id = self.sessions.remove(i).compte;
        self.tracer_session(Action::Fermer, id, present, src)
    }

    fn identite(&self, c: &Compte) -> Identite {
        Identite {
            id: c.id, nom: c.nom.clone(), administrateur: c.administrateur,
            groupes: self.etat.groupes_de(c.id).map(|g| g.nom.clone()).collect(),
        }
    }
    pub fn qui(&self, j: &Jeton) -> Resultat<Identite> {
        self.auteur(j).map(|c| self.identite(c))
    }
    /// Groupes du compte de cette session, principal en premier.
    pub fn groupes_de_session(&self, j: &Jeton) -> Resultat<Vec<(Id, String)>> {
        let c = self.auteur(j)?;
        Ok(self.etat.groupes_de(c.id).map(|g| (g.id, g.nom.clone())).collect())
    }
    /// Un autre compte n'est visible que d'un administrateur.
    pub fn consulter(&self, j: &Jeton, nom: &str) -> Resultat<Identite> {
        let c = self.auteur(j)?;
        if c.nom != nom && !c.administrateur {
            return Err(Refus::Interdit);
        }
        self.etat.nomme(nom).map(|c| self.identite(c)).ok_or(Refus::Absent)
    }
    /// Tout le registre, sans aucune empreinte accessible hors de ce module.
    pub fn etat(&self, j: &Jeton) -> Resultat<&Etat> {
        self.administrateur(j)?;
        Ok(&self.etat)
    }

    /// Crée aussi le groupe principal, du même nom, comme `useradd` ailleurs.
    pub fn creer(&mut self, j: &Jeton, nom: &str, mot: &[u8], administrateur: bool, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        if self.etat.nomme(nom).is_some() || self.etat.groupe_nomme(nom).is_some() {
            return Err(Refus::Existe);
        }
        if self.etat.comptes.len() == UTILISATEURS_MAX || self.etat.groupes.len() == GROUPES_MAX {
            return Err(Refus::Plein);
        }
        let e = Empreinte::neuve(mot, src.alea(), self.cout, &mut self.atelier)?;
        let (id, groupe, heure) = (src.alea(), src.alea(), src.heure());
        self.tracer(Action::Creer, auteur, id, heure, |s| {
            s.groupes.push(Groupe { id: groupe, nom: nom.into(), membres: Vec::new() });
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur, groupe, epoque: 1, empreinte: Some(e) });
            Ok(())
        })
    }
    /// Avant de demander un mot de passe : refus que `creer` rendrait de toute façon.
    pub fn creation_possible(&self, j: &Jeton, nom: &str) -> Resultat<()> {
        self.administrateur(j)?;
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        if self.etat.nomme(nom).is_some() || self.etat.groupe_nomme(nom).is_some() { Err(Refus::Existe) } else { Ok(()) }
    }
    fn cible(&self, nom: &str) -> Resultat<Id> {
        self.etat.nomme(nom).map(|c| c.id).ok_or(Refus::Absent)
    }
    /// Modifie un compte et ferme ses sessions.
    fn retoucher(&mut self, action: Action, auteur: Id, id: Id, src: &mut impl Sources, f: impl FnOnce(&mut Compte)) -> Resultat<()> {
        self.tracer(action, auteur, id, src.heure(), |s| {
            let c = s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?;
            c.epoque = c.epoque.checked_add(1).ok_or(Refus::Plein)?;
            f(c);
            if s.administrateurs() == 0 { Err(Refus::EnUsage) } else { Ok(()) }
        })
    }
    pub fn supprimer(&mut self, j: &Jeton, nom: &str, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.cible(nom)?;
        self.tracer(Action::Supprimer, auteur, id, src.heure(), |s| {
            let c = s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?;
            let propre = core::mem::take(&mut c.groupe);
            (c.statut, c.administrateur, c.empreinte) = (Statut::Supprime, false, None);
            s.groupes.iter_mut().for_each(|g| g.membres.retain(|m| *m != id));
            // Son groupe principal part avec lui, sauf si quelqu'un s'en sert.
            let pris = s.comptes.iter().any(|c| c.groupe == propre);
            s.groupes.retain(|g| g.id != propre || pris || !g.membres.is_empty());
            if s.administrateurs() == 0 { Err(Refus::EnUsage) } else { Ok(()) }
        })
    }
    pub fn suspendre(&mut self, j: &Jeton, nom: &str, suspendu: bool, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.cible(nom)?;
        let (action, statut) = if suspendu { (Action::Suspendre, Statut::Suspendu) } else { (Action::Reactiver, Statut::Actif) };
        self.retoucher(action, auteur, id, src, |c| c.statut = statut)
    }
    /// Son propre mot de passe : l'ancien est redemandé, et toutes ses sessions
    /// se ferment. Celle qui a donné la preuve est remplacée par la session rendue.
    pub fn changer_mot_de_passe(&mut self, j: &Jeton, ancien: &[u8], neuf: &[u8], src: &mut impl Sources) -> Resultat<Jeton> {
        let id = self.auteur(j)?.id;
        self.verifier(Some(id), ancien, src)?;
        let e = Empreinte::neuve(neuf, src.alea(), self.cout, &mut self.atelier)?;
        self.retoucher(Action::MotDePasse, id, id, src, |c| c.empreinte = Some(e))?;
        self.ouvrir_session(id, src)
    }
    /// Mot de passe d'un autre, par un administrateur qui redonne le sien.
    pub fn imposer_mot_de_passe(&mut self, j: &Jeton, le_sien: &[u8], nom: &str, neuf: &[u8], src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.cible(nom)?;
        self.verifier(Some(auteur), le_sien, src)?;
        let e = Empreinte::neuve(neuf, src.alea(), self.cout, &mut self.atelier)?;
        self.retoucher(Action::MotDePasse, auteur, id, src, |c| c.empreinte = Some(e))
    }

    pub fn creer_groupe(&mut self, j: &Jeton, nom: &str, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        if self.etat.groupe_nomme(nom).is_some() {
            return Err(Refus::Existe);
        }
        if self.etat.groupes.len() == GROUPES_MAX {
            return Err(Refus::Plein);
        }
        let id = src.alea();
        self.tracer(Action::CreerGroupe, auteur, id, src.heure(), |s| {
            s.groupes.push(Groupe { id, nom: nom.into(), membres: Vec::new() });
            Ok(())
        })
    }
    pub fn supprimer_groupe(&mut self, j: &Jeton, nom: &str, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.etat.groupe_nomme(nom).ok_or(Refus::Absent)?.id;
        if self.etat.comptes.iter().any(|c| c.groupe == id) {
            return Err(Refus::EnUsage);
        }
        self.tracer(Action::SupprimerGroupe, auteur, id, src.heure(), |s| {
            // Les membres perdent ce droit tout de suite.
            let membres = s.groupe(id).map(|g| g.membres.clone()).unwrap_or_default();
            s.groupes.retain(|g| g.id != id);
            s.comptes.iter_mut().filter(|c| membres.contains(&c.id)).for_each(|c| c.epoque += 1);
            Ok(())
        })
    }
    pub fn membre(&mut self, j: &Jeton, nom: &str, groupe: &str, ajouter: bool, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.cible(nom)?;
        let g = self.etat.groupe_nomme(groupe).ok_or(Refus::Absent)?;
        let (gid, present) = (g.id, g.membres.contains(&id));
        if self.etat.compte(id).is_some_and(|c| c.groupe == gid) {
            return Err(Refus::EnUsage);
        }
        if present == ajouter {
            return Err(if ajouter { Refus::Existe } else { Refus::Absent });
        }
        let action = if ajouter { Action::AjouterMembre } else { Action::RetirerMembre };
        self.tracer(action, auteur, id, src.heure(), |s| {
            let g = s.groupes.iter_mut().find(|g| g.id == gid).ok_or(Refus::Absent)?;
            if ajouter {
                g.membres.push(id);
            } else {
                g.membres.retain(|m| *m != id);
                s.comptes.iter_mut().filter(|c| c.id == id).for_each(|c| c.epoque += 1);
            }
            Ok(())
        })
    }
}
