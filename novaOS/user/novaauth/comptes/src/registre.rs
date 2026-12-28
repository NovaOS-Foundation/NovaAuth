// SPDX-License-Identifier: MIT
//! Règles : qui peut faire quoi, et les sessions ouvertes. Chaque changement est
//! écrit puis confirmé sur le support avant de prendre effet.
use crate::{
    Id, Refus, Resultat,
    coffre::{self, Cle, Cles, Code, Coffre, Lien, Moyen, Parts},
    etat::{Action, Compte, DUREE_DEFAUT, DUREE_MAX, CLES_TOTAL, Etat, Evenement, GROUPES_MAX, Groupe, Methode, Manques, Statut, TABLE_MAX, TABLES_MAX, UTILISATEURS_MAX, nom_valide},
    fido::{CLES_MAX, Canal, CleNeuve, Demandeur, Inscrite, Panne, Touche},
    magasin::{self, Support},
    mot_de_passe::{self, Atelier, Cout, Empreinte, Scelleur},
    piv::{self, Carte},
    totp::{Accord, CodeJuste, Graine, Totp},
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

/// Identité prouvée à nouveau, avec toutes les preuves que le compte exige, pour changer
/// l'une d'elles. Effacée dès qu'elle est abandonnée.
pub struct Renouvellement {
    compte: Id,
    maitre: Cle,
    code_use: bool,
}
impl Renouvellement {
    /// Le code de secours vient de servir : il en faut un neuf.
    pub fn code_use(&self) -> bool {
        self.code_use
    }
}

/// Première preuve faite. Si le compte a des clés de sécurité, elle n'ouvre rien seule.
pub struct Attente {
    preuve: Preuve,
    domaine: Id,
    epoque: u64,
    cles: Vec<Inscrite>,
    /// Codes à 6 chiffres. La clé maîtresse de la première preuve permet de les vérifier.
    totp: Option<Totp>,
}
impl Attente {
    pub fn exige_cle(&self) -> bool {
        !self.cles.is_empty()
    }
    pub fn exige_code(&self) -> bool {
        self.totp.is_some()
    }
    /// Une clé du compte, touchée maintenant.
    pub fn prouver(&self, canal: &mut impl Canal, src: &mut impl Sources) -> Result<Touche, Panne> {
        self.demandeur().prouver(canal, src)
    }
    /// Une clé neuve, touchée deux fois. `avant` précède le second toucher.
    pub fn inscrire<C: Canal>(&self, canal: &mut C, compte: &str, avant: impl FnOnce(&mut C), src: &mut impl Sources) -> Result<CleNeuve, Panne> {
        self.demandeur().inscrire(canal, compte, avant, src)
    }
    /// Cette clé doit être une carte à puce, prouvée par son code PIN.
    pub fn exige_carte(&self) -> bool {
        self.cles.first().is_some_and(|k| k.carte)
    }
    /// Une carte du compte, dont le code PIN vient d'être donné.
    pub fn prouver_carte(&self, carte: &mut Carte<'_, impl Canal>, src: &mut impl Sources) -> Result<Touche, Panne> {
        piv::prouver(carte, self.preuve.id, self.du_genre(true), src)
    }
    pub fn inscrire_carte(&self, carte: &mut Carte<'_, impl Canal>, src: &mut impl Sources) -> Result<CleNeuve, Panne> {
        piv::inscrire(carte, self.preuve.id, self.du_genre(true), src)
    }
    fn du_genre(&self, carte: bool) -> &[Inscrite] {
        if self.exige_carte() == carte { &self.cles } else { &[] }
    }
    fn demandeur(&self) -> Demandeur<'_> {
        Demandeur { domaine: self.domaine, compte: self.preuve.id, cles: self.du_genre(false) }
    }
}
/// Seconde preuve d'un compte qui en demande une.
pub enum Seconde<'a> {
    /// Aucune : le compte n'en demande pas.
    Aucune,
    Cle(&'a Touche),
    /// Code à 6 chiffres.
    Totp(&'a CodeJuste),
    /// Code de secours, à la place d'une clé ou d'un téléphone perdus.
    Code(&'a [u8]),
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

/// Compte qui a des tâches planifiées, avec ses droits du moment.
pub struct Planifie<'a> {
    pub identite: Identite,
    pub groupes: Vec<(Id, String)>,
    pub suspendu: bool,
    pub table: &'a [u8],
}

/// Ce qui reste à faire avant que la session ait ses clés.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Etape {
    /// Mot de passe donné par un administrateur, ou connexion par le code de secours.
    ChoisirMotDePasse,
    /// Pas encore de coffre : chiffrer ou non le dossier personnel.
    CreerCoffre,
    /// Mot de passe remplacé par un administrateur : l'ancien, ou le code, rouvre.
    RouvrirCoffre,
    /// Un administrateur exige une méthode que ce compte n'a pas encore.
    InscrireMethode(Methode),
    /// Pas encore de code de secours, ou il a servi : il en faut un neuf.
    PoserCode,
    Prete,
}

/// Méthode exigée d'un compte qui ne l'a pas.
fn a_inscrire(c: &Compte) -> Option<Methode> {
    c.exigee.filter(|m| match m {
        Methode::Yubikey => c.coffre.as_ref().is_none_or(|k| k.cles.is_empty() || k.a_cartes()),
        Methode::Piv => c.coffre.as_ref().is_none_or(|k| !k.a_cartes()),
        Methode::Totp => c.totp.is_none(),
    })
}

fn genre(carte: bool) -> Methode {
    if carte { Methode::Piv } else { Methode::Yubikey }
}

struct Session {
    jeton: Id,
    compte: Id,
    epoque: u64,
    verrouillee: bool,
    /// Le temps de la connexion seulement, voir `prendre_cles`.
    scelleur: Option<Scelleur>,
    maitre: Option<Cle>,
    /// De même, sauf la part des clés de sécurité : gardée pendant la session, elle évite de
    /// toucher la clé à chaque mot de passe redemandé. Seule, elle n'ouvre rien.
    parts: Parts,
    par_code: bool,
    /// Le code a remplacé la clé de sécurité. Il vaut encore, jusqu'au suivant.
    code_use: bool,
}

/// Compte prouvé, et ce que la preuve ouvre.
#[derive(Clone)]
struct Preuve {
    id: Id,
    /// Absent : prouvé par le code de secours.
    scelleur: Option<Scelleur>,
    maitre: Option<Cle>,
    parts: Parts,
    code_use: bool,
}

#[derive(Clone, Copy)]
struct Essais {
    /// Zéro : noms inconnus, comptés ensemble.
    compte: Id,
    /// Codes à 6 chiffres, comptés à part : un mot de passe juste ne remet pas ce compte à zéro.
    codes: bool,
    manques: u32,
    a_noter: u32,
    libre: u64,
}

/// Millisecondes à attendre après autant d'essais manqués.
fn attente(manques: u32) -> u64 {
    manques.checked_sub(ESSAIS_LIBRES).map_or(0, |n| (1000 << n.min(20)).min(ATTENTE_MAX_MS))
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
    /// Les essais manqués gardés sur le support comptent encore. Leur attente reprend entière :
    /// l'heure de la machine se change, elle ne dit pas ce qui s'est écoulé.
    pub fn ouvrir(mut support: S, cout: Cout, src: &mut impl Sources) -> Resultat<Self> {
        let lu = magasin::lire(&mut support)?;
        let maintenant = src.instant();
        let essais = lu.etat.manques.iter().map(|m| Essais {
            compte: m.compte, codes: m.codes, manques: m.nombre, a_noter: m.a_noter, libre: maintenant + attente(m.nombre),
        }).collect();
        Ok(Self {
            support, etat: lu.etat, generation: lu.generation, cout, atelier: Atelier::default(), sessions: Vec::new(), essais,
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
    pub fn support_mut(&mut self) -> &mut S {
        &mut self.support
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
        neuf.manques = self.essais.iter().filter(|e| e.manques != 0 || e.a_noter != 0)
            .filter(|e| e.compte == [0; 16] || neuf.compte(e.compte).is_some_and(|c| c.statut != Statut::Supprime))
            .map(|e| Manques { compte: e.compte, codes: e.codes, nombre: e.manques, a_noter: e.a_noter }).collect();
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
    fn compte_de_session(&self, j: &Jeton) -> Resultat<&Compte> {
        let s = &self.sessions[self.session(j)?];
        if s.verrouillee {
            return Err(Refus::Interdit);
        }
        self.etat.compte(s.compte).ok_or(Refus::Interdit)
    }
    /// Seule une connexion menée à son terme peut agir.
    fn auteur(&self, j: &Jeton) -> Resultat<&Compte> {
        if self.etape(j)? == Etape::Prete { self.compte_de_session(j) } else { Err(Refus::Interdit) }
    }
    fn administrateur(&self, j: &Jeton) -> Resultat<Id> {
        let c = self.auteur(j)?;
        if c.administrateur { Ok(c.id) } else { Err(Refus::Interdit) }
    }

    /// Une seule fois par support : après, il y a toujours un administrateur. Rend
    /// sa session : celui qui vient de choisir le mot de passe n'a pas à le prouver.
    pub fn premier_compte(&mut self, nom: &str, mot: &[u8], exigee: Option<Methode>, src: &mut impl Sources) -> Resultat<Jeton> {
        if !self.vierge() {
            return Err(if self.ferme { Refus::Incertain } else { Refus::Interdit });
        }
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        let (e, scelleur) = Empreinte::neuve(mot, src.alea(), self.cout, &mut self.atelier)?;
        let (domaine, id, groupe, heure) = (src.alea(), src.alea(), src.alea(), src.heure());
        self.changer(|s| {
            s.domaine = domaine;
            s.groupes.push(Groupe { id: groupe, nom: nom.into(), membres: Vec::new() });
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur: true, groupe, epoque: 1, empreinte: Some(e), provisoire: false, chiffre: false, duree: DUREE_DEFAUT, exigee, usb_bloque: false, coffre: None, totp: None, table: None });
            s.noter(Evenement { heure, action: Action::PremierCompte, auteur: id, cible: id, nombre: 1 });
            Ok(())
        })?;
        // Cette seconde écriture remplace l'emplacement neuf : l'autre abîmé, il
        // permettrait sinon un nouveau premier compte.
        self.tracer(Action::Ouvrir, id, id, heure, |_| Ok(()))?;
        self.ouvrir_session(Preuve { id, scelleur: Some(scelleur), maitre: None, parts: Parts::default(), code_use: false }, src)
    }
    /// Session d'un compte dont la preuve et la trace sont déjà faites.
    fn ouvrir_session(&mut self, p: Preuve, src: &mut impl Sources) -> Resultat<Jeton> {
        let epoque = self.etat.compte(p.id).ok_or(Refus::Interdit)?.epoque;
        let jeton = src.alea();
        let par_code = p.scelleur.is_none();
        self.sessions.push(Session { jeton, compte: p.id, epoque, verrouillee: false, scelleur: p.scelleur, maitre: p.maitre, parts: p.parts, par_code, code_use: p.code_use });
        Ok(Jeton(jeton))
    }

    /// Compteur d'essais du compte, ou l'attente encore due.
    fn admettre(&mut self, compte: Id, src: &mut impl Sources) -> Resultat<usize> {
        self.admettre_essai(compte, false, src)
    }
    fn admettre_essai(&mut self, compte: Id, codes: bool, src: &mut impl Sources) -> Resultat<usize> {
        let maintenant = src.instant();
        let i = match self.essais.iter().position(|e| (e.compte, e.codes) == (compte, codes)) {
            Some(i) => i,
            None => {
                self.essais.push(Essais { compte, codes, manques: 0, a_noter: 0, libre: 0 });
                self.essais.len() - 1
            }
        };
        if maintenant < self.essais[i].libre { Err(Refus::Patienter(self.essais[i].libre - maintenant)) } else { Ok(i) }
    }
    fn manquer(&mut self, i: usize, src: &mut impl Sources) -> Refus {
        // Compté à la fin du calcul : l'attente ne se confond pas avec lui.
        let fin = src.instant();
        let e = &mut self.essais[i];
        e.manques = e.manques.saturating_add(1);
        e.a_noter = e.a_noter.saturating_add(1);
        e.libre = fin + attente(e.manques);
        // Écrit avant de répondre : couper le PC n'efface pas un essai dont on connaît l'issue.
        // L'attente borne aussi ces écritures, un inconnu ne peut pas user le support avec.
        if !self.etat.comptes.is_empty() && self.support.present() && let Err(e) = self.changer(|_| Ok(())) {
            return e;
        }
        Refus::Echec
    }
    /// Même travail et même réponse que le compte existe ou non. `secours` : le code
    /// de secours est accepté à la place du mot de passe.
    fn verifier(&mut self, compte: Option<Id>, mot: &[u8], secours: bool, src: &mut impl Sources) -> Resultat<Preuve> {
        let i = self.admettre(compte.unwrap_or_default(), src)?;
        let c = compte.and_then(|id| self.etat.compte(id));
        let scelleur = match c.and_then(|c| c.empreinte.as_ref()) {
            Some(e) => e.correspond(mot, &mut self.atelier)?,
            None => {
                let leurre = Empreinte { cout: self.cout, sel: [1; 16], valeur: [0; 32] };
                leurre.correspond(mot, &mut self.atelier)?;
                None
            }
        };
        if let Some(c) = c.filter(|c| c.statut == Statut::Actif) {
            let lien = (self.etat.domaine, c.id);
            let mut parts = Parts::default();
            if let Some(k) = &c.coffre {
                match &scelleur {
                    Some(s) => parts.mot = k.ouvrir_mot(s, lien),
                    None if secours => parts.code = k.ouvrir_code(mot, lien),
                    None => {}
                }
            }
            if scelleur.is_some() || parts.code.is_some() {
                let (id, maitre) = (c.id, c.coffre.as_ref().and_then(|k| k.maitre(&parts, lien)));
                (self.essais[i].manques, self.essais[i].libre) = (0, 0);
                return Ok(Preuve { id, scelleur, maitre, parts, code_use: false });
            }
        }
        Err(self.manquer(i, src))
    }
    fn lien(&self, id: Id) -> Lien {
        (self.etat.domaine, id)
    }
    fn coffre(&self, id: Id) -> Option<&Coffre> {
        self.etat.compte(id)?.coffre.as_ref()
    }
    /// Code à 6 chiffres donné après la première preuve. `suivant` : celui d'après, une fois
    /// `HeureChangee` rendu.
    pub fn verifier_totp(&mut self, a: &Attente, saisie: &[u8], suivant: Option<&[u8]>, src: &mut impl Sources) -> Resultat<CodeJuste> {
        let i = self.admettre_essai(a.preuve.id, true, src)?;
        // L'état du moment : un code accepté depuis ne ressert pas.
        let t = self.etat.compte(a.preuve.id).and_then(|c| c.totp).ok_or(Refus::Interdit)?;
        let maitre = a.preuve.maitre.as_ref().ok_or(Refus::Interdit)?;
        match t.verifier(maitre, saisie, suivant, src) {
            Ok(neuf) => {
                (self.essais[i].manques, self.essais[i].libre) = (0, 0);
                Ok(CodeJuste { compte: a.preuve.id, neuf })
            }
            Err(Refus::Echec) => Err(self.manquer(i, src)),
            Err(e) => Err(e),
        }
    }
    fn attendre(&self, preuve: Preuve) -> Resultat<Attente> {
        let c = self.etat.compte(preuve.id).ok_or(Refus::Interdit)?;
        let cles = c.coffre.iter().flat_map(|k| &k.cles).map(|k| k.inscrite.clone()).collect();
        // Sans clé maîtresse, un administrateur a changé le mot de passe : rien ne s'ouvre avant
        // l'ancien ou le code de secours.
        let totp = c.totp.filter(|_| preuve.maitre.is_some());
        Ok(Attente { preuve, domaine: self.etat.domaine, epoque: c.epoque, cles, totp })
    }
    /// Joint la seconde preuve à la première. Elle doit être d'un autre genre, et ouvrir
    /// vraiment sa part : une signature juste ne suffit pas.
    fn completer(&mut self, a: &Attente, seconde: Seconde, src: &mut impl Sources) -> Resultat<Preuve> {
        let mut p = a.preuve.clone();
        let c = self.etat.compte(p.id).filter(|c| c.statut == Statut::Actif && c.epoque == a.epoque).ok_or(Refus::Interdit)?;
        let Some(k) = c.coffre.as_ref().filter(|k| !k.cles.is_empty() || a.exige_code()) else { return Ok(p) };
        let lien = self.lien(p.id);
        match &seconde {
            Seconde::Cle(t) if t.compte == p.id => p.parts.cle = k.ouvrir_cle(t, lien),
            Seconde::Totp(t) if t.compte == p.id && a.exige_code() && c.totp.is_some_and(|v| v.sel == t.neuf.sel && v.dernier < t.neuf.dernier) => {
                let neuf = t.neuf;
                // Gardé dès maintenant, écrit avec la prochaine trace.
                self.etat.comptes.iter_mut().filter(|c| c.id == p.id).for_each(|c| c.totp = Some(neuf));
                return Ok(p);
            }
            Seconde::Code(saisie) if p.parts.code.is_none() => {
                p.parts.code = k.ouvrir_code(saisie, lien);
                p.code_use = p.parts.code.is_some();
            }
            _ => {}
        }
        if p.parts.cle.is_none() && !p.code_use {
            let i = self.admettre(p.id, src)?;
            return Err(self.manquer(i, src));
        }
        p.maitre = k.maitre(&p.parts, lien);
        if let Seconde::Cle(t) = seconde {
            // Gardé dès maintenant, écrit avec la prochaine trace.
            self.etat.comptes.iter_mut().filter(|c| c.id == t.compte).filter_map(|c| c.coffre.as_mut()).flat_map(|k| &mut k.cles)
                .filter(|k| k.inscrite.identifiant == t.identifiant).for_each(|k| k.inscrite.compteur = t.compteur);
        }
        Ok(p)
    }
    /// Clé maîtresse par le seul mot de passe : la session tient la part de la clé de
    /// sécurité, prouvée à son ouverture.
    fn maitre_par_mot(&mut self, j: &Jeton, mot: &[u8], src: &mut impl Sources) -> Resultat<Cle> {
        let id = self.auteur(j)?.id;
        let mut parts = self.verifier(Some(id), mot, false, src)?.parts;
        parts.cle = self.sessions[self.session(j)?].parts.cle.clone();
        coffre::exige(self.coffre(id).and_then(|k| k.maitre(&parts, self.lien(id))))
    }
    /// Essais manqués pas encore notés, joints à la prochaine écriture acceptée : un
    /// inconnu devant le clavier ne peut pas chasser les autres évènements du journal.
    fn essais_a_noter(&self, heure: u64) -> Vec<Evenement> {
        self.essais.iter().filter(|e| e.a_noter != 0).map(|e| Evenement {
            heure, action: Action::EssaisManques, auteur: [0; 16], cible: e.compte, nombre: e.a_noter,
        }).collect()
    }
    fn tracer(&mut self, action: Action, auteur: Id, cible: Id, heure: u64, f: impl FnOnce(&mut Etat) -> Resultat<()>) -> Resultat<()> {
        let manques = self.essais_a_noter(heure);
        let retard = self.retard.clone();
        // Notés par cette écriture, ils ne sont plus à garder. Refusée, elle les laisse.
        let avant: Vec<_> = self.essais.iter_mut().map(|e| core::mem::take(&mut e.a_noter)).collect();
        let issue = self.changer(|s| {
            f(s)?;
            retard.into_iter().for_each(|e| s.noter(e));
            manques.into_iter().for_each(|e| s.noter(e));
            s.noter(Evenement { heure, action, auteur, cible, nombre: 1 });
            Ok(())
        });
        if issue.is_err() {
            self.essais.iter_mut().zip(avant).for_each(|(e, n)| e.a_noter = n);
            return issue;
        }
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

    /// Première preuve. `entrer` ouvre la session, après la seconde si le compte l'exige.
    pub fn connecter(&mut self, nom: &str, mot: &[u8], src: &mut impl Sources) -> Resultat<Attente> {
        if self.ferme {
            return Err(Refus::Incertain);
        }
        if self.sessions.len() == SESSIONS_MAX {
            return Err(Refus::Plein);
        }
        let cible = self.etat.nomme(nom).map(|c| c.id);
        let p = self.verifier(cible, mot, true, src)?;
        self.attendre(p)
    }
    pub fn entrer(&mut self, a: &Attente, seconde: Seconde, src: &mut impl Sources) -> Resultat<Jeton> {
        if self.ferme {
            return Err(Refus::Incertain);
        }
        if self.sessions.len() == SESSIONS_MAX {
            return Err(Refus::Plein);
        }
        let p = self.completer(a, seconde, src)?;
        let heure = src.heure();
        let action = match &p.scelleur {
            None => Action::OuvrirParCode,
            Some(_) if p.code_use => Action::OuvrirSansCle,
            Some(_) => Action::Ouvrir,
        };
        // Pas de session sans sa trace.
        self.tracer(action, p.id, p.id, heure, |_| Ok(()))?;
        self.ouvrir_session(p, src)
    }

    /// Ce compte devra inscrire une méthode avant d'entrer : son code de secours viendra après.
    pub fn inscription_due(&self, j: &Jeton) -> Resultat<bool> {
        self.compte_de_session(j).map(|c| a_inscrire(c).is_some())
    }
    /// À suivre jusqu'à `Prete` : tout autre appel est refusé avant.
    pub fn etape(&self, j: &Jeton) -> Resultat<Etape> {
        let c = self.compte_de_session(j)?;
        let s = &self.sessions[self.session(j)?];
        Ok(match &c.coffre {
            _ if c.provisoire || s.par_code => Etape::ChoisirMotDePasse,
            None => Etape::CreerCoffre,
            Some(_) if s.scelleur.is_some() && s.maitre.is_none() => Etape::RouvrirCoffre,
            // Imposée pendant une session, elle attend la suivante.
            Some(_) if s.maitre.is_some() && let Some(m) = a_inscrire(c) => Etape::InscrireMethode(m),
            Some(k) if k.code().is_none() || s.code_use => Etape::PoserCode,
            Some(_) => Etape::Prete,
        })
    }
    fn attendre_etape(&self, j: &Jeton, e: Etape) -> Resultat<Id> {
        if self.etape(j)? == e { Ok(self.compte_de_session(j)?.id) } else { Err(Refus::Interdit) }
    }
    /// `ChoisirMotDePasse`. Reprendre le mot de passe provisoire est refusé : celui
    /// qui l'a donné ouvrirait les fichiers.
    pub fn choisir_mot_de_passe(&mut self, j: &Jeton, neuf: &[u8], src: &mut impl Sources) -> Resultat<Jeton> {
        let id = self.attendre_etape(j, Etape::ChoisirMotDePasse)?;
        let connu = self.etat.compte(id).and_then(|c| c.empreinte.clone()).ok_or(Refus::Interdit)?;
        if connu.correspond(neuf, &mut self.atelier)?.is_some() {
            return Err(Refus::Existe);
        }
        let i = self.session(j)?;
        let s = &self.sessions[i];
        let avant = Preuve { id, scelleur: None, maitre: s.maitre.clone(), parts: s.parts.clone(), code_use: s.code_use };
        let par_code = s.par_code;
        self.remplacer_mot_de_passe(avant, neuf, par_code, src)
    }
    /// Ferme les sessions du compte et rend la nouvelle. Le coffre ouvert suit le
    /// nouveau mot de passe ; fermé, il garde ses enveloppes.
    fn remplacer_mot_de_passe(&mut self, avant: Preuve, neuf: &[u8], oublier_code: bool, src: &mut impl Sources) -> Resultat<Jeton> {
        let id = avant.id;
        let (e, scelleur) = Empreinte::neuve(neuf, src.alea(), self.cout, &mut self.atelier)?;
        let mut coffre = self.coffre(id).cloned();
        if let (Some(k), Some(m)) = (&mut coffre, &avant.maitre) {
            k.poser_mot(m, &scelleur, self.lien(id), src);
            if oublier_code {
                k.oublier_code();
            }
        }
        self.retoucher(Action::MotDePasse, id, id, src, |c| (c.empreinte, c.provisoire, c.coffre) = (Some(e), false, coffre))?;
        self.ouvrir_session(Preuve { scelleur: Some(scelleur), ..avant }, src)
    }
    fn retoucher_coffre(&mut self, action: Action, id: Id, src: &mut impl Sources, f: impl FnOnce(&mut Compte)) -> Resultat<()> {
        self.tracer(action, id, id, src.heure(), |s| {
            f(s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?);
            Ok(())
        })
    }
    /// `CreerCoffre`, ou `RouvrirCoffre` avec `abandonner` : ce que l'ancien coffre
    /// protégeait devient illisible pour toujours. `code` a déjà été noté. Sans lui,
    /// `PoserCode` suivra.
    pub fn creer_coffre(&mut self, j: &Jeton, chiffre: bool, abandonner: bool, code: Option<&Code>, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, if abandonner { Etape::RouvrirCoffre } else { Etape::CreerCoffre })?;
        let i = self.session(j)?;
        let s = self.sessions[i].scelleur.clone().ok_or(Refus::Interdit)?;
        let maitre = coffre::maitre_neuf(src);
        let (mut neuf, lien) = (Coffre::default(), self.lien(id));
        neuf.poser_mot(&maitre, &s, lien, src);
        if let Some(code) = code {
            neuf.poser_code(&maitre, code, lien, src);
        }
        self.retoucher_coffre(Action::CreerCoffre, id, src, |c| (c.coffre, c.chiffre, c.totp) = (Some(neuf), chiffre, None))?;
        let i = self.session(j)?;
        // Des clés de sécurité de l'ancien coffre, il ne reste rien.
        (self.sessions[i].maitre, self.sessions[i].parts, self.sessions[i].code_use) = (Some(maitre), Parts::default(), false);
        Ok(())
    }
    /// `RouvrirCoffre` : `preuve` est l'ancien mot de passe ou le code de secours. Un code
    /// ne sert qu'une fois : `PoserCode` suit. Faux si la preuve est bonne, mais qu'il en
    /// faut une autre avec elle.
    pub fn rouvrir_coffre(&mut self, j: &Jeton, preuve: &[u8], src: &mut impl Sources) -> Resultat<bool> {
        let id = self.attendre_etape(j, Etape::RouvrirCoffre)?;
        let essai = self.admettre(id, src)?;
        let mut k = self.coffre(id).cloned().ok_or(Refus::Interdit)?;
        let lien = self.lien(id);
        let i = self.session(j)?;
        let mut parts = self.sessions[i].parts.clone();
        if let Some(p) = k.ouvrir_code(preuve, lien) {
            parts.code = Some(p);
        } else {
            let ancien = match k.mot() {
                Some((_, cout, sel)) => {
                    let s = Scelleur { cout, sel, cle: mot_de_passe::sceller(preuve, sel, cout, &mut self.atelier)? };
                    k.ouvrir_mot(&s, lien)
                }
                None => None,
            };
            if ancien.is_none() {
                return Err(self.manquer(essai, src));
            }
            parts.mot = ancien;
        }
        (self.essais[essai].manques, self.essais[essai].libre) = (0, 0);
        let Some(maitre) = k.maitre(&parts, lien) else {
            self.sessions[i].parts = parts;
            return Ok(false);
        };
        let s = self.sessions[i].scelleur.clone().ok_or(Refus::Interdit)?;
        if parts.code.is_some() {
            k.oublier_code();
        }
        if k.renforce() && k.cles.is_empty() {
            // Un administrateur a retiré ses clés : le compte n'en a plus besoin.
            k.simplifier();
        }
        k.poser_mot(&maitre, &s, lien, src);
        self.retoucher_coffre(Action::RouvrirCoffre, id, src, |c| c.coffre = Some(k))?;
        let i = self.session(j)?;
        (self.sessions[i].maitre, self.sessions[i].parts) = (Some(maitre), parts);
        Ok(true)
    }
    /// `PoserCode` : `code` a déjà été noté.
    pub fn poser_code(&mut self, j: &Jeton, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, Etape::PoserCode)?;
        let i = self.session(j)?;
        let maitre = self.sessions[i].maitre.clone().ok_or(Refus::Interdit)?;
        self.changer_code(Action::CreerCoffre, id, &maitre, code, src)?;
        let i = self.session(j)?;
        self.sessions[i].code_use = false;
        Ok(())
    }
    fn changer_code(&mut self, action: Action, id: Id, maitre: &Cle, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let mut k = self.coffre(id).cloned().ok_or(Refus::Interdit)?;
        k.poser_code(maitre, code, self.lien(id), src);
        self.retoucher_coffre(action, id, src, |c| c.coffre = Some(k))
    }
    /// Fin de la connexion : les clés de la session, une seule fois. Il ne reste ensuite ici
    /// que la part des clés de sécurité, qui n'ouvre rien seule. Le second résultat est le choix du compte.
    pub fn prendre_cles(&mut self, j: &Jeton) -> Resultat<(Cles, bool)> {
        self.attendre_etape(j, Etape::Prete)?;
        let chiffre = self.auteur(j)?.chiffre;
        let i = self.session(j)?;
        self.sessions[i].scelleur = None;
        let maitre = self.sessions[i].maitre.take().ok_or(Refus::Interdit)?;
        let id = self.sessions[i].compte;
        self.sessions[i].parts = self.parts_gardees(id, &maitre);
        Ok((Cles::de(&maitre), chiffre))
    }
    fn parts_gardees(&self, id: Id, maitre: &Cle) -> Parts {
        let renforce = self.coffre(id).is_some_and(Coffre::renforce);
        Parts { cle: renforce.then(|| coffre::part(maitre, Moyen::Cle)), ..Parts::default() }
    }
    /// Clé d'une racine surprotégée. Le mot de passe est redemandé à chaque fois : une
    /// session ouverte ne suffit pas. Le code de secours n'est pas accepté ici.
    pub fn ouvrir_surprotege(&mut self, j: &Jeton, mot: &[u8], racine: u64, src: &mut impl Sources) -> Resultat<Cle> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        let maitre = self.maitre_par_mot(j, mot, src)?;
        self.tracer(Action::OuvrirSurprotege, id, id, src.heure(), |_| Ok(()))?;
        Ok(coffre::surprotegee(&maitre, racine))
    }
    /// Avant de changer une preuve du compte : le mot de passe, puis dans `renouveler` la
    /// clé de sécurité, touchée à nouveau. L'ancien code vaut encore tant que
    /// `remplacer_code` n'a pas réussi.
    pub fn confirmer(&mut self, j: &Jeton, mot: &[u8], src: &mut impl Sources) -> Resultat<Attente> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        let p = self.verifier(Some(id), mot, false, src)?;
        self.attendre(p)
    }
    pub fn renouveler(&mut self, j: &Jeton, a: &Attente, seconde: Seconde, src: &mut impl Sources) -> Resultat<Renouvellement> {
        if self.attendre_etape(j, Etape::Prete)? != a.preuve.id {
            return Err(Refus::Interdit);
        }
        let p = self.completer(a, seconde, src)?;
        Ok(Renouvellement { compte: p.id, maitre: coffre::exige(p.maitre)?, code_use: p.code_use })
    }
    /// Compte dont les méthodes peuvent changer : session prête, ou connexion qui attend
    /// justement cette inscription.
    fn modifiable(&self, j: &Jeton) -> Resultat<Id> {
        match self.etape(j)? {
            Etape::Prete | Etape::InscrireMethode(_) => Ok(self.compte_de_session(j)?.id),
            _ => Err(Refus::Interdit),
        }
    }
    /// `InscrireMethode` : les preuves de cette connexion permettent l'inscription.
    pub fn inscription_exigee(&self, j: &Jeton) -> Resultat<(Attente, Renouvellement)> {
        let Etape::InscrireMethode(_) = self.etape(j)? else { return Err(Refus::Interdit) };
        let s = &self.sessions[self.session(j)?];
        let preuve = Preuve { id: s.compte, scelleur: s.scelleur.clone(), maitre: s.maitre.clone(), parts: Parts::default(), code_use: false };
        let r = Renouvellement { compte: s.compte, maitre: s.maitre.clone().ok_or(Refus::Interdit)?, code_use: false };
        Ok((self.attendre(preuve)?, r))
    }
    /// Compte et son coffre, prêts à recevoir le changement que `r` permet.
    fn renouvelable(&self, j: &Jeton, r: &Renouvellement) -> Resultat<(Id, Coffre)> {
        let id = self.modifiable(j)?;
        if r.compte != id {
            return Err(Refus::Interdit);
        }
        Ok((id, self.coffre(id).cloned().ok_or(Refus::Interdit)?))
    }
    /// `code` a déjà été noté. L'ancien ne vaut plus rien.
    pub fn remplacer_code(&mut self, j: &Jeton, r: Renouvellement, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let (id, _) = self.renouvelable(j, &r)?;
        self.changer_code(Action::RenouvelerCode, id, &r.maitre, code, src)
    }

    // --- Clés de sécurité ---------------------------------------------------------------

    /// Noms des clés FIDO2 du compte, ou de ses cartes à puce.
    pub fn cles(&self, j: &Jeton, carte: bool) -> Resultat<Vec<String>> {
        self.modifiable(j)?;
        Ok(self.compte_de_session(j)?.coffre.iter().flat_map(|k| &k.cles).filter(|k| k.inscrite.carte == carte).map(|k| k.nom.clone()).collect())
    }
    /// Refus que `ajouter_cle` rendrait de toute façon, avant de faire toucher la clé.
    pub fn ajout_possible(&self, j: &Jeton, nom: &str, carte: bool) -> Resultat<()> {
        let cles = self.cles(j, carte)?;
        if !nom_valide(nom) {
            return Err(Refus::Saisie);
        }
        if cles.iter().any(|n| n == nom) {
            return Err(Refus::Existe);
        }
        if cles.len() == CLES_MAX || self.etat.cles() >= CLES_TOTAL { Err(Refus::Plein) } else { Ok(()) }
    }
    /// Des clés de l'autre genre sont remplacées. Avec la première clé, ou si le code vient de servir, `code` est neuf et déjà noté.
    /// `InscrireMethode` s'en passe.
    /// `mot` est le mot de passe donné à `confirmer`, dont l'enveloppe est refaite.
    pub fn ajouter_cle(&mut self, j: &Jeton, a: &Attente, r: &Renouvellement, nom: &str, neuve: CleNeuve, code: Option<&Code>, src: &mut impl Sources) -> Resultat<()> {
        let carte = neuve.inscrite.carte;
        self.ajout_possible(j, nom, carte)?;
        let (id, mut k) = self.renouvelable(j, r)?;
        let (premiere, lien) = (!k.renforce(), self.lien(id));
        // Pendant une connexion, `PoserCode` suit.
        if (premiere || r.code_use) && code.is_none() && self.etape(j)? == Etape::Prete {
            return Err(Refus::Interdit);
        }
        k.cles.retain(|k| k.inscrite.carte == carte);
        k.ajouter(&r.maitre, nom, neuve, lien, src);
        if premiere {
            k.poser_mot(&r.maitre, a.preuve.scelleur.as_ref().ok_or(Refus::Interdit)?, lien, src);
        }
        if let Some(code) = code {
            k.poser_code(&r.maitre, code, lien, src);
        }
        // Une clé remplace les codes à 6 chiffres : elle prouve davantage.
        self.retoucher_coffre(if carte { Action::AjouterCarte } else { Action::AjouterCle }, id, src, |c| (c.coffre, c.totp) = (Some(k), None))?;
        self.garder_parts(id, &r.maitre);
        Ok(())
    }
    /// Avec la dernière clé, ou si le code vient de servir, `code` est neuf et déjà noté.
    pub fn retirer_cle(&mut self, j: &Jeton, a: &Attente, r: &Renouvellement, nom: &str, code: Option<&Code>, src: &mut impl Sources) -> Resultat<()> {
        let (id, mut k) = self.renouvelable(j, r)?;
        let lien = self.lien(id);
        let n = k.cles.iter().position(|k| k.nom == nom).ok_or(Refus::Absent)?;
        let carte = k.cles.remove(n).inscrite.carte;
        let derniere = k.cles.is_empty();
        if derniere && self.etat.compte(id).is_some_and(|c| c.exigee == Some(genre(carte))) {
            return Err(Refus::Exigee);
        }
        if (derniere || r.code_use) && code.is_none() {
            return Err(Refus::Interdit);
        }
        if derniere {
            k.simplifier();
            k.poser_mot(&r.maitre, a.preuve.scelleur.as_ref().ok_or(Refus::Interdit)?, lien, src);
        }
        if let Some(code) = code {
            k.poser_code(&r.maitre, code, lien, src);
        }
        self.retoucher_coffre(if carte { Action::RetirerCarte } else { Action::RetirerCle }, id, src, |c| c.coffre = Some(k))?;
        self.garder_parts(id, &r.maitre);
        Ok(())
    }
    /// Refus que `retirer_cle` rendrait de toute façon, avant de faire toucher la clé.
    pub fn retrait_possible(&self, j: &Jeton, nom: &str, carte: bool) -> Resultat<()> {
        let cles = self.cles(j, carte)?;
        if !cles.iter().any(|n| n == nom) {
            return Err(Refus::Absent);
        }
        if cles.len() == 1 && self.auteur(j)?.exigee == Some(genre(carte)) { Err(Refus::Exigee) } else { Ok(()) }
    }
    /// Exige une méthode d'un compte. Une session ouverte continue : c'est la suivante qui
    /// demande l'inscription.
    pub fn exiger(&mut self, j: &Jeton, nom: &str, methode: Methode, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        self.regler_exigence(auteur, nom, Some(methode), src)
    }
    /// Affaiblit un compte : l'administrateur prouve à nouveau qui il est. Une clé déjà
    /// inscrite reste demandée, son titulaire peut maintenant la retirer.
    pub fn lever_exigence(&mut self, j: &Jeton, r: &Renouvellement, nom: &str, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        if r.compte != auteur {
            return Err(Refus::Interdit);
        }
        self.regler_exigence(auteur, nom, None, src)
    }
    fn regler_exigence(&mut self, auteur: Id, nom: &str, exigee: Option<Methode>, src: &mut impl Sources) -> Resultat<()> {
        let id = self.cible(nom)?;
        let action = if exigee.is_some() { Action::ExigerMethode } else { Action::LeverMethode };
        self.tracer(action, auteur, id, src.heure(), |s| {
            s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?.exigee = exigee;
            Ok(())
        })
    }
    // --- Ports USB ------------------------------------------------------------------------

    /// Faut-il refuser les nouveaux appareils USB maintenant ? Sans session, seul le réglage
    /// du serveur compte.
    pub fn usb_bloque(&self, j: Option<&Jeton>) -> bool {
        self.etat.usb_bloque || j.is_some_and(|j| self.compte_vu(j).is_some_and(|c| c.usb_bloque))
    }
    /// Réglages du serveur, puis du compte connecté.
    pub fn usb(&self, j: &Jeton) -> Resultat<(bool, bool)> {
        Ok((self.etat.usb_bloque, self.auteur(j)?.usb_bloque))
    }
    /// Compte d'une session, écran verrouillé compris.
    fn compte_vu(&self, j: &Jeton) -> Option<&Compte> {
        self.session(j).ok().and_then(|i| self.etat.compte(self.sessions[i].compte))
    }
    /// Bloque les ports USB d'un compte, ou de tout le serveur sans nom.
    pub fn bloquer_usb(&mut self, j: &Jeton, nom: Option<&str>, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        self.regler_usb(auteur, nom, true, src)
    }
    /// Affaiblit la machine : l'administrateur prouve à nouveau qui il est.
    pub fn permettre_usb(&mut self, j: &Jeton, r: &Renouvellement, nom: Option<&str>, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        if r.compte != auteur {
            return Err(Refus::Interdit);
        }
        self.regler_usb(auteur, nom, false, src)
    }
    fn regler_usb(&mut self, auteur: Id, nom: Option<&str>, bloque: bool, src: &mut impl Sources) -> Resultat<()> {
        let heure = src.heure();
        let Some(nom) = nom else {
            let action = if bloque { Action::BloquerUsbServeur } else { Action::PermettreUsbServeur };
            return self.tracer(action, auteur, auteur, heure, |s| {
                s.usb_bloque = bloque;
                Ok(())
            });
        };
        let id = self.cible(nom)?;
        self.tracer(if bloque { Action::BloquerUsb } else { Action::PermettreUsb }, auteur, id, heure, |s| {
            s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?.usb_bloque = bloque;
            Ok(())
        })
    }

    fn garder_parts(&mut self, id: Id, maitre: &Cle) {
        let parts = self.parts_gardees(id, maitre);
        self.sessions.iter_mut().filter(|s| s.compte == id).for_each(|s| s.parts = parts.clone());
    }
    /// Retire les clés ou les codes d'un compte dont le titulaire les a perdus. S'il avait des
    /// clés, ses fichiers chiffrés demandent toujours deux preuves : son mot de passe et son
    /// code de secours.
    pub fn liberer_cles(&mut self, j: &Jeton, r: &Renouvellement, nom: &str, src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        if r.compte != auteur {
            return Err(Refus::Interdit);
        }
        let id = self.cible(nom)?;
        if self.coffre(id).is_none_or(|k| k.cles.is_empty()) && self.etat.compte(id).is_none_or(|c| c.totp.is_none()) {
            return Err(Refus::SansCle);
        }
        self.retoucher(Action::LibererCles, auteur, id, src, |c| {
            c.totp = None;
            if let Some(k) = &mut c.coffre {
                k.cles.clear()
            }
        })
    }

    // --- Codes à 6 chiffres ---------------------------------------------------------------

    pub fn totp(&self, j: &Jeton) -> Resultat<bool> {
        Ok(self.auteur(j)?.totp.is_some())
    }
    /// Secret neuf pour l'application du compte. Rien ne change avant `poser_totp`.
    pub fn graine(&self, j: &Jeton, r: &Renouvellement, src: &mut impl Sources) -> Resultat<Graine> {
        self.renouvelable(j, r)?;
        Ok(Graine::neuve(&r.maitre, src))
    }
    /// Avec l'accord de `Graine::eprouver`. Les clés de sécurité du compte, s'il en a, ne valent
    /// plus rien. `code` est neuf et déjà noté s'il en avait, ou si l'ancien vient de servir :
    /// `InscrireMethode` s'en passe.
    #[allow(clippy::too_many_arguments)]
    pub fn poser_totp(&mut self, j: &Jeton, a: &Attente, r: &Renouvellement, accord: &Accord, code: Option<&Code>, src: &mut impl Sources) -> Resultat<()> {
        let (id, mut k) = self.renouvelable(j, r)?;
        let lien = self.lien(id);
        if (k.renforce() || r.code_use) && code.is_none() && self.etape(j)? == Etape::Prete {
            return Err(Refus::Interdit);
        }
        if k.renforce() {
            k.simplifier();
            k.poser_mot(&r.maitre, a.preuve.scelleur.as_ref().ok_or(Refus::Interdit)?, lien, src);
        }
        if let Some(code) = code {
            k.poser_code(&r.maitre, code, lien, src);
        }
        self.retoucher_coffre(Action::PoserTotp, id, src, |c| (c.coffre, c.totp) = (Some(k), Some(accord.0)))?;
        self.garder_parts(id, &r.maitre);
        Ok(())
    }
    /// Refus que `retirer_totp` rendrait de toute façon.
    pub fn retrait_totp_possible(&self, j: &Jeton) -> Resultat<()> {
        let c = self.auteur(j)?;
        match c.totp {
            None => Err(Refus::SansTotp),
            Some(_) if c.exigee == Some(Methode::Totp) => Err(Refus::Exigee),
            Some(_) => Ok(()),
        }
    }
    /// Si le code de secours vient de servir, `code` est neuf et déjà noté.
    pub fn retirer_totp(&mut self, j: &Jeton, r: &Renouvellement, code: Option<&Code>, src: &mut impl Sources) -> Resultat<()> {
        self.retrait_totp_possible(j)?;
        let (id, mut k) = self.renouvelable(j, r)?;
        match code {
            Some(code) => k.poser_code(&r.maitre, code, self.lien(id), src),
            None if r.code_use => return Err(Refus::Interdit),
            None => {}
        }
        self.retoucher_coffre(Action::RetirerTotp, id, src, |c| (c.coffre, c.totp) = (Some(k), None))
    }

    /// Minutes pendant lesquelles un programme autorisé n'a plus à redemander.
    pub fn duree(&self, j: &Jeton) -> Resultat<u8> {
        Ok(self.auteur(j)?.duree)
    }
    /// Avec le mot de passe : un programme ne peut pas allonger ses propres accords.
    pub fn choisir_duree(&mut self, j: &Jeton, mot: &[u8], minutes: u8, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        if minutes > DUREE_MAX {
            return Err(Refus::Saisie);
        }
        self.verifier(Some(id), mot, false, src)?;
        self.retoucher_coffre(Action::ChoisirDuree, id, src, |c| c.duree = minutes)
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
    /// Mot de passe devant l'écran verrouillé, avant `deverrouiller`.
    pub fn reprendre(&mut self, j: &Jeton, mot: &[u8], src: &mut impl Sources) -> Resultat<Attente> {
        let i = self.session(j)?;
        if !self.sessions[i].verrouillee {
            return Err(Refus::Interdit);
        }
        let p = self.verifier(Some(self.sessions[i].compte), mot, false, src)?;
        self.attendre(p)
    }
    /// `present` : le support est là. Sinon la trace attend la prochaine écriture. Le code
    /// de secours ne rouvre pas l'écran : il faudrait en noter un neuf devant tout le monde.
    pub fn deverrouiller(&mut self, j: &Jeton, a: &Attente, seconde: Seconde, present: bool, src: &mut impl Sources) -> Resultat<()> {
        let i = self.session(j)?;
        if !self.sessions[i].verrouillee || self.sessions[i].compte != a.preuve.id || matches!(seconde, Seconde::Code(_)) {
            return Err(Refus::Interdit);
        }
        let id = self.completer(a, seconde, src)?.id;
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
    /// Nom du compte, même avant la fin de sa connexion.
    pub fn nom(&self, j: &Jeton) -> Resultat<String> {
        self.compte_de_session(j).map(|c| c.nom.clone())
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
    pub fn creer(&mut self, j: &Jeton, nom: &str, mot: &[u8], administrateur: bool, exigee: Option<Methode>, src: &mut impl Sources) -> Resultat<()> {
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
        let (e, _) = Empreinte::neuve(mot, src.alea(), self.cout, &mut self.atelier)?;
        let (id, groupe, heure) = (src.alea(), src.alea(), src.heure());
        self.tracer(Action::Creer, auteur, id, heure, |s| {
            s.groupes.push(Groupe { id: groupe, nom: nom.into(), membres: Vec::new() });
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur, groupe, epoque: 1, empreinte: Some(e), provisoire: true, chiffre: false, duree: DUREE_DEFAUT, exigee, usb_bloque: false, coffre: None, totp: None, table: None });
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
            // Sans son coffre, ce qu'il a chiffré est illisible pour toujours.
            (c.provisoire, c.chiffre, c.coffre, c.totp) = (false, false, None, None);
            (c.table, c.exigee, c.usb_bloque) = (None, None, false);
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
        let maitre = Some(self.maitre_par_mot(j, ancien, src)?);
        self.remplacer_mot_de_passe(Preuve { id, scelleur: None, maitre, parts: Parts::default(), code_use: false }, neuf, false, src)
    }
    /// Mot de passe d'un autre, par un administrateur qui redonne le sien. Il ne sert
    /// qu'à en choisir un autre, et n'ouvre pas le coffre.
    pub fn imposer_mot_de_passe(&mut self, j: &Jeton, le_sien: &[u8], nom: &str, neuf: &[u8], src: &mut impl Sources) -> Resultat<()> {
        let auteur = self.administrateur(j)?;
        let id = self.cible(nom)?;
        self.verifier(Some(auteur), le_sien, false, src)?;
        let (e, _) = Empreinte::neuve(neuf, src.alea(), self.cout, &mut self.atelier)?;
        self.retoucher(Action::MotDePasse, auteur, id, src, |c| (c.empreinte, c.provisoire) = (Some(e), true))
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
    /// Compte dont `j` peut toucher la table : le sien, ou celui de `nom` pour un
    /// administrateur. Une demande refusée laisse une trace.
    fn titulaire(&mut self, j: &Jeton, nom: Option<&str>, src: &mut impl Sources) -> Resultat<(Id, Id)> {
        let c = self.auteur(j)?;
        let (auteur, administrateur) = (c.id, c.administrateur);
        let Some(nom) = nom.filter(|n| *n != c.nom) else { return Ok((auteur, auteur)) };
        if administrateur {
            return Ok((auteur, self.cible(nom)?));
        }
        // Même réponse que ce compte existe ou non.
        let cible = self.cible(nom).unwrap_or_default();
        let deja = self.retard.iter().any(|e| (e.action, e.auteur, e.cible) == (Action::RefuserTable, auteur, cible));
        if !deja && self.retard.len() < RETARD_MAX {
            // Sans écriture immédiate : un compte ne peut pas user la clé ainsi.
            self.retard.push(Evenement { heure: src.heure(), action: Action::RefuserTable, auteur, cible, nombre: 1 });
        }
        Err(Refus::Interdit)
    }
    /// Table crontab. Lire celle d'un autre est réservé à un administrateur, et noté.
    pub fn table(&mut self, j: &Jeton, nom: Option<&str>, src: &mut impl Sources) -> Resultat<&[u8]> {
        let (auteur, id) = self.titulaire(j, nom, src)?;
        if self.etat.compte(id).is_none_or(|c| c.table.is_none()) {
            return Err(Refus::SansTable);
        }
        if auteur != id {
            self.tracer(Action::LireTable, auteur, id, src.heure(), |_| Ok(()))?;
        }
        self.etat.compte(id).and_then(|c| c.table.as_deref()).ok_or(Refus::SansTable)
    }
    pub fn poser_table(&mut self, j: &Jeton, nom: Option<&str>, table: Vec<u8>, src: &mut impl Sources) -> Resultat<()> {
        let (auteur, id) = self.titulaire(j, nom, src)?;
        if table.contains(&0) {
            return Err(Refus::Saisie);
        }
        let avant = self.etat.compte(id).and_then(|c| c.table.as_ref()).map_or(0, Vec::len);
        if table.len() > TABLE_MAX || self.etat.tables() - avant + table.len() > TABLES_MAX {
            return Err(Refus::Plein);
        }
        self.tracer(Action::PoserTable, auteur, id, src.heure(), |s| {
            s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?.table = Some(table);
            Ok(())
        })
    }
    pub fn supprimer_table(&mut self, j: &Jeton, nom: Option<&str>, src: &mut impl Sources) -> Resultat<()> {
        let (auteur, id) = self.titulaire(j, nom, src)?;
        if self.etat.compte(id).is_none_or(|c| c.table.is_none()) {
            return Err(Refus::SansTable);
        }
        self.tracer(Action::SupprimerTable, auteur, id, src.heure(), |s| {
            s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?.table = None;
            Ok(())
        })
    }
    /// Toutes les tables, pour le noyau seul. Aucune session n'est nécessaire : c'est le
    /// propre de cron. Rien n'est rendu si le support n'est plus sûr.
    pub fn planning(&self) -> impl Iterator<Item = Planifie<'_>> {
        self.etat.comptes.iter().filter(|_| !self.ferme).filter_map(|c| Some(Planifie {
            identite: self.identite(c),
            groupes: self.etat.groupes_de(c.id).map(|g| (g.id, g.nom.clone())).collect(),
            suspendu: c.statut != Statut::Actif,
            table: c.table.as_deref()?,
        }))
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
