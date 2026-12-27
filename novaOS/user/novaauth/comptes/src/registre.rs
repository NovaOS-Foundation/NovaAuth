// SPDX-License-Identifier: MIT
//! Règles : qui peut faire quoi, et les sessions ouvertes. Chaque changement est
//! écrit puis confirmé sur le support avant de prendre effet.
use crate::{
    Id, Refus, Resultat,
    coffre::{self, Cle, Cles, Code, Coffre, Enveloppe, Sceau},
    etat::{Action, Compte, DUREE_DEFAUT, DUREE_MAX, Etat, Evenement, GROUPES_MAX, Groupe, Statut, TABLE_MAX, TABLES_MAX, UTILISATEURS_MAX, nom_valide},
    magasin::{self, Support},
    mot_de_passe::{self, Atelier, Cout, Empreinte, Scelleur},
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

/// Mot de passe prouvé pour remplacer le code de secours. Effacé dès qu'il est abandonné.
pub struct Renouvellement(Id, Cle);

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
    /// Le code de secours a servi, il en faut un neuf.
    PoserCode,
    Prete,
}

struct Session {
    jeton: Id,
    compte: Id,
    epoque: u64,
    verrouillee: bool,
    /// Le temps de la connexion seulement, voir `prendre_cles`.
    scelleur: Option<Scelleur>,
    maitre: Option<Cle>,
    par_code: bool,
}

/// Compte prouvé, et ce que la preuve ouvre.
struct Preuve {
    id: Id,
    /// Absent : prouvé par le code de secours.
    scelleur: Option<Scelleur>,
    maitre: Option<Cle>,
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
    pub fn premier_compte(&mut self, nom: &str, mot: &[u8], src: &mut impl Sources) -> Resultat<Jeton> {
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
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur: true, groupe, epoque: 1, empreinte: Some(e), provisoire: false, chiffre: false, duree: DUREE_DEFAUT, coffre: None, table: None });
            s.noter(Evenement { heure, action: Action::PremierCompte, auteur: id, cible: id, nombre: 1 });
            Ok(())
        })?;
        // Cette seconde écriture remplace l'emplacement neuf : l'autre abîmé, il
        // permettrait sinon un nouveau premier compte.
        self.tracer(Action::Ouvrir, id, id, heure, |_| Ok(()))?;
        self.ouvrir_session(Preuve { id, scelleur: Some(scelleur), maitre: None }, src)
    }
    /// Session d'un compte dont la preuve et la trace sont déjà faites.
    fn ouvrir_session(&mut self, p: Preuve, src: &mut impl Sources) -> Resultat<Jeton> {
        let epoque = self.etat.compte(p.id).ok_or(Refus::Interdit)?.epoque;
        let jeton = src.alea();
        let par_code = p.scelleur.is_none();
        self.sessions.push(Session { jeton, compte: p.id, epoque, verrouillee: false, scelleur: p.scelleur, maitre: p.maitre, par_code });
        Ok(Jeton(jeton))
    }

    /// Compteur d'essais du compte, ou l'attente encore due.
    fn admettre(&mut self, compte: Id, src: &mut impl Sources) -> Resultat<usize> {
        let maintenant = src.instant();
        let i = match self.essais.iter().position(|e| e.compte == compte) {
            Some(i) => i,
            None => {
                self.essais.push(Essais { compte, manques: 0, a_noter: 0, libre: 0 });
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
        if let Some(n) = e.manques.checked_sub(ESSAIS_LIBRES) {
            e.libre = fin + (1000 << n.min(20)).min(ATTENTE_MAX_MS);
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
            let maitre = c.coffre.as_ref().and_then(|k| match &scelleur {
                Some(s) => k.ouvrir_mot(s, self.etat.domaine, c.id),
                None if secours => k.code()?.ouvrir(&Code::lire(mot)?.cle(), self.etat.domaine, c.id),
                None => None,
            });
            if scelleur.is_some() || maitre.is_some() {
                let id = c.id;
                (self.essais[i].manques, self.essais[i].libre) = (0, 0);
                return Ok(Preuve { id, scelleur, maitre });
            }
        }
        Err(self.manquer(i, src))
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
        let p = self.verifier(cible, mot, true, src)?;
        let heure = src.heure();
        let action = if p.scelleur.is_some() { Action::Ouvrir } else { Action::OuvrirParCode };
        // Pas de session sans sa trace.
        self.tracer(action, p.id, p.id, heure, |_| Ok(()))?;
        self.ouvrir_session(p, src)
    }

    /// À suivre jusqu'à `Prete` : tout autre appel est refusé avant.
    pub fn etape(&self, j: &Jeton) -> Resultat<Etape> {
        let c = self.compte_de_session(j)?;
        let s = &self.sessions[self.session(j)?];
        Ok(match &c.coffre {
            _ if c.provisoire || s.par_code => Etape::ChoisirMotDePasse,
            None => Etape::CreerCoffre,
            Some(_) if s.scelleur.is_some() && s.maitre.is_none() => Etape::RouvrirCoffre,
            Some(k) if k.code().is_none() => Etape::PoserCode,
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
        let (maitre, par_code) = (self.sessions[i].maitre.clone(), self.sessions[i].par_code);
        self.remplacer_mot_de_passe(id, neuf, maitre, par_code, src)
    }
    /// Ferme les sessions du compte et rend la nouvelle. Le coffre ouvert suit le
    /// nouveau mot de passe ; fermé, il garde ses enveloppes.
    fn remplacer_mot_de_passe(&mut self, id: Id, neuf: &[u8], maitre: Option<Cle>, oublier_code: bool, src: &mut impl Sources) -> Resultat<Jeton> {
        let (e, scelleur) = Empreinte::neuve(neuf, src.alea(), self.cout, &mut self.atelier)?;
        let enveloppe = maitre.as_ref().map(|m| self.envelopper(m, &scelleur, id, src));
        self.retoucher(Action::MotDePasse, id, id, src, |c| {
            (c.empreinte, c.provisoire) = (Some(e), false);
            if let (Some(k), Some(e)) = (&mut c.coffre, enveloppe) {
                k.poser(e);
                if oublier_code {
                    k.enveloppes.retain(|e| e.sceau != Sceau::Code);
                }
            }
        })?;
        self.ouvrir_session(Preuve { id, scelleur: Some(scelleur), maitre }, src)
    }
    fn envelopper(&self, maitre: &Cle, s: &Scelleur, id: Id, src: &mut impl Sources) -> Enveloppe {
        Enveloppe::fermer(maitre, &s.cle, Sceau::Mot { cout: s.cout, sel: s.sel }, self.etat.domaine, id, src)
    }
    fn retoucher_coffre(&mut self, action: Action, id: Id, src: &mut impl Sources, f: impl FnOnce(&mut Compte)) -> Resultat<()> {
        self.tracer(action, id, id, src.heure(), |s| {
            f(s.comptes.iter_mut().find(|c| c.id == id).ok_or(Refus::Absent)?);
            Ok(())
        })
    }
    /// `CreerCoffre`, ou `RouvrirCoffre` avec `abandonner` : ce que l'ancien coffre
    /// protégeait devient illisible pour toujours. `code` a déjà été noté.
    pub fn creer_coffre(&mut self, j: &Jeton, chiffre: bool, abandonner: bool, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, if abandonner { Etape::RouvrirCoffre } else { Etape::CreerCoffre })?;
        let i = self.session(j)?;
        let s = self.sessions[i].scelleur.clone().ok_or(Refus::Interdit)?;
        let maitre = coffre::maitre_neuf(src);
        let mut neuf = Coffre::default();
        neuf.poser(self.envelopper(&maitre, &s, id, src));
        neuf.poser(Enveloppe::fermer(&maitre, &code.cle(), Sceau::Code, self.etat.domaine, id, src));
        self.retoucher_coffre(Action::CreerCoffre, id, src, |c| (c.coffre, c.chiffre) = (Some(neuf), chiffre))?;
        let i = self.session(j)?;
        self.sessions[i].maitre = Some(maitre);
        Ok(())
    }
    /// `RouvrirCoffre` : `preuve` est l'ancien mot de passe ou le code de secours. Un code
    /// ne sert qu'une fois : `PoserCode` suit.
    pub fn rouvrir_coffre(&mut self, j: &Jeton, preuve: &[u8], src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, Etape::RouvrirCoffre)?;
        let essai = self.admettre(id, src)?;
        let k = self.etat.compte(id).and_then(|c| c.coffre.clone()).ok_or(Refus::Interdit)?;
        let domaine = self.etat.domaine;
        let mut maitre = Code::lire(preuve).and_then(|c| k.code()?.ouvrir(&c.cle(), domaine, id));
        let par_code = maitre.is_some();
        if let (None, Some((e, cout, sel))) = (&maitre, k.mot()) {
            maitre = e.ouvrir(&mot_de_passe::sceller(preuve, sel, cout, &mut self.atelier)?, domaine, id);
        }
        let Some(maitre) = maitre else { return Err(self.manquer(essai, src)) };
        (self.essais[essai].manques, self.essais[essai].libre) = (0, 0);
        let i = self.session(j)?;
        let s = self.sessions[i].scelleur.clone().ok_or(Refus::Interdit)?;
        let e = self.envelopper(&maitre, &s, id, src);
        self.retoucher_coffre(Action::RouvrirCoffre, id, src, |c| if let Some(k) = &mut c.coffre {
            k.poser(e);
            if par_code {
                k.enveloppes.retain(|e| e.sceau != Sceau::Code);
            }
        })?;
        let i = self.session(j)?;
        self.sessions[i].maitre = Some(maitre);
        Ok(())
    }
    /// `PoserCode` : `code` a déjà été noté.
    pub fn poser_code(&mut self, j: &Jeton, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, Etape::PoserCode)?;
        let i = self.session(j)?;
        let maitre = self.sessions[i].maitre.clone().ok_or(Refus::Interdit)?;
        let e = Enveloppe::fermer(&maitre, &code.cle(), Sceau::Code, self.etat.domaine, id, src);
        self.retoucher_coffre(Action::CreerCoffre, id, src, |c| if let Some(k) = &mut c.coffre { k.poser(e) })
    }
    /// Fin de la connexion : les clés de la session, une seule fois. Rien de secret
    /// ne reste ici ensuite. Le second résultat est le choix du compte.
    pub fn prendre_cles(&mut self, j: &Jeton) -> Resultat<(Cles, bool)> {
        self.attendre_etape(j, Etape::Prete)?;
        let chiffre = self.auteur(j)?.chiffre;
        let i = self.session(j)?;
        self.sessions[i].scelleur = None;
        let maitre = self.sessions[i].maitre.take().ok_or(Refus::Interdit)?;
        Ok((Cles::de(&maitre), chiffre))
    }
    /// Clé d'une racine surprotégée. Le mot de passe est redemandé à chaque fois : une
    /// session ouverte ne suffit pas. Le code de secours n'est pas accepté ici.
    pub fn ouvrir_surprotege(&mut self, j: &Jeton, mot: &[u8], racine: u64, src: &mut impl Sources) -> Resultat<Cle> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        let maitre = coffre::exige(self.verifier(Some(id), mot, false, src)?.maitre)?;
        self.tracer(Action::OuvrirSurprotege, id, id, src.heure(), |_| Ok(()))?;
        Ok(coffre::surprotegee(&maitre, racine))
    }
    /// Première moitié du remplacement du code de secours : le mot de passe, avant de montrer
    /// quoi que ce soit. L'ancien code vaut encore tant que `remplacer_code` n'a pas réussi.
    pub fn renouveler_code(&mut self, j: &Jeton, mot: &[u8], src: &mut impl Sources) -> Resultat<Renouvellement> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        Ok(Renouvellement(id, coffre::exige(self.verifier(Some(id), mot, false, src)?.maitre)?))
    }
    /// `code` a déjà été noté. L'ancien ne vaut plus rien.
    pub fn remplacer_code(&mut self, j: &Jeton, r: Renouvellement, code: &Code, src: &mut impl Sources) -> Resultat<()> {
        let id = self.attendre_etape(j, Etape::Prete)?;
        if r.0 != id {
            return Err(Refus::Interdit);
        }
        let e = Enveloppe::fermer(&r.1, &code.cle(), Sceau::Code, self.etat.domaine, id, src);
        self.retoucher_coffre(Action::RenouvelerCode, id, src, |c| if let Some(k) = &mut c.coffre { k.poser(e) })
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
    /// `present` : le support est là. Sinon la trace attend la prochaine écriture.
    pub fn deverrouiller(&mut self, j: &Jeton, mot: &[u8], present: bool, src: &mut impl Sources) -> Resultat<()> {
        let i = self.session(j)?;
        if !self.sessions[i].verrouillee {
            return Err(Refus::Interdit);
        }
        let id = self.verifier(Some(self.sessions[i].compte), mot, false, src)?.id;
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
        let (e, _) = Empreinte::neuve(mot, src.alea(), self.cout, &mut self.atelier)?;
        let (id, groupe, heure) = (src.alea(), src.alea(), src.heure());
        self.tracer(Action::Creer, auteur, id, heure, |s| {
            s.groupes.push(Groupe { id: groupe, nom: nom.into(), membres: Vec::new() });
            s.comptes.push(Compte { id, nom: nom.into(), statut: Statut::Actif, administrateur, groupe, epoque: 1, empreinte: Some(e), provisoire: true, chiffre: false, duree: DUREE_DEFAUT, coffre: None, table: None });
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
            (c.provisoire, c.chiffre, c.coffre) = (false, false, None);
            c.table = None;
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
        let maitre = self.verifier(Some(id), ancien, false, src)?.maitre;
        self.remplacer_mot_de_passe(id, neuf, maitre, false, src)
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
