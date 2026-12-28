// SPDX-License-Identifier: MIT
//! Contenu du registre et son codage : longueurs explicites, petit-boutiste,
//! toute incohérence refusée à la lecture.
use crate::{Id, Refus, Resultat, coffre::{CleGardee, Coffre, ENVELOPPES_MAX, Enveloppe, Sceau}, fido::{CLES_MAX, IDENTIFIANT_MAX, Inscrite}, mot_de_passe::{Cout, Empreinte}, totp::Totp};
use alloc::{collections::VecDeque, string::String, vec::Vec};

pub const NOM_MAX: usize = 32;
/// Suppressions comprises : l'identifiant d'un compte supprimé n'est jamais repris.
pub const UTILISATEURS_MAX: usize = 64;
pub const GROUPES_MAX: usize = 64;
pub const DUREE_DEFAUT: u8 = 15;
pub const DUREE_MAX: u8 = 60;
/// Octets d'une table crontab, et de toutes ensemble : le reste du registre garde sa place.
pub const TABLE_MAX: usize = 16 * 1024;
pub const TABLES_MAX: usize = 128 * 1024;
/// Clés de sécurité de tous les comptes ensemble, pour la même raison.
pub const CLES_TOTAL: usize = 48;
/// Au-delà, le plus ancien évènement est retiré ; `premier` dit combien l'ont été.
pub const EVENEMENTS_MAX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Statut {
    Actif = 1,
    Suspendu = 2,
    /// Tombe : garde l'identifiant, sans mot de passe ni groupe.
    Supprime = 3,
}

/// Seconde preuve qu'un administrateur peut exiger d'un compte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Methode {
    /// Clé de sécurité FIDO2.
    Yubikey = 1,
    /// Codes à 6 chiffres d'une application.
    Totp = 2,
    /// Carte à puce PIV, avec son code PIN.
    Piv = 3,
}
impl Methode {
    const TOUTES: [(Self, &str); 3] = [(Self::Yubikey, "yubikey"), (Self::Totp, "totp"), (Self::Piv, "piv")];
    pub fn nom(self) -> &'static str {
        Self::TOUTES.iter().find(|m| m.0 == self).map_or("", |m| m.1)
    }
    pub fn nommee(nom: &str) -> Option<Self> {
        Self::TOUTES.iter().find(|m| m.1 == nom).map(|m| m.0)
    }
    fn lire(n: u8) -> Option<Self> {
        Self::TOUTES.iter().find(|m| m.0 as u8 == n).map(|m| m.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compte {
    pub id: Id,
    pub nom: String,
    pub statut: Statut,
    pub administrateur: bool,
    /// Groupe principal.
    pub groupe: Id,
    /// Change à chaque retrait de droit ou nouveau mot de passe : les sessions
    /// ouvertes avant ne valent plus rien.
    pub epoque: u64,
    pub(crate) empreinte: Option<Empreinte>,
    /// Mot de passe choisi par un administrateur : il ne sert qu'à en choisir un autre.
    pub provisoire: bool,
    /// Choix du compte, fait avec son coffre : son dossier personnel est chiffré.
    pub chiffre: bool,
    /// Minutes pendant lesquelles un programme autorisé sur une donnée surprotégée n'a plus à
    /// redemander. Zéro : à chaque lancement.
    pub duree: u8,
    /// Méthode exigée par un administrateur. Le compte l'inscrit à sa prochaine connexion, et
    /// ne peut plus s'en passer.
    pub exigee: Option<Methode>,
    /// Plus aucun nouvel appareil USB pendant ses sessions, voir `Etat::usb_bloque`.
    pub usb_bloque: bool,
    /// Absent jusqu'à la première connexion.
    pub(crate) coffre: Option<Coffre>,
    /// Codes à 6 chiffres. Jamais avec une clé de sécurité, qui prouve davantage.
    pub(crate) totp: Option<Totp>,
    /// Tâches planifiées, telles que tapées. Une table vide n'est pas une table absente.
    pub(crate) table: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groupe {
    pub id: Id,
    pub nom: String,
    /// Membres supplémentaires, en plus de ceux dont c'est le groupe principal.
    pub membres: Vec<Id>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    PremierCompte = 1,
    Creer = 2,
    Supprimer = 3,
    Suspendre = 4,
    Reactiver = 5,
    MotDePasse = 6,
    CreerGroupe = 7,
    SupprimerGroupe = 8,
    AjouterMembre = 9,
    RetirerMembre = 10,
    Ouvrir = 11,
    /// Regroupe les essais manqués depuis le dernier enregistrement.
    EssaisManques = 12,
    Verrouiller = 13,
    Deverrouiller = 14,
    Fermer = 15,
    /// Coffre créé, ou refait après un abandon.
    CreerCoffre = 16,
    /// Coffre rouvert avec un ancien mot de passe ou le code de secours.
    RouvrirCoffre = 17,
    /// Connexion avec le code de secours.
    OuvrirParCode = 18,
    /// Accès donné pour la session à une donnée surprotégée.
    OuvrirSurprotege = 19,
    ChoisirDuree = 20,
    RenouvelerCode = 21,
    PoserTable = 22,
    SupprimerTable = 23,
    /// Table d'un autre compte lue par un administrateur.
    LireTable = 24,
    /// Table d'un autre compte demandée sans en avoir le droit.
    RefuserTable = 25,
    /// Clé de sécurité ajoutée à un compte, ou retirée.
    AjouterCle = 26,
    RetirerCle = 27,
    /// Clés d'un compte retirées par un administrateur.
    LibererCles = 28,
    /// Connexion avec le code de secours à la place de la clé de sécurité.
    OuvrirSansCle = 29,
    /// Méthode de connexion exigée d'un compte, ou plus.
    ExigerMethode = 30,
    LeverMethode = 31,
    /// Codes à 6 chiffres d'une application, ajoutés ou retirés.
    PoserTotp = 32,
    RetirerTotp = 33,
    /// Carte à puce PIV ajoutée à un compte, ou retirée.
    AjouterCarte = 34,
    RetirerCarte = 35,
    /// Ports USB bloqués pendant les sessions d'un compte, ou rendus.
    BloquerUsb = 36,
    PermettreUsb = 37,
    /// De même pour tout le serveur. La cible est l'auteur.
    BloquerUsbServeur = 38,
    PermettreUsbServeur = 39,
}
impl Action {
    fn lire(n: u8) -> Option<Self> {
        use Action::*;
        [PremierCompte, Creer, Supprimer, Suspendre, Reactiver, MotDePasse, CreerGroupe, SupprimerGroupe, AjouterMembre,
         RetirerMembre, Ouvrir, EssaisManques, Verrouiller, Deverrouiller, Fermer, CreerCoffre, RouvrirCoffre, OuvrirParCode, OuvrirSurprotege, ChoisirDuree, RenouvelerCode,
         PoserTable, SupprimerTable, LireTable, RefuserTable, AjouterCle, RetirerCle, LibererCles, OuvrirSansCle,
         ExigerMethode, LeverMethode, PoserTotp, RetirerTotp, AjouterCarte, RetirerCarte,
         BloquerUsb, PermettreUsb, BloquerUsbServeur, PermettreUsbServeur]
            .into_iter().find(|a| *a as u8 == n)
    }
}

/// Aucun secret, et aucun nom tapé pour un compte inconnu : c'est souvent un
/// mot de passe saisi à la mauvaise place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evenement {
    /// Heure de la machine, en secondes depuis 1970, ou zéro si inconnue.
    pub heure: u64,
    pub action: Action,
    /// Auteur, ou zéro avant toute identification.
    pub auteur: Id,
    /// Compte ou groupe visé.
    pub cible: Id,
    pub nombre: u32,
}

/// Essais manqués, gardés pour que l'attente survive à un redémarrage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Manques {
    /// Zéro : noms inconnus, comptés ensemble.
    pub compte: Id,
    /// Codes à 6 chiffres, comptés à part.
    pub codes: bool,
    /// Depuis la dernière preuve juste.
    pub nombre: u32,
    /// Pas encore dans le journal des évènements.
    pub a_noter: u32,
}
/// Deux compteurs par compte, et celui des noms inconnus.
const MANQUES_MAX: usize = 2 * UTILISATEURS_MAX + 1;
/// À la place d'un rang de compte.
const INCONNUS: u8 = u8::MAX;
const _: () = assert!(UTILISATEURS_MAX < INCONNUS as usize);

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Etat {
    /// Tiré au premier compte. Zéro : aucun compte n'a jamais existé.
    pub domaine: Id,
    /// Plus aucun nouvel appareil USB, qui que ce soit de connecté. Restent le clavier du
    /// démarrage, la clé de démarrage et les clés de sécurité.
    pub usb_bloque: bool,
    pub(crate) manques: Vec<Manques>,
    pub comptes: Vec<Compte>,
    pub groupes: Vec<Groupe>,
    /// Rang du plus ancien évènement gardé.
    pub premier: u64,
    pub evenements: VecDeque<Evenement>,
}

pub fn nom_valide(s: &str) -> bool {
    s.len() <= NOM_MAX && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

struct Lecture<'a>(&'a [u8]);
impl<'a> Lecture<'a> {
    fn octets(&mut self, n: usize) -> Resultat<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Refus::Illisible)?;
        self.0 = b;
        Ok(a)
    }
    fn fixe<const N: usize>(&mut self) -> Resultat<[u8; N]> {
        let (a, b) = self.0.split_first_chunk::<N>().ok_or(Refus::Illisible)?;
        self.0 = b;
        Ok(*a)
    }
    fn octet(&mut self) -> Resultat<u8> {
        self.fixe::<1>().map(|b| b[0])
    }
    fn u32(&mut self) -> Resultat<u32> {
        self.fixe().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Resultat<u64> {
        self.fixe().map(u64::from_le_bytes)
    }
    fn cout(&mut self) -> Resultat<Cout> {
        Ok(Cout { memoire_kio: self.u32()?, passes: self.u32()?, voies: self.u32()? })
    }
    fn enveloppe(&mut self, sceau: Sceau) -> Resultat<Enveloppe> {
        Ok(Enveloppe { sceau, nonce: self.fixe()?, marque: self.fixe()?, cle: self.fixe()? })
    }
    fn nombre(&mut self, max: usize) -> Resultat<usize> {
        let n = u16::from_le_bytes(self.fixe()?).into();
        if n > max { Err(Refus::Illisible) } else { Ok(n) }
    }
    fn nom(&mut self) -> Resultat<String> {
        let n = self.octet()?.into();
        let s = core::str::from_utf8(self.octets(n)?).ok().filter(|s| nom_valide(s)).ok_or(Refus::Illisible)?;
        Ok(s.into())
    }
}
fn ecrire_nombre(v: &mut Vec<u8>, n: usize) {
    v.extend(u16::try_from(n).expect("borné par les maxima").to_le_bytes());
}
fn ecrire_cout(v: &mut Vec<u8>, c: Cout) {
    [c.memoire_kio, c.passes, c.voies].iter().for_each(|n| v.extend(n.to_le_bytes()));
}
fn ecrire_enveloppe(v: &mut Vec<u8>, e: &Enveloppe) {
    v.extend(e.nonce);
    v.extend(e.marque);
    v.extend(e.cle);
}
fn ecrire_nom(v: &mut Vec<u8>, s: &str) {
    v.push(s.len() as u8);
    v.extend(s.as_bytes());
}

impl Etat {
    pub fn compte(&self, id: Id) -> Option<&Compte> {
        self.comptes.iter().find(|c| c.id == id)
    }
    /// Compte vivant de ce nom. Une tombe ne répond jamais à son ancien nom.
    pub fn nomme(&self, nom: &str) -> Option<&Compte> {
        self.comptes.iter().find(|c| c.statut != Statut::Supprime && c.nom == nom)
    }
    pub fn groupe(&self, id: Id) -> Option<&Groupe> {
        self.groupes.iter().find(|g| g.id == id)
    }
    pub fn groupe_nomme(&self, nom: &str) -> Option<&Groupe> {
        self.groupes.iter().find(|g| g.nom == nom)
    }
    /// Groupe principal, puis groupes supplémentaires.
    pub fn groupes_de(&self, id: Id) -> impl Iterator<Item = &Groupe> {
        let principal = self.compte(id).and_then(|c| self.groupe(c.groupe));
        principal.into_iter().chain(self.groupes.iter().filter(move |g| g.membres.contains(&id)))
    }
    pub(crate) fn administrateurs(&self) -> usize {
        self.comptes.iter().filter(|c| c.statut == Statut::Actif && c.administrateur).count()
    }
    /// Octets de toutes les tables.
    pub(crate) fn tables(&self) -> usize {
        self.comptes.iter().filter_map(|c| c.table.as_ref()).map(Vec::len).sum()
    }
    pub(crate) fn cles(&self) -> usize {
        self.comptes.iter().filter_map(|c| c.coffre.as_ref()).map(|k| k.cles.len()).sum()
    }
    pub(crate) fn noter(&mut self, e: Evenement) {
        if self.evenements.len() == EVENEMENTS_MAX {
            self.evenements.pop_front();
            self.premier += 1;
        }
        self.evenements.push_back(e);
    }

    pub(crate) fn ecrire(&self) -> Vec<u8> {
        let mut v = Vec::from(self.domaine);
        v.push(self.usb_bloque.into());
        ecrire_nombre(&mut v, self.comptes.len());
        for c in &self.comptes {
            v.extend(c.id);
            ecrire_nom(&mut v, &c.nom);
            v.extend([c.statut as u8, c.administrateur.into()]);
            v.extend(c.groupe);
            v.extend(c.epoque.to_le_bytes());
            v.push(c.empreinte.is_some().into());
            if let Some(e) = &c.empreinte {
                ecrire_cout(&mut v, e.cout);
                v.extend(e.sel);
                v.extend(e.valeur);
            }
            v.extend([u8::from(c.provisoire), u8::from(c.chiffre), c.duree, c.exigee.map_or(0, |m| m as u8), c.usb_bloque.into()]);
            let enveloppes = c.coffre.as_ref().map_or(&[][..], |c| &c.enveloppes);
            ecrire_nombre(&mut v, enveloppes.len());
            for e in enveloppes {
                match e.sceau {
                    Sceau::Mot { cout, sel } => {
                        v.push(1);
                        ecrire_cout(&mut v, cout);
                        v.extend(sel);
                    }
                    Sceau::Code => v.push(2),
                    Sceau::Paire(n) => v.extend([3, n]),
                    Sceau::Cle => unreachable!("refusé par `coherent`"),
                }
                ecrire_enveloppe(&mut v, e);
            }
            let cles = c.coffre.as_ref().map_or(&[][..], |c| &c.cles);
            ecrire_nombre(&mut v, cles.len());
            for k in cles {
                ecrire_nom(&mut v, &k.nom);
                v.push(k.inscrite.carte.into());
                v.push(k.inscrite.identifiant.len() as u8);
                v.extend(&k.inscrite.identifiant);
                v.extend(k.inscrite.publique);
                v.extend(k.inscrite.compteur.to_le_bytes());
                ecrire_enveloppe(&mut v, &k.enveloppe);
            }
            v.push(c.totp.is_some().into());
            if let Some(t) = &c.totp {
                v.extend(t.sel);
                v.extend(t.ecart.to_le_bytes());
                v.extend(t.dernier.to_le_bytes());
            }
            v.push(c.table.is_some().into());
            if let Some(t) = &c.table {
                ecrire_nombre(&mut v, t.len());
                v.extend(t);
            }
        }
        ecrire_nombre(&mut v, self.manques.len());
        for m in &self.manques {
            // Le rang du compte suffit, et prend moins de place que son identifiant.
            v.push(self.comptes.iter().position(|c| c.id == m.compte).map_or(INCONNUS, |i| i as u8));
            v.push(m.codes.into());
            v.extend(m.nombre.to_le_bytes());
            v.extend(m.a_noter.to_le_bytes());
        }
        ecrire_nombre(&mut v, self.groupes.len());
        for g in &self.groupes {
            v.extend(g.id);
            ecrire_nom(&mut v, &g.nom);
            ecrire_nombre(&mut v, g.membres.len());
            g.membres.iter().for_each(|m| v.extend(m));
        }
        v.extend(self.premier.to_le_bytes());
        ecrire_nombre(&mut v, self.evenements.len());
        for e in &self.evenements {
            v.extend(e.heure.to_le_bytes());
            v.push(e.action as u8);
            v.extend(e.auteur);
            v.extend(e.cible);
            v.extend(e.nombre.to_le_bytes());
        }
        v
    }

    pub(crate) fn relire(octets: &[u8]) -> Resultat<Self> {
        let mut l = Lecture(octets);
        let mut s = Self { domaine: l.fixe()?, usb_bloque: l.booleen()?, ..Self::default() };
        for _ in 0..l.nombre(UTILISATEURS_MAX)? {
            let (id, nom) = (l.fixe()?, l.nom()?);
            let statut = match l.octet()? {
                1 => Statut::Actif,
                2 => Statut::Suspendu,
                3 => Statut::Supprime,
                _ => return Err(Refus::Illisible),
            };
            let administrateur = l.booleen()?;
            let (groupe, epoque) = (l.fixe()?, l.u64()?);
            let empreinte = if l.booleen()? {
                Some(Empreinte { cout: l.cout()?, sel: l.fixe()?, valeur: l.fixe()? })
            } else {
                None
            };
            let (provisoire, chiffre, duree) = (l.booleen()?, l.booleen()?, l.octet()?);
            let exigee = match l.octet()? {
                0 => None,
                n => Some(Methode::lire(n).ok_or(Refus::Illisible)?),
            };
            let usb_bloque = l.booleen()?;
            let enveloppes = (0..l.nombre(ENVELOPPES_MAX)?).map(|_| {
                let sceau = match l.octet()? {
                    1 => Sceau::Mot { cout: l.cout()?, sel: l.fixe()? },
                    2 => Sceau::Code,
                    3 => Sceau::Paire(l.octet()?),
                    _ => return Err(Refus::Illisible),
                };
                l.enveloppe(sceau)
            }).collect::<Resultat<Vec<_>>>()?;
            let cles = (0..l.nombre(CLES_MAX)?).map(|_| {
                let (nom, carte) = (l.nom()?, l.booleen()?);
                let n = usize::from(l.octet()?);
                let identifiant = l.octets(n).ok().filter(|_| n <= IDENTIFIANT_MAX).ok_or(Refus::Illisible)?.to_vec();
                let inscrite = Inscrite { carte, identifiant, publique: l.fixe()?, compteur: l.u32()? };
                Ok(CleGardee { nom, inscrite, enveloppe: l.enveloppe(Sceau::Cle)? })
            }).collect::<Resultat<Vec<_>>>()?;
            if enveloppes.is_empty() && !cles.is_empty() {
                return Err(Refus::Illisible);
            }
            let coffre = (!enveloppes.is_empty()).then_some(Coffre { enveloppes, cles });
            let totp = if l.booleen()? {
                Some(Totp { sel: l.fixe()?, ecart: l.fixe().map(i32::from_le_bytes)?, dernier: l.u64()? })
            } else {
                None
            };
            let table = if l.booleen()? {
                let n = l.nombre(TABLE_MAX)?;
                Some(l.octets(n)?.to_vec())
            } else {
                None
            };
            s.comptes.push(Compte { id, nom, statut, administrateur, groupe, epoque, empreinte, provisoire, chiffre, duree, exigee, usb_bloque, coffre, totp, table });
        }
        for _ in 0..l.nombre(MANQUES_MAX)? {
            let compte = match l.octet()? {
                INCONNUS => [0; 16],
                i => s.comptes.get(usize::from(i)).ok_or(Refus::Illisible)?.id,
            };
            s.manques.push(Manques { compte, codes: l.booleen()?, nombre: l.u32()?, a_noter: l.u32()? });
        }
        for _ in 0..l.nombre(GROUPES_MAX)? {
            let (id, nom) = (l.fixe()?, l.nom()?);
            let n = l.nombre(UTILISATEURS_MAX)?;
            let membres = (0..n).map(|_| l.fixe()).collect::<Resultat<_>>()?;
            s.groupes.push(Groupe { id, nom, membres });
        }
        s.premier = l.u64()?;
        for _ in 0..l.nombre(EVENEMENTS_MAX)? {
            s.evenements.push_back(Evenement {
                heure: l.u64()?,
                action: Action::lire(l.octet()?).ok_or(Refus::Illisible)?,
                auteur: l.fixe()?,
                cible: l.fixe()?,
                nombre: l.u32()?,
            });
        }
        if !l.0.is_empty() || !s.coherent() {
            return Err(Refus::Illisible);
        }
        Ok(s)
    }

    /// Ce que tout registre écrit ici respecte. Exigé aussi avant d'écrire.
    pub(crate) fn coherent(&self) -> bool {
        if self.comptes.is_empty() {
            // Seul un support vierge n'a aucun compte.
            return *self == Self::default();
        }
        let comptes = self.comptes.iter().enumerate().all(|(i, c)| {
            let vivant = c.statut != Statut::Supprime;
            c.id != [0; 16]
                && self.comptes[..i].iter().all(|a| a.id != c.id && !(vivant && a.statut != Statut::Supprime && a.nom == c.nom))
                && c.empreinte.is_some() == vivant
                && c.empreinte.as_ref().is_none_or(|e| e.cout.admis())
                && c.coffre.as_ref().is_none_or(|k| vivant && k.coherent())
                && c.totp.as_ref().is_none_or(|t| t.coherent() && c.coffre.as_ref().is_some_and(|k| !k.renforce()))
                && c.duree <= DUREE_MAX
                && (!c.chiffre || c.coffre.is_some())
                && (!c.provisoire && c.exigee.is_none() && !c.usb_bloque || vivant)
                && c.table.as_ref().is_none_or(|t| vivant && t.len() <= TABLE_MAX)
                && (vivant && self.groupe(c.groupe).is_some() || !vivant && c.groupe == [0; 16] && !c.administrateur)
        });
        let groupes = self.groupes.iter().enumerate().all(|(i, g)| {
            g.id != [0; 16]
                && self.groupes[..i].iter().all(|a| a.id != g.id && a.nom != g.nom)
                && self.compte(g.id).is_none()
                && g.membres.iter().enumerate().all(|(j, m)| {
                    !g.membres[..j].contains(m)
                        && self.compte(*m).is_some_and(|c| c.statut != Statut::Supprime && c.groupe != g.id)
                })
        });
        let manques = self.manques.iter().enumerate().all(|(i, m)| {
            (m.nombre != 0 || m.a_noter != 0)
                && self.manques[..i].iter().all(|a| (a.compte, a.codes) != (m.compte, m.codes))
                && (m.compte == [0; 16] && !m.codes || self.compte(m.compte).is_some_and(|c| c.statut != Statut::Supprime))
        });
        self.domaine != [0; 16] && self.administrateurs() != 0 && comptes && groupes && manques && self.tables() <= TABLES_MAX && self.cles() <= CLES_TOTAL
    }
}
impl Lecture<'_> {
    fn booleen(&mut self) -> Resultat<bool> {
        match self.octet()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Refus::Illisible),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EMPLACEMENT, coffre::PAIRES};

    /// Le pire registre permis tient dans son emplacement : aucune limite n'est mensongère.
    #[test]
    fn maxima_ensemble() {
        let id = |n: usize| u128::to_le_bytes(n as u128 + 1);
        let enveloppe = |sceau| Enveloppe { sceau, nonce: [1; 24], marque: [2; 16], cle: [3; 32] };
        let (cout, nom) = (Cout::ORDINAIRE, |n: usize| alloc::format!("{:a<30}{n:02}", "a"));
        // Point de base de P-256 : une clé publique valide.
        let g = p256::AffinePoint::GENERATOR;
        let publique = <[u8; 64]>::try_from(&p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&g, false).as_bytes()[1..]).unwrap();
        let mut s = Etat { domaine: id(999), premier: u64::MAX, ..Etat::default() };
        for n in 0..UTILISATEURS_MAX {
            let mut enveloppes = alloc::vec![enveloppe(Sceau::Mot { cout, sel: [1; 16] }), enveloppe(Sceau::Code)];
            enveloppes.extend((0..PAIRES.len()).map(|n| enveloppe(Sceau::Paire(n as u8))));
            let cles = (0..if n < CLES_TOTAL / CLES_MAX { CLES_MAX } else { 0 }).map(|c| CleGardee {
                nom: nom(c), inscrite: Inscrite { carte: false, identifiant: alloc::vec![c as u8; IDENTIFIANT_MAX], publique, compteur: 1 }, enveloppe: enveloppe(Sceau::Cle),
            }).collect();
            s.comptes.push(Compte {
                id: id(n), nom: nom(n), statut: Statut::Actif, administrateur: true, groupe: id(100 + n), epoque: 1,
                empreinte: Some(Empreinte { cout, sel: [1; 16], valeur: [0; 32] }), provisoire: false, chiffre: true, duree: DUREE_MAX, exigee: Some(Methode::Yubikey), usb_bloque: true,
                coffre: Some(Coffre { enveloppes, cles }), totp: None, table: Some(alloc::vec![b'a'; TABLES_MAX / UTILISATEURS_MAX]),
            });
            s.groupes.push(Groupe { id: id(100 + n), nom: nom(n), membres: (0..UTILISATEURS_MAX).filter(|m| *m != n).map(id).collect() });
        }
        s.manques = (0..UTILISATEURS_MAX).flat_map(|n| [false, true].map(|codes| (id(n), codes))).chain([([0; 16], false)])
            .map(|(compte, codes)| Manques { compte, codes, nombre: u32::MAX, a_noter: 1 }).collect();
        assert_eq!(s.manques.len(), MANQUES_MAX);
        for _ in 0..EVENEMENTS_MAX {
            s.noter(Evenement { heure: 1, action: Action::Ouvrir, auteur: id(0), cible: id(0), nombre: 1 });
        }
        assert!(s.coherent());
        let v = s.ecrire();
        assert!(v.len() + 52 <= EMPLACEMENT, "{} octets", v.len());
        assert!(Etat::relire(&v).unwrap() == s);
    }
}
