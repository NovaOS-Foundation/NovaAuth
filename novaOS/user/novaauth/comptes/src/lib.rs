// SPDX-License-Identifier: MIT
//! Comptes locaux d'un PC : utilisateurs, groupes, rôle d'administration, mots
//! de passe, sessions et journal de sécurité.
//!
//! Module pur : ni horloge, ni aléa, ni périphérique. L'appelant les fournit et
//! reste seul à posséder le support. Aucun type d'ici n'est un message : le
//! service qui reçoit les demandes sait déjà de quel canal elles viennent.
//!
//! Limite : sans autorité indépendante, remettre une ancienne copie entière du
//! support n'est pas détecté. Voir `novaauth-autorite-production-v0.24.0.md`.
#![no_std]
extern crate alloc;

mod cbor;
mod coffre;
mod etat;
mod fido;
mod magasin;
mod mot_de_passe;
mod registre;
mod piv;
mod totp;

pub use coffre::{Cles, Code};
pub use fido::{Canal, CleNeuve, Panne, Touche, CLES_MAX};
pub use etat::{CLES_TOTAL, nom_valide, Action, Compte, Etat, Evenement, Groupe, Methode, Statut, DUREE_DEFAUT, DUREE_MAX, EVENEMENTS_MAX, GROUPES_MAX, NOM_MAX, TABLE_MAX, TABLES_MAX, UTILISATEURS_MAX};
pub use magasin::{image_vierge, lire, Lu, Support, EMPLACEMENT};
pub use mot_de_passe::{Cout, MOT_DE_PASSE_MAX, MOT_DE_PASSE_MIN};
pub use piv::Carte;
pub use totp::{Accord, CodeJuste, Graine};
pub use registre::{Attente, Etape, Identite, Jeton, Planifie, Registre, Renouvellement, Seconde, Sources, SESSIONS_MAX};

pub type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Droit absent, session close ou verrouillée.
    Interdit,
    /// Nom ou mot de passe faux, compte inconnu ou suspendu : sans distinction.
    Echec,
    /// Trop d'essais : attendre ce nombre de millisecondes.
    Patienter(u64),
    /// Nom mal formé ou mot de passe trop court ou trop long.
    Saisie,
    Existe,
    Absent,
    /// Dernier administrateur, ou groupe encore principal d'un compte.
    EnUsage,
    Plein,
    /// Ce compte n'a pas de table crontab.
    SansTable,
    /// Ce compte n'a pas de clé de sécurité.
    SansCle,
    /// Ce compte n'a pas de codes à 6 chiffres.
    SansTotp,
    /// Code à 6 chiffres déjà accepté : attendre le suivant.
    DejaServi,
    /// Code juste, mais loin de l'heure du PC : le suivant dira si elle a changé.
    HeureChangee,
    /// Le PC n'a pas d'heure.
    SansHeure,
    /// Un administrateur exige cette méthode : elle ne se retire pas.
    Exigee,
    Memoire,
    /// Le support n'a jamais été préparé pour des comptes.
    NonPrepare,
    /// Contenu illisible : aucun compte n'est ouvert ni recréé.
    Illisible,
    /// L'écriture n'a pas pu être confirmée. Tout est fermé jusqu'à relecture.
    Incertain,
}
pub type Resultat<T> = Result<T, Refus>;
