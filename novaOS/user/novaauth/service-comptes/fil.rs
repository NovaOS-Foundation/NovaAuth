// SPDX-License-Identifier: MIT
//! Demandes du service des comptes au noyau, sur le portail privé (PORTAL).
//!
//! `appel(PORTAL, cle, operation << 32 | detail, adresse)`. La clé ne vaut que
//! pour le processus à qui le noyau l'a remise. Partagé avec NovaKernel.

/// Attend une demande, copiée dans `ECHANGE` octets. Rend `origine << 32 | longueur`.
pub const ATTENDRE: u32 = 1;
/// Réponse de `detail` octets à la demande de la session.
pub const REPONDRE: u32 = 2;
/// Fait saisir un secret sur la ligne du noyau, sous une question de `detail`
/// octets. Le secret remplace la question dans le tampon de `SECRET` octets.
/// `CANCELLED` : saisie abandonnée. Aucun programme ne voit ces frappes.
pub const SAISIR: u32 = 3;
/// `detail` = 1 : masque l'écran et retire le clavier à la session. 0 : les rend.
pub const VERROU: u32 = 4;
/// Identité du compte connecté, de `detail` octets (`IDENTITE`). Zéro : plus personne.
pub const SESSION: u32 = 5;
/// Numéro d'ouverture de la clé des comptes, zéro si elle est absente.
pub const OUVERTURE: u32 = 6;
/// Page de rang `detail` de la partition des comptes.
pub const LIRE: u32 = 7;
/// Page de rang `detail` de l'emplacement à écrire, dans l'ordre.
pub const POSER: u32 = 8;
/// Écrit l'emplacement `detail` sur la clé. Réussit seulement s'il a été relu.
pub const PUBLIER: u32 = 9;
/// Millisecondes depuis le démarrage.
pub const HEURE: u32 = 10;

/// Demande de la session nsh.
pub const DE_SESSION: u32 = 0;
/// La session nsh est finie : personne ne reste connecté.
pub const DE_FIN: u32 = 1;
/// Écran verrouillé par le noyau. La demande est le nom du compte à prouver.
pub const DE_VERROU: u32 = 2;

/// Identité : un octet pour l'administrateur, un pour le nombre de groupes, six à zéro,
/// l'identifiant du compte et son nom complété de zéros, puis chaque groupe de même,
/// principal en premier. Le noyau la remet telle quelle au service de fichiers.
pub const IDENTITE: usize = 8 + PERSONNE;
/// Identifiant de 16 octets et nom de 32.
pub const PERSONNE: usize = 48;
pub const GROUPES_MAX: usize = 64;

pub const PAGE: usize = 4096;
/// Même valeur que `ACCOUNT_BYTES` de l'ABI publique.
pub const ECHANGE: usize = 4096;
pub const SECRET: usize = 128;
pub const QUESTION_MAX: usize = SECRET;

/// Configuration remise au lancement.
pub const MAGIE: u64 = u64::from_le_bytes(*b"NVCPT001");
pub const C_MAGIE: usize = 0;
pub const C_CLE: usize = 1;
