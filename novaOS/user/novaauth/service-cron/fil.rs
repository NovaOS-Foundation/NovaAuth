// SPDX-License-Identifier: MIT
//! Demandes du service cron au noyau, sur le portail privé (PORTAL).
//!
//! `appel(PORTAL, cle, operation << 32 | detail, adresse)`. Partagé avec NovaKernel.

/// Laisse passer `detail` secondes, même si l'heure du PC change entre-temps.
pub const ATTENDRE: u32 = 1;
/// Numéro du planning en cours, zéro tant qu'aucun n'a été publié depuis le démarrage. Il
/// change à chaque publication, et quand la clé des comptes s'en va.
pub const VERSION: u32 = 2;
/// Compte de rang `detail` du planning, copié dans `COMPTE_MAX` octets sous la forme donnée
/// par le service des comptes. Rend sa longueur, zéro après le dernier.
pub const COMPTE: u32 = 3;
/// Commande à lancer, de `detail` octets : voir `TETE`. Le noyau vérifie lui-même le compte et
/// ses droits au moment du lancement.
pub const LANCER: u32 = 4;
/// Rend 1 à la première demande depuis le démarrage du PC, puis 0 : les lignes `@reboot` ne
/// partent qu'une fois, même si ce service est relancé.
pub const DEMARRAGE: u32 = 5;

/// Longueur de l'identité et 1 si le compte est suspendu, en u32, avant l'identité et la table.
pub const COMPTE_TETE: usize = 8;
pub const COMPTE_MAX: usize = 20 * 1024;
/// Identifiant du compte, échéance en secondes depuis 1970, puis en u32 `MUETTE` ou zéro, et
/// les longueurs de la commande, de son entrée standard et de son environnement, qui suivent.
pub const TETE: usize = 40;
pub const LANCEMENT_MAX: usize = 20 * 1024;
/// La ligne commence par « - » : le lancement n'est pas noté.
pub const MUETTE: u32 = 1;
/// Ligne `@reboot`, sans échéance.
pub const AU_DEMARRAGE: u32 = 2;

/// Configuration remise au lancement.
pub const MAGIE: u64 = u64::from_le_bytes(*b"NVCRON01");
pub const C_MAGIE: usize = 0;
pub const C_CLE: usize = 1;
