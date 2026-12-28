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
/// Avec `VISIBLE` dans `detail`, la réponse s'affiche : elle n'est pas secrète.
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
/// Clés des fichiers du compte `CLES`, à remettre avant son identité.
pub const CLES: u32 = 11;
/// Copie la demande du service de fichiers en attente dans `DEMANDE_MAX` octets, et
/// rend sa longueur. Zéro : aucune.
pub const DEMANDE: u32 = 12;
/// Accorde cette demande : sa racine puis la clé, comme `ACCORD`, puis la durée en minutes
/// pendant laquelle le même programme n'aura plus à demander. Zéro : une seule fois.
pub const ACCORDER: u32 = 13;
/// Ajoute au planning en préparation un compte qui a des tâches, de `detail` octets : longueur
/// de son identité et 1 s'il est suspendu, en u32, puis cette identité et sa table. Avec
/// `detail` = 0, publie la préparation pour l'ouverture `adresse`, à la place de l'ancienne.
pub const PLANIFIER: u32 = 14;
pub const PLANIFIE_TETE: usize = 8;
/// Attend une clé de sécurité branchée, sous une question de `detail` octets. Tampon : un
/// numéro de branchement à écarter ou zéro, puis la question. Rend le numéro de la clé. Avec
/// `VISIBLE`, Entrée vaut réponse et rend zéro. `CANCELLED` : abandon.
pub const CLE_ATTENDRE: u32 = 15;
/// Porte une commande CTAP2 à la clé de sécurité. `detail` = longueur de la question | celle de
/// la commande << 8. Tampon de `CLE_OCTETS` : branchement, question, commande ; la réponse la
/// remplace, et sa longueur est rendue. `REFUSED` : clé partie ou muette.
pub const CLE_ECHANGER: u32 = 16;
pub const CLE_OCTETS: usize = 4096;
/// Retirer la clé du branchement `adresse` verrouille l'écran. Zéro : plus aucune.
pub const CLE_TENIR: u32 = 17;
/// Montre à l'écran le QR code d'une adresse de `detail` octets, que seul le noyau dessine.
/// Zéro : l'efface. Le noyau l'efface aussi quand l'écran se masque ou que la session finit.
pub const QR: u32 = 18;
pub const QR_MAX: usize = 256;
/// `detail` = 1 : un administrateur bloque les ports USB, pour tous ou pour le compte connecté.
/// Ce qui sert à se connecter reste admis. 0 : ports ordinaires.
pub const USB: u32 = 19;
/// Ce que l'écran de connexion peut proposer : situation de la clé d'ouverture `OUVERTURE` |
/// longueur d'un message << 8, puis ce message. Finit une demande `DE_CONNEXION`.
pub const ACCUEIL: u32 = 20;
pub const ACCUEIL_MAX: usize = 256;
pub const S_ABSENTE: u32 = 0;
/// Clé neuve : seul le premier compte peut être créé.
pub const S_VIERGE: u32 = 1;
pub const S_PRETE: u32 = 2;
/// Personne ne peut se connecter ni créer de compte.
pub const S_ILLISIBLE: u32 = 3;
pub const VISIBLE: u32 = 1 << 16;

// --- Service de fichiers, avec sa propre clé de portail ---------------------------

/// Pose une demande de `detail` octets : action, rang du programme pour `A_OUVRIR`, six
/// zéros, racine, puis le chemin résolu par le service. Rend 1 si un accord de durée vaut
/// encore : il n'y a alors rien à demander. Une demande chasse la précédente et son accord.
pub const F_DEMANDER: u32 = 1;
/// Prend l'accord donné, `ACCORD` octets, une seule fois. `DENIED` : pas d'accord. Pour
/// `A_OUVRIR`, l'accord ne vaut ensuite que pour le prochain lancement du programme montré.
pub const F_PRENDRE: u32 = 2;
/// Nombre de fermetures : verrou d'écran, fin du programme accordé, ou lancement d'un
/// autre. Une nouvelle ferme ce qui est surprotégé.
pub const F_VERROUS: u32 = 3;

/// Identité du propriétaire de la tâche annoncée par `C_TACHE`, copiée dans `PAGE` octets.
/// Rend sa longueur, plus `TACHE_CLE` si c'est aussi le compte connecté : lui seul a donné
/// la clé de ses fichiers.
pub const F_TACHE: u32 = 4;
pub const TACHE_CLE: u64 = 1 << 32;
/// Copie dans `JOURNAL_MAX` octets le prochain ajout au journal cron d'un compte : sa
/// `PERSONNE`, puis du texte. Rend sa longueur, zéro s'il n'y en a pas.
pub const F_JOURNAL: u32 = 5;
/// Cet ajout est écrit, ou ne le sera jamais : passe au suivant.
pub const F_ECRIT: u32 = 6;
pub const JOURNAL_MAX: usize = 4096;

pub const A_PROTEGER: u8 = 1;
pub const A_OUVRIR: u8 = 2;
/// Rendre partageable une copie d'une donnée surprotégée.
pub const A_PARTAGER: u8 = 3;
pub const DEMANDE_TETE: usize = 16;
pub const DEMANDE_MAX: usize = 1024;
pub const ACCORD: usize = 40;
pub const ACCORD_DUREE: usize = ACCORD + 8;
pub const DUREE_MAX: u64 = 60;
/// Clés d'une session : compte (16), clé des fichiers (32), coffre (4), un octet si le
/// dossier personnel est chiffré, trois à zéro.
pub const CLES_OCTETS: usize = 56;
/// À la place du coffre et du reste, sans aucune clé : la session n'est ouverte que pour des
/// tâches planifiées.
pub const VEILLE: u64 = 1 << 40;
/// Configuration du service de fichiers : `CLES_OCTETS` sans le compte, puis sa clé de portail.
pub const C_FICHIERS: usize = 480;
/// Tâche planifiée à servir à côté de la session : numéro qui change à chaque début et à
/// chaque fin, puis les deux ports, zéro sans tâche. Écrits par le noyau, le numéro en dernier.
pub const C_TACHE: usize = 488;
/// Numéro qui change quand un ajout au journal attend.
pub const C_JOURNAL: usize = 491;

/// Demande de la session nsh.
pub const DE_SESSION: u32 = 0;
/// La session nsh est finie : personne ne reste connecté.
pub const DE_FIN: u32 = 1;
/// Écran verrouillé par le noyau. La demande est le nom du compte à prouver.
pub const DE_VERROU: u32 = 2;
/// La clé des comptes vient d'être ouverte : ses tâches ont besoin d'elle, pas d'une session.
pub const DE_CLE: u32 = 3;
/// Écran de connexion du noyau. La demande est le nom tapé, à connecter ou, sur une clé
/// neuve, à créer.
pub const DE_CONNEXION: u32 = 4;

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
