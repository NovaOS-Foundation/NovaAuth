# NovaAuth · extraction 08A

[English](README.en.md) · [Reproduction hors ligne](migration/replay.md) · [Empreintes](migration/SHA256SUMS)

**Résultat différentiel conforme dans les profils décrits.** Les deux assemblages ont les mêmes 8 218 entrées contrôlées et les mêmes octets sur 437 chemins de produits. Le dépôt fournit les sources. La construction complète dépend de NovaOS et de ses sept fournisseurs verrouillés. Aucun changement de comportement ni nouvelle qualification matérielle.

## Sources et responsabilités

Base [NovaOS af302a9b](https://github.com/NaviStorm/NovaOS/tree/af302a9b0b63df88b9b808914c21ad4ffd4691de), arbre `2c3417486bc5ed9e73a268b8e2ea51542a15128e`. Projection `5c658da93fe5f0b68b410b374b92cb1e1688e64a`, arbre `a4d1feabf548a5c72b4b856ce523c65acbd92f9a`. Le commit de livraison ajoute les outils et preuves. Les chemins relatifs restent identiques.

La [partition nominative](migration/boundary.json) couvre les 192 chemins de [novaOS/user/novaauth](novaOS/user/novaauth). L’[inventaire](migration/inventory.json) fixe les 113 imports, soit 630 586 octets, et la [notice MIT](novaOS/LICENSE) contrôlée en place chez NovaSDK. Le [répertoire partagé](migration/mixed.json) conserve 70 voisins système et neuf témoins réservés chez NovaOS. Ces témoins comprennent des graines synthétiques et un vecteur cryptographique avec son lecteur. Ils restent absents de l’histoire projetée.

| Chemins | Rôle et dépendances |
|---|---|
| Racine, `src`, `examples`, `tests` | `novaos-identity` porte identités, groupes, politiques, révocation, reçus, distribution et données de récupération. Il dépend de NovaFS par chemin. `recuperation-lab` inclut `distribution-lab`, qui inclut `politiques-lab`. |
| `service`, `recuperation` | `novaos-auth-session` et `novaos-recovery` portent notamment possession, sessions, cache, dossiers, enveloppes et cadrage. Les trois espaces Cargo distincts restent en 0.1.0, avec leurs verrous. |
| `autorite_qemu`, `transport_qemu` | Autorité Python/SQLite et transport privé de laboratoire. L’intégrateur conserve l’orchestration, les effecteurs VFS, les correctifs de profil et les politiques de distribution. NovaNet garde la pile réseau. Les bancs QEMU exigent Python 3.15 (groupes TLS) et `NOVAOS_TMPDIR` hors dépôt ; `recuperation_qemu.py` le vérifie avant toute sortie. |
| `src/paquet_elf.rs`, `service/paquet_lab.py` | Vérification pkg01 partagée. Le catalogue Drivers utilise identity hors UEFI et inclut le parseur par source sous UEFI. E2400 lit aussi le constructeur de paquet. |
| Hors projection | SDK garde ABI, clients et runtime. Kernel garde constructeur, IPC, tickets privilégiés, contrôle des capacités et révocation effective. Le stockage NovaOS écrit dans le profil correspondant et lit identity et le module invité de laboratoire. Shell garde ses clients. Aucun service NovaKeyStore ajouté. |

Les bancs mixtes, recettes, documents FR/EN et preuves de campagne restent consultables à la base historique. Les licences des dépendances sont inventoriées dans [l’environnement](migration/evidence/environment.json). Vérifier leurs notices avant redistribution, en particulier la disponibilité du code correspondant NovaFS sous MPL-2.0. Aucune dépendance tierce embarquée par cette extraction.

## Histoire et conservation

La [correspondance](migration/history.json) couvre les 659 commits accessibles depuis la base. 35 états projetés conservent auteurs, commetteurs, dates, décalages et messages. 592 états inchangés renvoient à leur cible et 32 états extérieurs restent sans projection. Les parents redondants par ascendance disparaissent. Les apports pertinents du second parent T6 restent accessibles. Aucun parent original n’importe les autres travaux. Une seconde projection depuis la restauration donne la même pointe et la même table.

Le [relevé de conservation](migration/evidence/conservation.json) décrit l’instantané privé. Le complément chiffré apporte six commits et 87 objets. La chaîne restaurée sur un magasin indépendant, sans alternates, passe Git strict pour 128 références, 1 147 commits et 27 979 objets. Cinq références techniques et treize objets supplémentaires sont conservés séparément. Contrôle des dix états de reprise et des 114 entrées. Deux journaux ignorés conservés, quatre caches reproductibles inventoriés. Les secrets non exportables et cibles externes restent en place sans promesse de restauration indépendante. R2, H19 et travaux privés restent à part. La livraison se restaure séparément avec son bundle chiffré et la procédure privée.

## Qualification du 8 décembre 2026

[Comparaison](migration/evidence/comparison.json) · [commandes, passages et produits](migration/evidence/pairs.json) · [contre-épreuves](migration/evidence/gates.json) · [absence des 113 blobs](migration/evidence/omission.json)

Même chemin absolu sous OS-build, mêmes options, outils et caches de dépendances, sorties distinctes. Les nouveaux essais couvrent le changement d’origine et les inclusions mixtes. Aucune substitution de résultats Drivers ou réseau antérieurs, notamment à cause du préfixe de compilation. Les 437 chemins comprennent des intermédiaires et des outils hôtes. Deux en-têtes pkg01 synthétiques sont comparés séparément. Les deux condensats canoniques lient les relevés égaux publiés une seule fois. Temps cumulés des douze groupes réussis, hors préparation et diagnostics, 178,12 s puis 212,99 s.

| Contrôle | Résultat par assemblage |
|---|---|
| Darwin ARM64 natif et x86_64 sous Rosetta | 68 passages Rust par ISA. Identité 11, témoin 5E répété 1, sessions 8, récupération 21, catalogue 14, E2400 7, transport 6. Extracteur compilé. Trois suites sans passage réussi par ISA sont décomptées à part. Le processus d’autorité ignoré comme test autonome sert de sous-processus au test de reçu. |
| Autorité | Neuf modules, 83 passages et 65 identifiants distincts par détenteur, avec répétitions importées ou héritées. Python ARM64 dans les deux cas, détenteur Rust explicite de chaque ISA. Données fictives et clés temporaires privées. |
| Cibles sans système | Quatre bibliothèques par ISA. Noyaux et stockage ordinaires puis profil `novaauth-lab` compilés. Huit en-têtes ELF contrôlés. Aucune exécution invitée. |
| UEFI | Catalogue compilé sur les deux cibles, inclusion du parseur confirmée dans les dépendances. Manifeste synthétique identique par ISA, type ELF incorrect refusé. Aucun démarrage. |
| Registre | Une exécution par arbre, index privé complété de 82 Rust Auth, 862 chemins. Neuf contrôles ABI, 48 sélecteurs, 257 fonctions, 17 domaines, 12 paires FR/EN et cinq contrôles des fiches. [Base](migration/evidence/reference-registry.txt) · [projection](migration/evidence/projection-registry.txt). |
| Provenance | 38 refus en ligne de commande avant délégation, quatre refus unitaires de recouvrement, trois témoins positifs dont deux interceptions Make parallèle. Les vrais noyaux sont construits séparément. Six [tests du comparateur](migration/evidence/compare-tests.txt). |

### Limites

Trois [échecs x86_64 hors profil](migration/evidence/off-profile.json) identiques dans les deux arbres. SIGTRAP sur curve25519-dalek en UEFI, curve25519-dalek et poly1305 en cible nue, poly1305 et polyval en récupération sans les options historiques supplémentaires. Le dernier diagnostic mentionne le découpage LLVM. Cause interne non établie. Les profils comparés utilisent le backend série UEFI et les options logicielles courantes et anciennes documentées. Aucun correctif appliqué. Les ajustements du banc ont isolé mode et fichier supplémentaire, raccourci le chemin relatif du socket Darwin, corrigé le témoin ELF synthétique et compté les identifiants Python.

Les dix-huit appels `include_bytes!` répartis dans treize fichiers exigent une revue des entrées et produits de chaque profil privé. Aucun profil nécessitant correctifs, autorités réelles ou secrets indisponibles n’est revendiqué. Aucun ELF, volume, clé ou journal sensible distribué. Pas de QEMU, matériel, activation, performance ni qualification générale de sécurité. Les appels bruts échappent au contrôle du banc. Sommes locales non signées, répertoire privé à rédacteur unique. Les empreintes de produits peuvent changer avec le chemin.

Réserves antérieures inchangées, dont E0061 de `documentation_catalogue` sans exécution, vi mémoire seulement compilé, sondes et stream_display hors profil, deux anciens ELF SDK, rustfmt 5U, libc++ Homebrew et SIGTRAP historique. Aucun changement ABI, P9, droits, délais ou constructeur. A8 fermé, gel `33bfa7c6`, R2 et utilitaires suspendus.

## Frontière courante R2 (v0.24.0)

La frontière courante couvre 255 imports : les 113 imports 08A, dont 22 remplacés par R2, 130 ajouts R2, trois anciens voisins NovaOS repris dans leur version R2 (`autorite_qemu/recuperation_qemu.py`, `service/profile.py`, `tests/distribution.rs`) et la part NovaAuth de la chaîne de profils R2 (20 fichiers modifiés, 6 ajoutés, construits seulement par les features de laboratoire) et l’oracle de banc E10 (`autorite_qemu/oracle_e10.py` et son test : échéance du ticket vérifiée avant l’issue durable, état expiré exigé quand la base est fournie) et la fixture `recuperation/tests/fixtures/exec_descriptor_v2.bin` du format v2. Projection `a39f1ebef1bb4e7d9a960ea1e58df8f67920638e`, limitée à `novaOS/`. Le [verrou](migration/source.lock.json) liste ces remplacements et ajouts par rapport à NovaOS `af302a9b` (`overlay`). L’assemblage courant compte 8 357 entrées. `tools/assemble.py` dérive ses comptes de l’inventaire et ancre le verrou par [SHA256SUMS](migration/SHA256SUMS). Le banc 08A figé reste rejouable à l’identique, avec ses métadonnées dans [migration/08a](migration/08a), par `--profil 08a`. `migration/verify.py` vérifie la livraison 08A `f435bae`. Il reste 76 voisins NovaOS (68 système, 8 réservés). Aucune qualification QEMU ni matérielle de cette frontière.

### Décision MOE du 18/12/2026 : état expiré, option A + C

Un ticket d’exécution R2 jamais présenté reçoit à l’autorité un état terminal et définitif « expiré » (`exec_admissions.state = 3`, événements `exec-descriptor-expiry` puis `expired`). Le descripteur passe au format `NXEXDP02` (préfixe signé `NovaAuth/QEMU/exec-descriptor/register/v2`) ; `NXEXDP01` est refusé explicitement, et une base antérieure est refusée jusqu’à une migration explicite. Les octets 472..488 portent l’époque de démarrage du noyau invité (égale à `owner[0..16]`), 488..496 l’heure invitée en ticks noyau (HZ=250) apposée par le signataire juste avant la signature, 496..504 restent nuls. L’état expiré n’est posé que sur un fait signé : (A) une heure invitée du même démarrage au moins égale à l’échéance `m[3]`, ou (C) un démarrage invité différent observé pour la première fois après l’inscription. Il n’est jamais dérivé de l’horloge de l’autorité, car sous TCG l’invité peut retarder fortement sur le temps réel (E10 : ×1,8) : jamais avant l’échéance. L’évaluation a lieu à chaque inscription, consultation, admission, annulation et à la reprise de l’autorité depuis l’état persisté. Une présentation tardive est refusée (`EXPIRED`) ; le refus local du noyau est inchangé. Une admission existante n’est jamais expirée : H 19 (admission 19 en attente, sans enfant) n’est pas concerné et reste en quarantaine. Aucune qualification QEMU de ce format.

## Proposition 08B soumise à revue

Verrouiller dans NovaOS le commit complet de livraison vérifié, son arbre, la projection et les 113 imports. Étendre l’assemblage courant et l’index privé. Exclure les copies dès l’export, contrôler les 79 voisins à la révision intégratrice et la notice SDK, publier le reçu en dernier et contrôler les entrées avant Cargo, rustc, Python et Make parallèle. Conserver le banc figé de ce dépôt pour la preuve 08A. Aucun raccordement ni retrait effectué. Le retour à la base utilise son assemblage historique inchangé. Toute évolution suivante nécessite la revue MOE.
