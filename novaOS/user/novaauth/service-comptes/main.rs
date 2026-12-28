// SPDX-License-Identifier: MIT
//! Service des comptes d'un PC : processus sans privilège, seul à lire les
//! empreintes et à vérifier un mot de passe.
//!
//! Il n'écoute que le noyau, qui lui dit d'où vient chaque demande. Il n'a accès
//! ni aux fichiers, ni à l'écran, ni au clavier, ni à un autre programme.
#![no_std]
#![no_main]
extern crate alloc;

#[allow(dead_code)]
#[path = "../../../abi/block.rs"]
mod block;
#[allow(dead_code)]
mod fil;
#[path = "../../heap.rs"]
mod heap;
#[allow(dead_code)]
#[path = "../../storage/runtime.rs"]
mod runtime;
#[allow(dead_code)]
#[path = "../../../abi/terminal.rs"]
mod tty;

use alloc::{format, string::String, vec, vec::Vec};
use novaos_comptes::{
    Attente, Canal, Carte, CleNeuve, Code, CodeJuste, Cout, EMPLACEMENT, Etape, Id, Identite, Jeton, MOT_DE_PASSE_MAX, MOT_DE_PASSE_MIN, Methode, Panne, Refus, Registre, Renouvellement, Resultat, Seconde, Sources, Statut,
    Support, TABLE_MAX, Touche, nom_valide,
};
use runtime as rt;
use tty::accounts as w;
use zeroize::{Zeroize, Zeroizing};

/// Attendu par `heap.rs`, pour les essais d'un autre service.
fn allocation_probe() {}

const _: () = assert!(TABLE_MAX == w::TABLE_BYTES);
const S_CONFIG: u64 = 12;
const S_NOYAU: u64 = 10;
/// Essais d'un nouveau mot de passe trop court avant d'abandonner la demande.
const ESSAIS: usize = 3;

/// Questions d'une connexion, essais compris, avant de la refermer.
const ETAPES: usize = 16;
/// Une clé muette laissée en place ne retient pas l'écran des minutes entières.
const ESSAIS_CLE: usize = 5;
const SECOND_CODE: &str = "L'heure du PC est à vérifier. Quand le code change, donne le nouveau :";

type Secret = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy)]
struct Noyau {
    cle: u64,
}
impl Noyau {
    fn essayer(self, op: u32, detail: u32, adresse: u64) -> Result<u64, u64> {
        rt::value(rt::call(block::PORTAL, self.cle, u64::from(op) << 32 | u64::from(detail), adresse))
    }
    fn appel(self, op: u32, detail: u32, adresse: u64) -> u64 {
        self.essayer(op, detail, adresse).unwrap_or_else(|_| rt::exit(S_NOYAU))
    }
    fn ouverture(self) -> u64 {
        self.appel(fil::OUVERTURE, 0, 0)
    }
    /// `None` : saisie abandonnée. Le tampon est effacé dans tous les cas.
    fn saisir(self, question: &str) -> Option<Secret> {
        self.interroger(question, 0)
    }
    /// Réponse affichée à l'écran.
    fn demander(self, question: &str) -> Option<Secret> {
        self.interroger(question, fil::VISIBLE)
    }
    fn interroger(self, question: &str, forme: u32) -> Option<Secret> {
        let mut b = Zeroizing::new([0u8; fil::SECRET]);
        let mut n = question.len().min(fil::QUESTION_MAX);
        while !question.is_char_boundary(n) {
            n -= 1;
        }
        b[..n].copy_from_slice(&question.as_bytes()[..n]);
        match self.essayer(fil::SAISIR, n as u32 | forme, b.as_mut_ptr() as u64) {
            Ok(n) => Some(Zeroizing::new(b[..n as usize].to_vec())),
            Err(rt::CANCELLED) => None,
            Err(_) => rt::exit(S_NOYAU),
        }
    }
    /// Branchement d'une clé de sécurité autre que `sauf`. Zéro si Entrée est permise et
    /// donnée, `None` si l'attente est abandonnée.
    fn attendre_cle(self, question: &str, sauf: u64, entree: bool) -> Option<u64> {
        let mut b = Vec::from(sauf.to_le_bytes());
        b.extend(question.as_bytes());
        match self.essayer(fil::CLE_ATTENDRE, question.len() as u32 | if entree { fil::VISIBLE } else { 0 }, b.as_ptr() as u64) {
            Ok(n) => Some(n),
            Err(rt::CANCELLED) => None,
            Err(_) => rt::exit(S_NOYAU),
        }
    }
    fn nommer(self, identite: &[u8]) {
        // Refusé pendant un verrou : le noyau garde alors le compte à prouver.
        let _ = self.essayer(fil::SESSION, identite.len() as u32, identite.as_ptr() as u64);
    }
}

/// Copie de la partition. Une écriture n'y entre qu'une fois confirmée.
struct Cle {
    hw: Noyau,
    image: Vec<u8>,
    ouverture: u64,
}
impl Support for Cle {
    fn lire(&mut self, emplacement: usize, octets: &mut [u8]) -> Resultat<()> {
        octets.copy_from_slice(&self.image[emplacement * EMPLACEMENT..][..EMPLACEMENT]);
        Ok(())
    }
    fn ecrire(&mut self, emplacement: usize, octets: &[u8]) -> Resultat<()> {
        for (n, page) in octets.chunks_exact(fil::PAGE).enumerate() {
            self.hw.essayer(fil::POSER, n as u32, page.as_ptr() as u64).map_err(|_| Refus::Incertain)?;
        }
        self.hw.essayer(fil::PUBLIER, emplacement as u32, 0).map_err(|_| Refus::Incertain)?;
        self.image[emplacement * EMPLACEMENT..][..EMPLACEMENT].copy_from_slice(octets);
        Ok(())
    }
    fn present(&self) -> bool {
        self.hw.ouverture() == self.ouverture
    }
}

/// Clé de sécurité d'un branchement, et ce que l'écran dit pendant qu'elle travaille.
struct Lecteur {
    hw: Noyau,
    branchement: u64,
    question: &'static str,
}
impl Canal for Lecteur {
    fn echanger(&mut self, commande: &[u8]) -> Result<Vec<u8>, Panne> {
        let n = self.question.len();
        let mut b = Zeroizing::new(vec![0u8; fil::CLE_OCTETS]);
        let fin = 8 + n + commande.len();
        b[..8].copy_from_slice(&self.branchement.to_le_bytes());
        b[8..8 + n].copy_from_slice(self.question.as_bytes());
        // Une commande tient dans le message le plus court que toute clé accepte.
        b.get_mut(8 + n..fin).ok_or(Panne::Inadaptee)?.copy_from_slice(commande);
        match self.hw.essayer(fil::CLE_ECHANGER, (n | commande.len() << 8) as u32, b.as_mut_ptr() as u64) {
            Ok(n) => Ok(b[..n as usize].to_vec()),
            Err(rt::CANCELLED) => Err(Panne::Annulee),
            Err(rt::REFUSED) => Err(Panne::Partie),
            Err(_) => rt::exit(S_NOYAU),
        }
    }
}

/// Ouvre la carte à puce d'une clé et lui donne son code PIN, demandé ici. `neuve` : le code
/// d'usine est à remplacer avant de l'inscrire.
fn carte(lecteur: &mut Lecteur, neuve: bool) -> Result<Carte<'_, Lecteur>, Panne> {
    let hw = lecteur.hw;
    lecteur.question = "Lecture de la carte à puce…";
    let mut c = Carte::ouvrir(lecteur)?;
    let mut avant = String::new();
    for _ in 0..ESSAIS_CLE {
        let issue = if neuve && c.code_d_usine() {
            let pin = hw.saisir(&format!("{avant}Code PIN d'usine : choisis le tien, 6 à 8 chiffres :")).ok_or(Panne::Annulee)?;
            if *hw.saisir("Encore une fois :").ok_or(Panne::Annulee)? != *pin {
                avant = "Les deux codes diffèrent. ".into();
                continue;
            }
            avant = "Code refusé. ".into();
            c.remplacer_code_d_usine(&pin)
        } else {
            if c.essais() == Some(1) {
                avant = "Dernier essai avant blocage ! ".into();
            }
            let pin = hw.saisir(&format!("{avant}Code PIN de ta clé :")).ok_or(Panne::Annulee)?;
            avant = "Code PIN faux. ".into();
            c.donner_code(&pin)
        };
        match issue {
            Ok(()) => {
                c.canal().question = "Touche ta clé si elle clignote. Échap : abandonner.";
                return Ok(c);
            }
            Err(Panne::CodeFaux(Some(n))) if !c.code_d_usine() => avant = format!("Code PIN faux, encore {n} essais. "),
            Err(Panne::CodeFaux(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Err(Panne::CodeFaux(c.essais()))
}

/// Seconde preuve recueillie, à rendre au registre.
enum Preuve {
    Aucune,
    /// Et le branchement de la clé touchée.
    Cle(Touche, u64),
    Totp(CodeJuste),
    Code(Secret),
}
impl Preuve {
    fn seconde(&self) -> Seconde<'_> {
        match self {
            Self::Aucune => Seconde::Aucune,
            Self::Cle(t, _) => Seconde::Cle(t),
            Self::Totp(c) => Seconde::Totp(c),
            Self::Code(c) => Seconde::Code(c),
        }
    }
    fn branchement(&self) -> u64 {
        if let Self::Cle(_, n) = self { *n } else { 0 }
    }
}

struct Machine(Noyau);
impl Sources for Machine {
    fn alea(&mut self) -> [u8; 16] {
        let mut b = [0u8; 16];
        // Sans générateur matériel, aucun compte : ni sel ni jeton devinable.
        if rt::call(rt::RANDOM_FILL, b.as_mut_ptr() as u64, 16, 0).status != rt::OK {
            rt::exit(S_NOYAU)
        }
        b
    }
    fn instant(&mut self) -> u64 {
        self.0.appel(fil::HEURE, 0, 0)
    }
    fn heure(&mut self) -> u64 {
        rt::value(rt::call(rt::CLOCK_UTC, 0, 0, 0)).unwrap_or(0)
    }
}

/// Fin d'une demande : état et nombre joint.
#[derive(Clone, Copy)]
struct Non(u8, u32);
impl From<Refus> for Non {
    fn from(r: Refus) -> Self {
        Self(match r {
            Refus::Interdit => w::FORBIDDEN,
            Refus::Echec => w::FAILED,
            Refus::Patienter(ms) => return Self(w::WAIT, ms.div_ceil(1000).min(u64::from(u32::MAX)) as u32),
            Refus::Saisie => w::INVALID,
            Refus::Existe => w::EXISTS,
            Refus::Absent => w::MISSING,
            Refus::EnUsage => w::IN_USE,
            Refus::Plein => w::FULL,
            Refus::Memoire => w::NO_MEMORY,
            Refus::NonPrepare | Refus::Illisible => w::UNREADABLE,
            Refus::Incertain => w::UNCERTAIN,
            Refus::SansTable => w::NO_TABLE,
            Refus::SansCle => w::NO_SECURITY_KEY,
            Refus::Exigee => w::REQUIRED,
            Refus::SansTotp => w::NO_TOTP,
            // Redemandé sur place ; ici, l'utilisateur a épuisé ses essais.
            Refus::DejaServi | Refus::HeureChangee => w::FAILED,
            Refus::SansHeure => w::NO_CLOCK,
        }, 0)
    }
}
impl From<Panne> for Non {
    fn from(p: Panne) -> Self {
        Self(match p {
            Panne::Annulee => w::CANCELLED,
            Panne::Partie => w::KEY_GONE,
            Panne::Inadaptee => w::KEY_UNSUITABLE,
            Panne::CodePin => w::KEY_PIN,
            Panne::CodeFaux(_) => w::PIN_FALSE,
            Panne::CodeBloque => w::PIN_BLOCKED,
            Panne::Administree => w::CARD_MANAGED,
            Panne::DejaInscrite => w::KEY_KNOWN,
            Panne::Inconnue => w::KEY_UNKNOWN,
            Panne::Fausse => w::KEY_FALSE,
        }, 0)
    }
}
fn non<T>(etat: u8) -> Result<T, Non> {
    Err(Non(etat, 0))
}
type Reponse = Result<(u32, Vec<u8>), Non>;
const RIEN: (u32, Vec<u8>) = (0, Vec::new());

struct Service {
    hw: Noyau,
    src: Machine,
    ouverture: u64,
    registre: Option<Registre<Cle>>,
    illisible: bool,
    jeton: Option<Jeton>,
    /// Branchement de la clé de sécurité dont le retrait verrouille l'écran, ou zéro.
    tenue: u64,
    /// Dernier planning donné au noyau, et l'ouverture de la clé d'où il vient.
    planning: (u64, Vec<Vec<u8>>),
    /// Table en cours de lecture ou d'écriture, morceau par morceau.
    lue: Vec<u8>,
    ecrite: Vec<u8>,
}

impl Service {
    fn presente(&self) -> bool {
        self.hw.ouverture() == self.ouverture && self.ouverture != 0
    }

    /// Relit la clé si elle a été ouverte depuis. La même clé, inchangée, garde la
    /// session ; toute autre la ferme.
    fn relire(&mut self) {
        let ouverture = self.hw.ouverture();
        if ouverture == 0 || ouverture == self.ouverture {
            return;
        }
        let mut image = vec![0u8; 2 * EMPLACEMENT];
        for (n, page) in image.chunks_exact_mut(fil::PAGE).enumerate() {
            self.hw.appel(fil::LIRE, n as u32, page.as_mut_ptr() as u64);
        }
        self.ouverture = ouverture;
        if let Some(r) = self.registre.as_mut().filter(|r| r.sur() && r.support().image == image) {
            r.support_mut().ouverture = ouverture;
            return;
        }
        self.jeton = None;
        let r = Registre::ouvrir(Cle { hw: self.hw, image, ouverture }, Cout::ORDINAIRE, &mut self.src);
        self.illisible = r.is_err();
        self.registre = r.ok();
    }

    /// Dit au noyau qui est connecté. À faire après chaque demande.
    fn nommer(&mut self) {
        let identite = self.jeton.as_ref().zip(self.registre.as_ref())
            .and_then(|(j, r)| Some(attester(&r.qui(j).ok()?, &r.groupes_de_session(j).ok()?)));
        if identite.is_none() {
            self.jeton = None;
            // Un autre compte ne lit pas la suite d'une table commencée par celui-ci.
            self.lue = Vec::new();
            self.ecrite = Vec::new();
        }
        // Sans registre lu, les ports restent comme ils sont.
        if let Some(r) = &self.registre {
            self.hw.appel(fil::USB, r.usb_bloque(self.jeton.as_ref()).into(), 0);
        }
        self.hw.nommer(identite.as_deref().unwrap_or(&[]));
    }
    /// Dit au noyau ce que l'écran de connexion peut proposer, et l'issue de sa demande.
    fn accueillir(&mut self, message: &str) {
        let situation = match &self.registre {
            _ if !self.presente() => fil::S_ABSENTE,
            None => fil::S_ILLISIBLE,
            Some(r) if r.vierge() => fil::S_VIERGE,
            Some(_) => fil::S_PRETE,
        };
        let message = &message[..message.floor_char_boundary(fil::ACCUEIL_MAX)];
        self.hw.appel(fil::ACCUEIL, situation | (message.len() as u32) << 8, message.as_ptr() as u64);
    }
    /// Nom tapé sur l'écran de connexion : le premier compte d'une clé neuve, sinon une
    /// connexion ordinaire.
    fn connecter(&mut self, nom: &[u8]) -> String {
        let vierge = self.registre.as_ref().is_some_and(|r| r.vierge());
        let Ok(longueur) = u8::try_from(nom.len()) else { return refus(Non(w::INVALID, 0)) };
        let demande = [&[if vierge { w::ADD } else { w::LOGIN }, longueur], nom].concat();
        self.servir(&demande).map_or_else(refus, |_| String::new())
    }

    /// Donne au noyau les tables à suivre, si elles ou les droits de leurs comptes ont changé.
    fn planifier(&mut self) {
        let comptes = self.registre.iter().flat_map(|r| r.planning()).map(|p| {
            let identite = attester(&p.identite, &p.groupes);
            let mut b = Vec::with_capacity(fil::PLANIFIE_TETE + identite.len() + p.table.len());
            b.extend((identite.len() as u32).to_le_bytes());
            b.extend(u32::from(p.suspendu).to_le_bytes());
            b.extend(identite);
            b.extend(p.table);
            b
        });
        let planning = (self.ouverture, comptes.collect::<Vec<_>>());
        if planning == self.planning {
            return;
        }
        for b in &planning.1 {
            self.hw.appel(fil::PLANIFIER, b.len() as u32, b.as_ptr() as u64);
        }
        self.hw.appel(fil::PLANIFIER, 0, self.ouverture);
        self.planning = planning;
    }

    /// Lit, écrit ou supprime une table crontab. Elle peut contenir n'importe quel octet.
    fn tables(&mut self, demande: &[u8]) -> Reponse {
        let faux = Non(w::INVALID, 0);
        let (&op, reste) = demande.split_first().ok_or(faux)?;
        let (&l, reste) = reste.split_first().ok_or(faux)?;
        let (nom, reste) = reste.split_at_checked(l.into()).ok_or(faux)?;
        let nom = core::str::from_utf8(nom).map_err(|_| faux)?;
        let nom = (!nom.is_empty()).then_some(nom);
        let mut nombres = reste.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        if !self.presente() {
            return non(w::NO_KEY);
        }
        let r = self.registre.as_mut().ok_or(Non(if self.illisible { w::UNREADABLE } else { w::NO_KEY }, 0))?;
        if r.vierge() {
            return non(w::EMPTY);
        }
        let j = self.jeton.ok_or(Non(w::NOBODY, 0))?;
        r.qui(&j)?;
        match op {
            w::TABLE_DELETE if reste.is_empty() => r.supprimer_table(&j, nom, &mut self.src)?,
            w::TABLE_READ if reste.len() == 4 => {
                let debut = nombres.next().unwrap();
                // La suite vient de la même version, déjà permise et notée une fois.
                if debut == 0 {
                    self.lue = r.table(&j, nom, &mut self.src)?.to_vec();
                }
                let suite = self.lue.get(debut..).ok_or(faux)?;
                let n = suite.len().min(fil::ECHANGE - w::HEADER);
                return Ok((self.lue.len() as u32, suite[..n].to_vec()));
            }
            w::TABLE_WRITE if reste.len() >= 8 => {
                let (total, debut) = (nombres.next().unwrap(), nombres.next().unwrap());
                if total > TABLE_MAX {
                    return non(w::FULL);
                }
                if debut == 0 {
                    self.ecrite.clear();
                }
                let morceau = &reste[8..];
                if debut != self.ecrite.len() || morceau.is_empty() && total != 0 || morceau.len() > total - debut {
                    return Err(faux);
                }
                self.ecrite.extend_from_slice(morceau);
                if self.ecrite.len() == total {
                    r.poser_table(&j, nom, core::mem::take(&mut self.ecrite), &mut self.src)?;
                }
                return Ok(((debut + morceau.len()) as u32, Vec::new()));
            }
            _ => return Err(faux),
        }
        Ok(RIEN)
    }

    fn tenir(&mut self, branchement: u64) {
        self.tenue = branchement;
        self.hw.appel(fil::CLE_TENIR, 0, branchement);
    }
    /// La session dépend maintenant de la clé qui vient de l'ouvrir. Sans clé, rien ne change.
    fn tenir_touchee(&mut self, p: &Preuve) {
        if let Preuve::Cle(_, n) = p {
            self.tenir(*n);
        }
    }
    /// Fait toucher une clé du compte s'il en a. `secours` : Entrée permet le code à la place.
    fn seconde(&mut self, a: &Attente, secours: bool) -> Result<Preuve, Non> {
        if a.exige_code() {
            return self.code_du_telephone(a, secours);
        }
        if !a.exige_cle() {
            return Ok(Preuve::Aucune);
        }
        let hw = self.hw;
        let (mut sauf, mut panne) = (0, None);
        for _ in 0..ESSAIS_CLE {
            let avant = match panne {
                None => "",
                Some(Panne::Inconnue) => "Clé non inscrite pour ce compte. ",
                Some(Panne::Partie) => "Clé retirée ou pas touchée. ",
                Some(Panne::CodeBloque) => "Code PIN bloqué. ",
                Some(_) => "Réponse de la clé refusée. ",
            };
            let quoi = if sauf == 0 { "Branche ou rebranche ta clé de sécurité" } else { "Retire-la, puis branche la tienne" };
            let suite = if secours { ", ou Entrée si tu l'as perdue (code de secours) :" } else { " :" };
            let n = hw.attendre_cle(&format!("{avant}{quoi}{suite}"), sauf, secours).ok_or(Non(w::CANCELLED, 0))?;
            if n == 0 {
                return hw.saisir("Code de secours :").map(Preuve::Code).ok_or(Non(w::CANCELLED, 0));
            }
            let mut lecteur = Lecteur { hw, branchement: n, question: "Touche ta clé de sécurité quand elle clignote. Échap : abandonner." };
            let issue = if a.exige_carte() { carte(&mut lecteur, false).and_then(|mut c| a.prouver_carte(&mut c, &mut self.src)) } else { a.prouver(&mut lecteur, &mut self.src) };
            match issue {
                Ok(t) => return Ok(Preuve::Cle(t, n)),
                Err(Panne::Annulee) => return non(w::CANCELLED),
                Err(p) => {
                    // Pas touchée à temps, la même peut resservir. Refusée, il en faut une autre.
                    sauf = if p == Panne::Partie { 0 } else { n };
                    panne = Some(p);
                }
            }
        }
        Err(panne.map_or(Non(w::CANCELLED, 0), Non::from))
    }
    /// Code à 6 chiffres. S'il est juste mais loin de l'heure du PC, le suivant est demandé.
    fn code_du_telephone(&mut self, a: &Attente, secours: bool) -> Result<Preuve, Non> {
        let hw = self.hw;
        let suite = if secours { ", ou Entrée si tu ne l'as plus (code de secours) :" } else { " :" };
        let mut avant = "";
        for _ in 0..ESSAIS_CLE {
            let saisie = hw.demander(&format!("{avant}Code à 6 chiffres de ton application{suite}")).ok_or(Non(w::CANCELLED, 0))?;
            if saisie.is_empty() {
                if secours {
                    return hw.saisir("Code de secours :").map(Preuve::Code).ok_or(Non(w::CANCELLED, 0));
                }
                continue;
            }
            let (r, src) = (self.registre.as_mut().unwrap(), &mut self.src);
            let mut issue = r.verifier_totp(a, &saisie, None, src);
            if matches!(issue, Err(Refus::HeureChangee)) {
                let suivant = hw.demander(SECOND_CODE).ok_or(Non(w::CANCELLED, 0))?;
                issue = r.verifier_totp(a, &saisie, Some(&suivant), src);
            }
            avant = match issue {
                Ok(c) => return Ok(Preuve::Totp(c)),
                Err(Refus::DejaServi) => "Code déjà servi, attends le suivant. ",
                Err(Refus::Echec) => "Code refusé. ",
                Err(e) => return Err(e.into()),
            };
        }
        non(w::FAILED)
    }
    /// Montre un secret neuf à une application, puis attend un de ses codes.
    fn inscrire_totp(&mut self, j: &Jeton, a: &Attente, r: &Renouvellement) -> Result<(), Non> {
        let hw = self.hw;
        let registre = self.registre.as_ref().unwrap();
        let g = registre.graine(j, r, &mut self.src)?;
        let maintenant = registre.etape(j)? == Etape::Prete;
        let adresse = g.adresse(&registre.nom(j)?);
        let secret = Zeroizing::new(format!("Scanne ce QR code, ou tape {}  Code affiché :", &**g.texte()));
        let mut avant = if maintenant { "" } else { "Exigé par un administrateur. " };
        hw.appel(fil::QR, adresse.len() as u32, adresse.as_ptr() as u64);
        let issue = (|| {
            for _ in 0..ESSAIS_CLE {
                let question = Zeroizing::new(format!("{avant}{}", &**secret));
                avant = "Code refusé. ";
                let un = hw.demander(&question).ok_or(Non(w::CANCELLED, 0))?;
                let mut issue = g.eprouver(&un, None, &mut self.src);
                if matches!(issue, Err(Refus::HeureChangee)) {
                    let deux = hw.demander(SECOND_CODE).ok_or(Non(w::CANCELLED, 0))?;
                    issue = g.eprouver(&un, Some(&deux), &mut self.src);
                }
                let accord = match issue {
                    Err(Refus::Echec) => continue,
                    issue => issue?,
                };
                let code = if maintenant && (a.exige_cle() || r.code_use()) { Some(self.code()?) } else { None };
                return Ok(self.registre.as_mut().unwrap().poser_totp(j, a, r, &accord, code.as_ref(), &mut self.src)?);
            }
            non(w::FAILED)
        })();
        hw.appel(fil::QR, 0, 0);
        issue
    }
    /// Toutes les preuves du compte, redemandées avant d'en changer une.
    fn confirmer(&mut self, j: &Jeton, quoi: &str) -> Result<(Attente, Renouvellement, u64), Non> {
        let moi = self.registre.as_ref().unwrap().qui(j)?.nom;
        let mot = self.hw.saisir(&format!("{quoi}. Mot de passe de {moi} :")).ok_or(Non(w::CANCELLED, 0))?;
        let a = self.registre.as_mut().unwrap().confirmer(j, &mot, &mut self.src)?;
        let p = self.seconde(&a, true)?;
        let r = self.registre.as_mut().unwrap().renouveler(j, &a, p.seconde(), &mut self.src)?;
        Ok((a, r, p.branchement()))
    }
    /// Inscrit une clé, après en avoir prouvé une autre s'il y en a déjà. Les deux se
    /// branchent l'une après l'autre : pendant ce temps, un retrait ne verrouille pas.
    fn ajouter_cle(&mut self, j: &Jeton, nom: &str, carte: bool) -> Result<(), Non> {
        self.registre.as_ref().unwrap().ajout_possible(j, nom, carte)?;
        let (a, r, mut touchee) = self.confirmer(j, if carte { "Nouvelle carte PIV" } else { "Nouvelle clé de sécurité" })?;
        if a.exige_carte() != carte {
            // La même clé peut servir à l'autre méthode.
            touchee = 0;
        }
        let avant = self.tenue;
        self.tenir(0);
        let issue = self.inscrire(j, nom, carte, &a, &r, touchee);
        // Abandonnée après un retrait, elle verrouille maintenant.
        self.tenir(*issue.as_ref().unwrap_or(&avant));
        issue.map(|_| ())
    }
    #[allow(clippy::too_many_arguments)]
    fn inscrire(&mut self, j: &Jeton, nom: &str, en_carte: bool, a: &Attente, r: &Renouvellement, mut sauf: u64) -> Result<u64, Non> {
        let hw = self.hw;
        let compte = self.registre.as_ref().unwrap().nom(j)?;
        let mut avant = match self.registre.as_ref().unwrap().etape(j)? {
            Etape::InscrireMethode(_) if en_carte => "Un administrateur exige une carte PIV. ",
            Etape::InscrireMethode(_) => "Un administrateur exige une clé de sécurité. ",
            _ if sauf == 0 => "",
            _ => "C'est bien toi. ",
        };
        for _ in 0..ESSAIS_CLE {
            let quoi = if sauf == 0 { "Branche la clé à inscrire :" } else { "Retire cette clé, puis branche celle à inscrire :" };
            let n = hw.attendre_cle(&format!("{avant}{quoi}"), sauf, false).ok_or(Non(w::CANCELLED, 0))?;
            let mut lecteur = Lecteur { hw, branchement: n, question: "Touche la clé à inscrire quand elle clignote (1 sur 2)." };
            let encore = |l: &mut Lecteur| l.question = "Touche-la encore une fois quand elle clignote (2 sur 2).";
            let issue: Result<CleNeuve, Panne> = if en_carte {
                carte(&mut lecteur, true).and_then(|mut c| a.inscrire_carte(&mut c, &mut self.src))
            } else {
                a.inscrire(&mut lecteur, &compte, encore, &mut self.src)
            };
            match issue {
                Ok(neuve) => {
                    // Une connexion en montre un à la fin.
                    let maintenant = self.registre.as_ref().unwrap().etape(j)? == Etape::Prete;
                    let code = if maintenant && (!a.exige_cle() || r.code_use()) { Some(self.code()?) } else { None };
                    self.registre.as_mut().unwrap().ajouter_cle(j, a, r, nom, neuve, code.as_ref(), &mut self.src)?;
                    return Ok(n);
                }
                Err(Panne::DejaInscrite) => (sauf, avant) = (n, "Clé déjà inscrite. "),
                Err(Panne::Partie) => (sauf, avant) = (0, "Clé retirée ou pas touchée. "),
                Err(Panne::Inadaptee) if en_carte => return non(w::CARD_UNSUITABLE),
                Err(p) => return Err(p.into()),
            }
        }
        non(w::KEY_GONE)
    }
    fn retirer_cle(&mut self, j: &Jeton, nom: &str, carte: bool) -> Result<(), Non> {
        let r = self.registre.as_ref().unwrap();
        match r.retrait_possible(j, nom, carte) {
            Err(Refus::Absent) => return non(w::NO_SECURITY_KEY),
            r => r?,
        }
        let derniere = r.cles(j, carte)?.len() == 1;
        let (a, r, _) = self.confirmer(j, &format!("Retirer la {} {nom}", if carte { "carte" } else { "clé" }))?;
        let code = if derniere || r.code_use() { Some(self.code()?) } else { None };
        self.registre.as_mut().unwrap().retirer_cle(j, &a, &r, nom, code.as_ref(), &mut self.src)?;
        if derniere {
            self.tenir(0);
        }
        Ok(())
    }

    /// Mène la connexion à son terme : mot de passe personnel, coffre, code de secours,
    /// puis clés remises au noyau. Abandonnée, elle est refermée.
    fn entrer(&mut self, j: Jeton) -> Result<(), Non> {
        match self.preparer(j) {
            Ok(j) => {
                self.jeton = Some(j);
                Ok(())
            }
            Err(e) => {
                let presente = self.presente();
                if let (Some(j), Some(r)) = (self.jeton.take(), self.registre.as_mut()) {
                    let _ = r.deconnecter(&j, presente, &mut self.src);
                }
                Err(e)
            }
        }
    }
    fn preparer(&mut self, mut j: Jeton) -> Result<Jeton, Non> {
        let hw = self.hw;
        let (mut avant, mut inscrite) = ("", 0);
        for _ in 0..ETAPES {
            // Tenu à jour pour qu'un abandon ferme la bonne session.
            self.jeton = Some(j);
            let etape = self.registre.as_ref().ok_or(Non(w::NO_KEY, 0))?.etape(&j)?;
            let r = match etape {
                Etape::ChoisirMotDePasse => {
                    let mot = self.nouveau(&format!("{avant}Choisis ton mot de passe"))?;
                    let r = self.registre.as_mut().unwrap().choisir_mot_de_passe(&j, &mot, &mut self.src);
                    r.map(|neuve| j = neuve)
                }
                Etape::CreerCoffre => self.coffre(&j, false)?,
                Etape::RouvrirCoffre => {
                    let mot = hw.saisir(&format!("{avant}Ancien mot de passe, ou code de secours (« perdu » si tu n'as ni l'un ni l'autre) :"))
                        .ok_or(Non(w::CANCELLED, 0))?;
                    // Trop court pour être un mot de passe.
                    if &**mot == b"perdu" {
                        let oui = hw.demander("Tes fichiers chiffrés seront perdus pour toujours. Tape OUI pour repartir à neuf :");
                        if oui.is_none_or(|o| &**o != b"OUI") {
                            avant = "Rien n'a changé. ";
                            continue;
                        }
                        self.coffre(&j, true)?
                    } else {
                        match self.registre.as_mut().unwrap().rouvrir_coffre(&j, &mot, &mut self.src) {
                            Ok(false) => {
                                avant = "Bien, mais il faut les deux. ";
                                continue;
                            }
                            r => r.map(|_| ()),
                        }
                    }
                }
                Etape::InscrireMethode(Methode::Yubikey) => {
                    let (a, r) = self.registre.as_ref().unwrap().inscription_exigee(&j)?;
                    inscrite = self.inscrire(&j, Methode::Yubikey.nom(), false, &a, &r, 0)?;
                    Ok(())
                }
                Etape::InscrireMethode(Methode::Piv) => {
                    let (a, r) = self.registre.as_ref().unwrap().inscription_exigee(&j)?;
                    inscrite = self.inscrire(&j, Methode::Piv.nom(), true, &a, &r, 0)?;
                    Ok(())
                }
                Etape::InscrireMethode(Methode::Totp) => {
                    let (a, r) = self.registre.as_ref().unwrap().inscription_exigee(&j)?;
                    self.inscrire_totp(&j, &a, &r)?;
                    self.tenir(0);
                    Ok(())
                }
                Etape::PoserCode => {
                    let code = self.code()?;
                    self.registre.as_mut().unwrap().poser_code(&j, &code, &mut self.src)
                }
                Etape::Prete => {
                    let r = self.registre.as_mut().unwrap();
                    let (cles, chiffre) = r.prendre_cles(&j)?;
                    let mut b = Zeroizing::new([0u8; fil::CLES_OCTETS]);
                    b[..16].copy_from_slice(&r.qui(&j)?.id);
                    b[16..48].copy_from_slice(&*cles.fichiers);
                    b[48..52].copy_from_slice(&cles.coffre);
                    b[52] = chiffre.into();
                    // Refusé derrière un écran masqué par un autre compte.
                    hw.essayer(fil::CLES, fil::CLES_OCTETS as u32, b.as_ptr() as u64).map_err(|_| Non(w::FORBIDDEN, 0))?;
                    if inscrite != 0 {
                        self.tenir(inscrite);
                    }
                    return Ok(j);
                }
            };
            avant = match r {
                Ok(()) => "",
                Err(Refus::Existe) => "Différent de celui qu'on t'a donné. ",
                Err(Refus::Echec) => "Ce n'est pas le bon. ",
                Err(e) => return Err(e.into()),
            };
        }
        non(w::CANCELLED)
    }
    fn coffre(&mut self, j: &Jeton, abandonner: bool) -> Result<Resultat<()>, Non> {
        let mut chiffre = None;
        for _ in 0..ESSAIS {
            let r = self.hw.demander("Chiffrer ton dossier personnel ? Conseillé : sans cela, qui prend la clé USB lit tes fichiers. [O/n]")
                .ok_or(Non(w::CANCELLED, 0))?;
            chiffre = match &**r {
                b"" | b"o" | b"O" | b"oui" | b"OUI" | b"Oui" => Some(true),
                b"n" | b"N" | b"non" | b"NON" | b"Non" => Some(false),
                _ => continue,
            };
            break;
        }
        let chiffre = chiffre.ok_or(Non(w::CANCELLED, 0))?;
        // Une méthode à inscrire remplacerait ce code aussitôt : un seul sera montré.
        let code = if self.registre.as_ref().unwrap().inscription_due(j)? { None } else { Some(self.code()?) };
        Ok(self.registre.as_mut().unwrap().creer_coffre(j, chiffre, abandonner, code.as_ref(), &mut self.src))
    }
    /// Montre un code neuf jusqu'à ce que sa fin soit recopiée : il ne reviendra plus.
    fn code(&mut self) -> Result<Code, Non> {
        let code = Code::neuf(&mut self.src);
        let texte = code.texte();
        for _ in 0..2 * ESSAIS {
            let question = Zeroizing::new(format!("Note ce code de secours : {}  Il ne sera plus montré. Ses 4 derniers caractères :", &**texte));
            let fin = self.hw.demander(&question).ok_or(Non(w::CANCELLED, 0))?;
            if fin.eq_ignore_ascii_case(&texte.as_bytes()[texte.len() - 4..]) {
                return Ok(code);
            }
        }
        non(w::CANCELLED)
    }
    /// Demande posée par le service de fichiers : c'est elle qui est montrée.
    fn autoriser(&mut self, j: &Jeton) -> Result<(), Non> {
        let hw = self.hw;
        let mut b = vec![0u8; fil::DEMANDE_MAX];
        let n = hw.appel(fil::DEMANDE, 0, b.as_mut_ptr() as u64) as usize;
        let (tete, chemin) = b.get(..n).and_then(|b| b.split_at_checked(fil::DEMANDE_TETE)).ok_or(Non(w::MISSING, 0))?;
        let racine = u64::from_le_bytes(tete[8..16].try_into().unwrap());
        let chemin = core::str::from_utf8(chemin).map_err(|_| Non(w::INVALID, 0))?;
        let minutes = self.registre.as_ref().unwrap().duree(j)?;
        let (quoi, suite) = match tete[0] {
            fil::A_PROTEGER => (String::from("Surprotéger"), String::from("Mot de passe :")),
            fil::A_OUVRIR => {
                let nom = tty::PROGRAMS.get(usize::from(tete[1])).filter(|n| !n.is_empty()).ok_or(Non(w::INVALID, 0))?;
                let duree = match minutes {
                    0 => String::new(),
                    n => format!("[2] {}  ", en_minutes(n)),
                };
                (format!("Autoriser {nom} à ouvrir"), format!("[1] une fois  {duree}[n] non :"))
            }
            fil::A_PARTAGER => (String::from("Retirer la surprotection de"), String::from("Mot de passe :")),
            _ => return non(w::INVALID),
        };
        // La fin du chemin dit de quel fichier il s'agit : c'est le début qui est coupé.
        let place = fil::QUESTION_MAX - quoi.len() - suite.len() - 8;
        let mut debut = chemin.len().saturating_sub(place);
        while !chemin.is_char_boundary(debut) {
            debut += 1;
        }
        let coupe = if debut == 0 { "" } else { "…" };
        let question = format!("{quoi} {coupe}{} ? {suite}", &chemin[debut..]);
        let mut duree = 0u64;
        let mot = if tete[0] == fil::A_OUVRIR {
            // Les chiffres d'un clavier AZERTY demandent Maj : « & » et « é » valent autant.
            duree = match &**hw.demander(&question).ok_or(Non(w::CANCELLED, 0))? {
                b"1" | b"&" => 0,
                b"2" | b"\xc3\xa9" if minutes != 0 => minutes.into(),
                _ => return non(w::CANCELLED),
            };
            hw.saisir(&format!("Mot de passe de {} :", self.registre.as_ref().unwrap().qui(j)?.nom))
        } else {
            hw.saisir(&question)
        }.ok_or(Non(w::CANCELLED, 0))?;
        let cle = self.registre.as_mut().unwrap().ouvrir_surprotege(j, &mot, racine, &mut self.src)?;
        let mut b = Zeroizing::new([0u8; fil::ACCORD_DUREE]);
        b[..8].copy_from_slice(&racine.to_le_bytes());
        b[8..fil::ACCORD].copy_from_slice(&*cle);
        b[fil::ACCORD..].copy_from_slice(&duree.to_le_bytes());
        hw.essayer(fil::ACCORDER, fil::ACCORD_DUREE as u32, b.as_ptr() as u64).map(|_| ()).map_err(|_| Non(w::FORBIDDEN, 0))
    }

    fn nouveau(&self, sujet: &str) -> Result<Secret, Non> {
        let mut avant = "";
        for _ in 0..ESSAIS {
            let mot = self.hw.saisir(&format!("{avant}{sujet} :")).ok_or(Non(w::CANCELLED, 0))?;
            if !(MOT_DE_PASSE_MIN..=MOT_DE_PASSE_MAX).contains(&mot.len()) {
                avant = "8 caractères au moins. ";
                continue;
            }
            let encore = self.hw.saisir("Encore une fois :").ok_or(Non(w::CANCELLED, 0))?;
            return if *mot == *encore { Ok(mot) } else { non(w::MISMATCH) };
        }
        non(w::PASSWORD_LENGTH)
    }

    /// Demande de la session nsh.
    fn servir(&mut self, demande: &[u8]) -> Reponse {
        let (&op, mut reste) = demande.split_first().ok_or(Non(w::INVALID, 0))?;
        if matches!(op, w::TABLE_READ | w::TABLE_WRITE | w::TABLE_DELETE) {
            return self.tables(demande);
        }
        let mut champs = [""; 3];
        let mut n = 0;
        while let Some((&l, suite)) = reste.split_first() {
            let (champ, suite) = suite.split_at_checked(l.into()).ok_or(Non(w::INVALID, 0))?;
            *champs.get_mut(n).ok_or(Non(w::INVALID, 0))? = core::str::from_utf8(champ).map_err(|_| Non(w::INVALID, 0))?;
            (n, reste) = (n + 1, suite);
        }
        let attendus = match op {
            w::WHO | w::LOGOUT | w::LOCK | w::AUTHORIZE | w::RECOVERY | w::KEYS | w::TOTP | w::TOTP_ADD | w::TOTP_REMOVE | w::CARDS | w::USB_STATE => 0..=0,
            w::PASSWORD | w::DURATION | w::USB_BLOCK | w::USB_ALLOW => 0..=1,
            w::ADD => 1..=3,
            w::JOIN | w::LEAVE | w::REQUIRE => 2..=2,
            _ => 1..=1,
        };
        if !attendus.contains(&n) {
            return non(w::INVALID);
        }
        let [nom, second, troisieme] = champs;
        let methode = |nom: &str| match nom {
            "" => Ok(None),
            n => Methode::nommee(n).map(Some).ok_or(Non(w::INVALID, 0)),
        };
        let presente = self.presente();
        if self.registre.is_none() {
            return non(if self.illisible && presente { w::UNREADABLE } else { w::NO_KEY });
        }
        // Voir qui l'on est, verrouiller et partir restent possibles sans la clé.
        if !presente && !matches!(op, w::WHO | w::LOCK | w::LOGOUT | w::ID | w::LIST | w::AUDIT | w::REFERENCE | w::KEYS | w::TOTP | w::CARDS | w::USB_STATE) {
            return non(w::NO_KEY);
        }
        let (hw, src) = (self.hw, &mut self.src);
        let r = self.registre.as_mut().unwrap();
        if r.vierge() && op != w::ADD {
            return non(w::EMPTY);
        }
        if r.vierge() {
            if !nom_valide(nom) {
                return non(w::INVALID);
            }
            let exigee = methode(troisieme)?;
            let mot = self.nouveau(&format!("Premier compte, administrateur. Mot de passe de {nom}"))?;
            let r = self.registre.as_mut().unwrap();
            let j = r.premier_compte(nom, &mot, exigee, &mut self.src)?;
            self.entrer(j)?;
            return Ok(RIEN);
        }
        if op == w::LOGIN {
            if self.jeton.is_some() {
                return non(w::CONNECTED);
            }
            // Le nom vient de la session, mais il est montré par le noyau.
            if !nom_valide(nom) {
                return non(w::INVALID);
            }
            let mot = hw.saisir(&format!("Mot de passe de {nom} :")).ok_or(Non(w::CANCELLED, 0))?;
            let a = r.connecter(nom, &mot, src)?;
            let p = self.seconde(&a, true)?;
            let j = self.registre.as_mut().unwrap().entrer(&a, p.seconde(), &mut self.src)?;
            // Avant la suite : une méthode inscrite pendant la connexion change de clé, ou n'en a plus.
            self.tenir_touchee(&p);
            self.entrer(j)?;
            return Ok(RIEN);
        }
        let Some(j) = self.jeton else { return non(if r.sur() { w::NOBODY } else { w::UNCERTAIN }) };
        match op {
            w::WHO => return Ok((0, identite(&r.qui(&j)?).into())),
            w::ID => return Ok((0, identite(&r.consulter(&j, nom)?).into())),
            w::REFERENCE => {
                let id = u128::from_be_bytes(r.consulter(&j, nom)?.id);
                return Ok((0, format!("{id:032x}\n").into()));
            }
            w::LOGOUT => {
                self.jeton = None;
                r.deconnecter(&j, presente, src)?;
            }
            w::LOCK => {
                hw.appel(fil::VERROU, 1, 0);
            }
            w::ADD => {
                r.creation_possible(&j, nom)?;
                let exigee = methode(troisieme)?;
                let mot = self.nouveau(&format!("Mot de passe provisoire de {nom}"))?;
                let r = self.registre.as_mut().unwrap();
                r.creer(&j, nom, &mot, second == "1", exigee, &mut self.src)?;
            }
            w::DELETE => r.supprimer(&j, nom, src)?,
            w::SUSPEND => r.suspendre(&j, nom, true, src)?,
            w::RESUME => r.suspendre(&j, nom, false, src)?,
            w::PASSWORD => {
                let moi = r.qui(&j)?.nom;
                let autre = n == 1 && nom != moi;
                if autre {
                    r.etat(&j)?;
                    r.consulter(&j, nom)?;
                }
                let ancien = hw.saisir(&format!("Mot de passe actuel de {moi} :")).ok_or(Non(w::CANCELLED, 0))?;
                let neuf = self.nouveau(&format!("{} de {}", if autre { "Mot de passe provisoire" } else { "Nouveau mot de passe" }, if autre { nom } else { &moi }))?;
                let (r, src) = (self.registre.as_mut().unwrap(), &mut self.src);
                if autre {
                    r.imposer_mot_de_passe(&j, &ancien, nom, &neuf, src)?;
                } else {
                    let j = r.changer_mot_de_passe(&j, &ancien, &neuf, src)?;
                    self.entrer(j)?;
                }
            }
            w::AUTHORIZE => self.autoriser(&j)?,
            w::RECOVERY => {
                let (_, preuve, _) = self.confirmer(&j, "Nouveau code de secours")?;
                let code = self.code()?;
                self.registre.as_mut().unwrap().remplacer_code(&j, preuve, &code, &mut self.src)?;
            }
            w::KEYS | w::CARDS => {
                let cles = r.cles(&j, op == w::CARDS)?;
                return Ok((cles.len() as u32, cles.iter().flat_map(|n| [n.as_bytes(), b"\n"]).flatten().copied().collect()));
            }
            w::TOTP => return Ok((r.totp(&j)?.into(), Vec::new())),
            w::TOTP_ADD => {
                let (a, preuve, _) = self.confirmer(&j, "Codes à 6 chiffres")?;
                self.inscrire_totp(&j, &a, &preuve)?;
                // Les clés de sécurité de ce compte ne valent plus rien.
                self.tenir(0);
            }
            w::TOTP_REMOVE => {
                r.retrait_totp_possible(&j)?;
                let (_, preuve, _) = self.confirmer(&j, "Ne plus demander de code à 6 chiffres")?;
                let code = if preuve.code_use() { Some(self.code()?) } else { None };
                self.registre.as_mut().unwrap().retirer_totp(&j, &preuve, code.as_ref(), &mut self.src)?;
            }
            w::KEY_ADD | w::CARD_ADD => self.ajouter_cle(&j, nom, op == w::CARD_ADD)?,
            w::KEY_REMOVE | w::CARD_REMOVE => self.retirer_cle(&j, nom, op == w::CARD_REMOVE)?,
            w::KEY_FREE => {
                r.etat(&j)?;
                r.consulter(&j, nom)?;
                let (_, preuve, _) = self.confirmer(&j, &format!("Retirer les clés et les codes de {nom}"))?;
                self.registre.as_mut().unwrap().liberer_cles(&j, &preuve, nom, &mut self.src)?;
            }
            w::REQUIRE => match methode(second)? {
                Some(m) => r.exiger(&j, nom, m, src)?,
                None => {
                    r.etat(&j)?;
                    r.consulter(&j, nom)?;
                    let (_, preuve, _) = self.confirmer(&j, &format!("Ne plus rien exiger de {nom}"))?;
                    self.registre.as_mut().unwrap().lever_exigence(&j, &preuve, nom, &mut self.src)?;
                }
            },
            w::USB_STATE => {
                let (serveur, compte) = r.usb(&j)?;
                return Ok((u32::from(serveur) | u32::from(compte) << 1, Vec::new()));
            }
            w::USB_BLOCK => r.bloquer_usb(&j, (n == 1).then_some(nom), src)?,
            w::USB_ALLOW => {
                let cible = (n == 1).then_some(nom);
                r.etat(&j)?;
                if let Some(nom) = cible {
                    r.consulter(&j, nom)?;
                }
                let quoi = cible.map_or_else(|| String::from("Débloquer les ports USB du serveur"), |n| format!("Débloquer les ports USB de {n}"));
                let (_, preuve, _) = self.confirmer(&j, &quoi)?;
                self.registre.as_mut().unwrap().permettre_usb(&j, &preuve, cible, &mut self.src)?;
            }
            w::DURATION if n == 0 => return Ok((r.duree(&j)?.into(), Vec::new())),
            w::DURATION => {
                let minutes = nom.parse().ok().filter(|m| *m <= w::DURATION_MAX).ok_or(Non(w::INVALID, 0))?;
                let quoi = match minutes {
                    0 => String::from("Demander ton accord à chaque lancement"),
                    n => format!("Accords de {} aux programmes", en_minutes(n)),
                };
                let mot = hw.saisir(&format!("{quoi} ? Mot de passe :")).ok_or(Non(w::CANCELLED, 0))?;
                self.registre.as_mut().unwrap().choisir_duree(&j, &mot, minutes, &mut self.src)?;
            }
            w::GROUP_ADD => r.creer_groupe(&j, nom, src)?,
            w::GROUP_DELETE => r.supprimer_groupe(&j, nom, src)?,
            w::JOIN => r.membre(&j, nom, second, true, src)?,
            w::LEAVE => r.membre(&j, nom, second, false, src)?,
            w::LIST | w::AUDIT => return lister(r, &j, op, nom.parse().map_err(|_| Non(w::INVALID, 0))?),
            _ => return non(w::INVALID),
        }
        Ok(RIEN)
    }

    /// Écran masqué : n'en sort qu'avec le mot de passe du compte `nom`, et sa seconde
    /// preuve s'il en a une. Elle n'est demandée qu'après un mot de passe juste.
    fn verrou(&mut self, nom: &str) {
        let hw = self.hw;
        let presente = self.presente();
        // La session du compte à prouver, si ce service l'a encore.
        let jeton = self.jeton.filter(|j| self.registre.as_ref().is_some_and(|r| r.qui(j).is_ok_and(|i| i.nom == nom)));
        if let (Some(j), Some(r)) = (jeton, self.registre.as_mut()) {
            // Sans effet sur le verrou de l'écran, déjà posé par le noyau.
            let _ = r.verrouiller(&j, presente, &mut self.src);
        }
        let mut avant = String::new();
        loop {
            let Some(mot) = hw.saisir(&format!("{avant}Mot de passe de {nom} :")) else { continue };
            let Some(r) = self.registre.as_mut() else {
                // Service relancé sans la clé : il n'y a plus rien pour vérifier.
                avant = "Comptes indisponibles. ".into();
                self.relire();
                continue;
            };
            let jeton = jeton.filter(|_| r.sur());
            let attente = match jeton {
                Some(j) => r.reprendre(&j, &mot, &mut self.src),
                // Session perdue entre-temps : le même compte doit se reconnecter.
                None => r.connecter(nom, &mot, &mut self.src),
            };
            let preuve = match attente {
                Err(e) => Err(e),
                Ok(a) => {
                    let Ok(p) = self.seconde(&a, false) else {
                        avant = "Seconde preuve non donnée. ".into();
                        continue;
                    };
                    let presente = self.presente();
                    let r = self.registre.as_mut().unwrap();
                    let issue = match jeton {
                        Some(j) => r.deverrouiller(&j, &a, p.seconde(), presente, &mut self.src),
                        None => match r.entrer(&a, p.seconde(), &mut self.src) {
                            Ok(j) if self.entrer(j).is_ok() => Ok(()),
                            Ok(_) => {
                                avant = "Connexion non terminée. ".into();
                                continue;
                            }
                            Err(e) => Err(e),
                        },
                    };
                    if issue.is_ok() {
                        // Avant de rendre l'écran : retirée depuis, elle le masque de nouveau.
                        self.tenir_touchee(&p);
                    }
                    issue
                }
            };
            avant = match preuve {
                Ok(()) => {
                    if hw.essayer(fil::VERROU, 0, 0).is_err() {
                        rt::exit(S_NOYAU)
                    }
                    return;
                }
                Err(Refus::Patienter(ms)) => format!("Trop d'essais, attends {} s. ", ms.div_ceil(1000)),
                Err(Refus::Echec) => "Mot de passe faux. ".into(),
                Err(_) => "Clé des comptes illisible, éteins le PC. ".into(),
            };
        }
    }
}

/// Ce que l'écran de connexion dit d'un refus.
fn refus(Non(etat, n): Non) -> String {
    match etat {
        w::CANCELLED => "Abandonné.",
        w::FAILED => "Nom ou mot de passe faux.",
        w::WAIT => return format!("Trop d'essais, attends {n} s."),
        w::INVALID => "Nom refusé : minuscules, chiffres et « - », 32 caractères au plus.",
        w::MISMATCH => "Les deux mots de passe diffèrent.",
        w::PASSWORD_LENGTH => "Mot de passe refusé : de 8 à 128 caractères.",
        w::NO_KEY => "Clé de démarrage retirée.",
        w::UNREADABLE => "Comptes illisibles.",
        w::UNCERTAIN => "Écriture non confirmée par la clé de démarrage : débranche-la, puis rebranche-la.",
        w::KEY_GONE => "Clé de sécurité retirée, ou pas touchée à temps.",
        w::KEY_UNKNOWN => "Cette clé de sécurité n'est pas inscrite pour ce compte.",
        w::KEY_UNSUITABLE => "Cette clé ne convient pas : il lui faut FIDO2 et « hmac-secret », sans code à chaque usage.",
        w::CARD_UNSUITABLE => "Cette clé ne convient pas : il lui faut une carte à puce PIV, sa clé P-256 en 9D et un code PIN.",
        w::CARD_MANAGED => "La carte à puce de cette clé est déjà gérée ailleurs : NovaOS n'y crée pas de clé.",
        w::KEY_PIN => "Cette clé demande son code PIN, que NovaOS ne sait pas encore saisir.",
        w::PIN_FALSE => "Code PIN faux.",
        w::PIN_BLOCKED => "Code PIN bloqué : débloque la clé avec son code PUK, sur un autre ordinateur.",
        w::KEY_FALSE => "Réponse de la clé de sécurité refusée.",
        w::NO_CLOCK => "L'heure du PC est inconnue : aucun code à 6 chiffres ne peut être vérifié.",
        w::NO_MEMORY => "Mémoire insuffisante.",
        _ => "Connexion refusée.",
    }.into()
}

fn en_minutes(n: u8) -> String {
    format!("{n} minute{}", if n == 1 { "" } else { "s" })
}

/// Forme décrite par `fil::IDENTITE`.
fn attester(i: &Identite, groupes: &[(Id, String)]) -> Vec<u8> {
    let groupes = &groupes[..groupes.len().min(fil::GROUPES_MAX)];
    let mut b = vec![i.administrateur.into(), groupes.len() as u8, 0, 0, 0, 0, 0, 0];
    for (id, nom) in core::iter::once((&i.id, &i.nom)).chain(groupes.iter().map(|(id, nom)| (id, nom))) {
        let debut = b.len();
        b.extend_from_slice(id);
        b.extend_from_slice(nom.as_bytes());
        b.resize(debut + fil::PERSONNE, 0);
    }
    b
}

fn identite(i: &Identite) -> String {
    format!("{}\t{}\t{}\n", i.nom, u8::from(i.administrateur), i.groupes.join(","))
}

/// Lignes à partir de `debut`, tant qu'elles tiennent. Le nombre rendu est le total.
fn lister(r: &Registre<Cle>, j: &Jeton, op: u8, debut: usize) -> Reponse {
    let e = r.etat(j)?;
    let nom = |id: Id| {
        if id == [0; 16] {
            return "?";
        }
        // Un groupe supprimé n'a plus de nom : seul son évènement reste.
        e.compte(id).map(|c| c.nom.as_str()).or_else(|| e.groupe(id).map(|g| g.nom.as_str())).unwrap_or("-")
    };
    let mut lignes = Vec::new();
    if op == w::LIST {
        for c in e.comptes.iter().filter(|c| c.statut != Statut::Supprime) {
            let groupes: Vec<_> = e.groupes_de(c.id).map(|g| g.nom.as_str()).collect();
            lignes.push((c.nom.as_str(), u8::from(c.administrateur), u8::from(c.statut == Statut::Suspendu), groupes, c.exigee.map_or("", Methode::nom), u8::from(c.usb_bloque)));
        }
    }
    let total = if op == w::LIST { lignes.len() } else { e.evenements.len() };
    let mut sortie = String::new();
    for n in debut..total {
        let ligne = if op == w::LIST {
            let (nom, administrateur, suspendu, groupes, exigee, usb) = &lignes[n];
            let mut groupes = groupes.join(",");
            // Une ligne tient toujours dans une réponse.
            groupes.truncate(fil::ECHANGE / 2);
            format!("{nom}\t{administrateur}\t{suspendu}\t{groupes}\t{exigee}\t{usb}\n")
        } else {
            let v = &e.evenements[n];
            format!("{}\t{}\t{}\t{}\t{}\n", v.heure, v.action as u8, nom(v.auteur), nom(v.cible), v.nombre)
        };
        if sortie.len() + ligne.len() > fil::ECHANGE - w::HEADER {
            break;
        }
        sortie.push_str(&ligne);
    }
    Ok((total as u32, sortie.into()))
}

#[unsafe(no_mangle)]
extern "C" fn run() -> ! {
    if rt::config(fil::C_MAGIE) != fil::MAGIE {
        rt::exit(S_CONFIG)
    }
    // Plus rien d'autre que le portail, la mémoire, l'aléa et l'heure, même pris en main.
    let mut filtre = 0u128;
    for appel in [block::PORTAL, rt::HEAP_RESIZE, rt::RANDOM_FILL, rt::CLOCK_UTC, rt::PROCESS_EXIT] {
        filtre |= 1u128 << (appel & 0x7f);
    }
    if rt::call(rt::SYSCALL_FILTER, filtre as u64, (filtre >> 64) as u64, 0).status != rt::OK {
        rt::exit(S_CONFIG)
    }
    let hw = Noyau { cle: rt::config(fil::C_CLE) };
    let mut s = Service { hw, src: Machine(hw), ouverture: 0, registre: None, illisible: false, jeton: None, tenue: 0, planning: (0, Vec::new()), lue: Vec::new(), ecrite: Vec::new() };
    let mut b = vec![0u8; fil::ECHANGE];
    loop {
        let recu = hw.appel(fil::ATTENDRE, 0, b.as_mut_ptr() as u64);
        let demande = b[..recu as u32 as usize].to_vec();
        s.relire();
        match (recu >> 32) as u32 {
            fil::DE_SESSION => {
                let (etat, nombre, texte) = match s.servir(&demande) {
                    Ok((n, texte)) => (w::OK, n, texte),
                    Err(Non(etat, n)) => (etat, n, Vec::new()),
                };
                // Avant la réponse : le nom que le verrou exigera est déjà le bon.
                s.nommer();
                b[0] = etat;
                b[1..w::HEADER].copy_from_slice(&nombre.to_le_bytes());
                b[w::HEADER..][..texte.len()].copy_from_slice(&texte);
                hw.appel(fil::REPONDRE, (w::HEADER + texte.len()) as u32, b.as_ptr() as u64);
            }
            fil::DE_FIN => {
                let presente = s.presente();
                if let (Some(j), Some(r)) = (s.jeton.take(), s.registre.as_mut()) {
                    // La session est close même si sa trace se perd.
                    let _ = r.deconnecter(&j, presente, &mut s.src);
                }
                s.nommer();
            }
            fil::DE_VERROU => {
                let nom = String::from_utf8(demande).unwrap_or_else(|_| rt::exit(S_NOYAU));
                s.verrou(&nom);
                s.nommer();
            }
            fil::DE_CLE => s.nommer(),
            fil::DE_CONNEXION => {
                let message = s.connecter(&demande);
                s.nommer();
                s.accueillir(&message);
            }
            _ => rt::exit(S_NOYAU),
        }
        if (recu >> 32) as u32 != fil::DE_CONNEXION {
            s.accueillir("");
        }
        s.planifier();
        b.zeroize();
        b.resize(fil::ECHANGE, 0);
    }
}
