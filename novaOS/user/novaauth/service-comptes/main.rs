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
    Cout, EMPLACEMENT, Id, Identite, Jeton, MOT_DE_PASSE_MAX, MOT_DE_PASSE_MIN, Refus, Registre, Resultat, Sources, Statut, Support, nom_valide,
};
use runtime as rt;
use tty::accounts as w;
use zeroize::{Zeroize, Zeroizing};

/// Attendu par `heap.rs`, pour les essais d'un autre service.
fn allocation_probe() {}

const S_CONFIG: u64 = 12;
const S_NOYAU: u64 = 10;
/// Essais d'un nouveau mot de passe trop court avant d'abandonner la demande.
const ESSAIS: usize = 3;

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
        let mut b = Zeroizing::new([0u8; fil::SECRET]);
        let mut n = question.len().min(fil::QUESTION_MAX);
        while !question.is_char_boundary(n) {
            n -= 1;
        }
        b[..n].copy_from_slice(&question.as_bytes()[..n]);
        match self.essayer(fil::SAISIR, n as u32, b.as_mut_ptr() as u64) {
            Ok(n) => Some(Zeroizing::new(b[..n as usize].to_vec())),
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
        }, 0)
    }
}
fn non<T>(etat: u8) -> Result<T, Non> {
    Err(Non(etat, 0))
}
type Reponse = Result<(u32, String), Non>;

struct Service {
    hw: Noyau,
    src: Machine,
    ouverture: u64,
    registre: Option<Registre<Cle>>,
    illisible: bool,
    jeton: Option<Jeton>,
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
        if self.registre.as_ref().is_some_and(|r| r.sur() && r.support().image == image) {
            return;
        }
        self.jeton = None;
        let r = Registre::ouvrir(Cle { hw: self.hw, image }, Cout::ORDINAIRE);
        self.illisible = r.is_err();
        self.registre = r.ok();
    }

    /// Dit au noyau qui est connecté. À faire après chaque demande.
    fn nommer(&mut self) {
        let identite = self.jeton.as_ref().zip(self.registre.as_ref())
            .and_then(|(j, r)| Some(attester(&r.qui(j).ok()?, &r.groupes_de_session(j).ok()?)));
        if identite.is_none() {
            self.jeton = None;
        }
        self.hw.nommer(identite.as_deref().unwrap_or(&[]));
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
        let mut champs = [""; 2];
        let mut n = 0;
        while let Some((&l, suite)) = reste.split_first() {
            let (champ, suite) = suite.split_at_checked(l.into()).ok_or(Non(w::INVALID, 0))?;
            *champs.get_mut(n).ok_or(Non(w::INVALID, 0))? = core::str::from_utf8(champ).map_err(|_| Non(w::INVALID, 0))?;
            (n, reste) = (n + 1, suite);
        }
        let attendus = match op {
            w::WHO | w::LOGOUT | w::LOCK => 0..=0,
            w::PASSWORD => 0..=1,
            w::ADD => 1..=2,
            w::JOIN | w::LEAVE => 2..=2,
            _ => 1..=1,
        };
        if !attendus.contains(&n) {
            return non(w::INVALID);
        }
        let [nom, second] = champs;
        let presente = self.presente();
        if self.registre.is_none() {
            return non(if self.illisible && presente { w::UNREADABLE } else { w::NO_KEY });
        }
        // Voir qui l'on est, verrouiller et partir restent possibles sans la clé.
        if !presente && !matches!(op, w::WHO | w::LOCK | w::LOGOUT | w::ID | w::LIST | w::AUDIT | w::REFERENCE) {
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
            let mot = self.nouveau(&format!("Premier compte, administrateur. Mot de passe de {nom}"))?;
            let r = self.registre.as_mut().unwrap();
            self.jeton = Some(r.premier_compte(nom, &mot, &mut self.src)?);
            return Ok((0, String::new()));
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
            self.jeton = Some(r.connecter(nom, &mot, src)?);
            return Ok((0, String::new()));
        }
        let Some(j) = self.jeton else { return non(if r.sur() { w::NOBODY } else { w::UNCERTAIN }) };
        match op {
            w::WHO => return Ok((0, identite(&r.qui(&j)?))),
            w::ID => return Ok((0, identite(&r.consulter(&j, nom)?))),
            w::REFERENCE => {
                let id = u128::from_be_bytes(r.consulter(&j, nom)?.id);
                return Ok((0, format!("{id:032x}\n")));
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
                let mot = self.nouveau(&format!("Nouveau mot de passe de {nom}"))?;
                let r = self.registre.as_mut().unwrap();
                r.creer(&j, nom, &mot, second == "1", &mut self.src)?;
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
                let neuf = self.nouveau(&format!("Nouveau mot de passe de {}", if autre { nom } else { &moi }))?;
                let (r, src) = (self.registre.as_mut().unwrap(), &mut self.src);
                if autre {
                    r.imposer_mot_de_passe(&j, &ancien, nom, &neuf, src)?;
                } else {
                    self.jeton = Some(r.changer_mot_de_passe(&j, &ancien, &neuf, src)?);
                }
            }
            w::GROUP_ADD => r.creer_groupe(&j, nom, src)?,
            w::GROUP_DELETE => r.supprimer_groupe(&j, nom, src)?,
            w::JOIN => r.membre(&j, nom, second, true, src)?,
            w::LEAVE => r.membre(&j, nom, second, false, src)?,
            w::LIST | w::AUDIT => return lister(r, &j, op, nom.parse().map_err(|_| Non(w::INVALID, 0))?),
            _ => return non(w::INVALID),
        }
        Ok((0, String::new()))
    }

    /// Écran masqué : n'en sort qu'avec le mot de passe du compte `nom`.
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
            let presente = self.presente();
            let Some(r) = self.registre.as_mut() else {
                // Service relancé sans la clé : il n'y a plus rien pour vérifier.
                avant = "Comptes indisponibles. ".into();
                self.relire();
                continue;
            };
            let preuve = match jeton.filter(|_| r.sur()) {
                Some(j) => r.deverrouiller(&j, &mot, presente, &mut self.src),
                // Session perdue entre-temps : le même compte doit se reconnecter.
                None => r.connecter(nom, &mot, &mut self.src).map(|j| self.jeton = Some(j)),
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
            lignes.push((c.nom.as_str(), u8::from(c.administrateur), u8::from(c.statut == Statut::Suspendu), groupes));
        }
    }
    let total = if op == w::LIST { lignes.len() } else { e.evenements.len() };
    let mut sortie = String::new();
    for n in debut..total {
        let ligne = if op == w::LIST {
            let (nom, administrateur, suspendu, groupes) = &lignes[n];
            let mut groupes = groupes.join(",");
            // Une ligne tient toujours dans une réponse.
            groupes.truncate(fil::ECHANGE / 2);
            format!("{nom}\t{administrateur}\t{suspendu}\t{groupes}\n")
        } else {
            let v = &e.evenements[n];
            format!("{}\t{}\t{}\t{}\t{}\n", v.heure, v.action as u8, nom(v.auteur), nom(v.cible), v.nombre)
        };
        if sortie.len() + ligne.len() > fil::ECHANGE - w::HEADER {
            break;
        }
        sortie.push_str(&ligne);
    }
    Ok((total as u32, sortie))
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
    let mut s = Service { hw, src: Machine(hw), ouverture: 0, registre: None, illisible: false, jeton: None };
    let mut b = vec![0u8; fil::ECHANGE];
    loop {
        let recu = hw.appel(fil::ATTENDRE, 0, b.as_mut_ptr() as u64);
        let demande = b[..recu as u32 as usize].to_vec();
        s.relire();
        match (recu >> 32) as u32 {
            fil::DE_SESSION => {
                let (etat, nombre, texte) = match s.servir(&demande) {
                    Ok((n, texte)) => (w::OK, n, texte),
                    Err(Non(etat, n)) => (etat, n, String::new()),
                };
                // Avant la réponse : le nom que le verrou exigera est déjà le bon.
                s.nommer();
                b[0] = etat;
                b[1..w::HEADER].copy_from_slice(&nombre.to_le_bytes());
                b[w::HEADER..][..texte.len()].copy_from_slice(texte.as_bytes());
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
            _ => rt::exit(S_NOYAU),
        }
        b.zeroize();
        b.resize(fil::ECHANGE, 0);
    }
}
