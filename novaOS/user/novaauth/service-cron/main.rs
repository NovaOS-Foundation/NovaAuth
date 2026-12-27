// SPDX-License-Identifier: MIT
//! Service cron d'un PC : processus sans privilège qui lit les tables et dit au noyau
//! quelle commande est due, pour quel compte.
//!
//! Il ne lance rien lui-même. Il n'a accès ni aux fichiers, ni à l'écran, ni au clavier.
#![no_std]
#![no_main]
extern crate alloc;

#[allow(dead_code)]
#[path = "../../../abi/block.rs"]
mod block;
mod fil;
#[path = "../../heap.rs"]
mod heap;
#[allow(dead_code)]
#[path = "../../storage/runtime.rs"]
mod runtime;

use alloc::{format, vec, vec::Vec};
use novaos_cron::{Entree, Horloge, horloge::{Suite, due}, table::{self, Titulaire}};
use runtime as rt;

/// Attendu par `heap.rs`, pour les essais d'un autre service.
fn allocation_probe() {}

const S_CONFIG: u64 = 12;
const S_NOYAU: u64 = 10;

#[derive(Clone, Copy)]
struct Noyau {
    cle: u64,
}
impl Noyau {
    fn appel(self, op: u32, detail: u32, adresse: u64) -> u64 {
        rt::value(rt::call(block::PORTAL, self.cle, u64::from(op) << 32 | u64::from(detail), adresse)).unwrap_or_else(|_| rt::exit(S_NOYAU))
    }
}

/// Trente et un bits au hasard, comme `random` pour cronie.
fn hasard() -> u32 {
    let mut b = [0u8; 4];
    if rt::call(rt::RANDOM_FILL, b.as_mut_ptr() as u64, 4, 0).status != rt::OK {
        rt::exit(S_NOYAU)
    }
    u32::from_le_bytes(b) >> 1
}
fn heure() -> i64 {
    rt::value(rt::call(rt::CLOCK_UTC, 0, 0, 0)).unwrap_or_else(|_| rt::exit(S_NOYAU)) as i64
}

/// Compte suivi. Tant que rien n'y change, ses tirages au hasard ne changent pas non plus.
struct Suivi {
    brut: Vec<u8>,
    compte: [u8; 16],
    entrees: Vec<Entree>,
}
impl Suivi {
    fn lire(brut: Vec<u8>, part: u32) -> Option<Self> {
        let n = u32::from_le_bytes(brut.get(..4)?.try_into().ok()?) as usize;
        let (identite, texte) = brut.get(fil::COMPTE_TETE..)?.split_at_checked(n)?;
        let compte = identite.get(8..24)?.try_into().ok()?;
        let nom = core::str::from_utf8(identite.get(24..56)?).ok()?.trim_end_matches('\0');
        let dossier = format!("/home/{nom}");
        let qui = Titulaire { nom, dossier: &dossier, administrateur: identite[0] == 1 };
        // Trop longue pour cron : aucune de ses lignes ne sert.
        let entrees = table::charger(texte, &qui, part, &mut hasard).map_or(Vec::new(), |t| t.entrees);
        Some(Self { compte, entrees, brut })
    }
}

fn lancer(hw: Noyau, compte: &[u8; 16], echeance: i64, e: &Entree) {
    let (commande, entree) = table::commande(&e.commande);
    let mut b = Vec::with_capacity(fil::TETE + commande.len() + entree.len() + e.environnement.len());
    b.extend(compte);
    b.extend(echeance.to_le_bytes());
    let signes = if e.muette { fil::MUETTE } else { 0 } | if e.demarrage { fil::AU_DEMARRAGE } else { 0 };
    for n in [signes, commande.len() as u32, entree.len() as u32, e.environnement.len() as u32] {
        b.extend(n.to_le_bytes());
    }
    for partie in [&commande, &entree, &e.environnement] {
        b.extend(partie);
    }
    hw.appel(fil::LANCER, b.len() as u32, b.as_ptr() as u64);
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
    let part = hasard();
    let mut horloge = Horloge::partir(heure());
    let mut suivis: Vec<Suivi> = Vec::new();
    let mut version = 0;
    let mut lances = false;
    let mut b = vec![0u8; fil::COMPTE_MAX];
    loop {
        let neuve = hw.appel(fil::VERSION, 0, 0);
        if neuve != version {
            let mut anciens = core::mem::take(&mut suivis);
            for rang in 0.. {
                let n = hw.appel(fil::COMPTE, rang, b.as_mut_ptr() as u64) as usize;
                if n == 0 {
                    break;
                }
                match anciens.iter().position(|s| s.brut == b[..n]) {
                    Some(i) => suivis.push(anciens.swap_remove(i)),
                    None => suivis.extend(Suivi::lire(b[..n].to_vec(), part)),
                }
            }
            // Publié pendant la lecture : tout est repris au tour suivant.
            if hw.appel(fil::VERSION, 0, 0) != neuve {
                continue;
            }
            version = neuve;
            if hw.appel(fil::DEMARRAGE, 0, 0) == 1 {
                for s in &suivis {
                    for e in s.entrees.iter().rev().filter(|e| e.demarrage) {
                        lancer(hw, &s.compte, heure(), e);
                    }
                }
            }
        }
        match horloge.suite(heure(), lances) {
            Suite::Attendre(secondes) => {
                hw.appel(fil::ATTENDRE, secondes as u32, 0);
            }
            Suite::Traiter(passage) => {
                lances = false;
                for s in &suivis {
                    // Comme cronie : la dernière ligne d'une table part la première.
                    for e in s.entrees.iter().rev().filter(|e| due(e, &passage)) {
                        lances = true;
                        lancer(hw, &s.compte, passage.minute * 60, e);
                    }
                }
            }
        }
    }
}
