// SPDX-License-Identifier: MIT
//! Chaque décision comparée à celle de cronie 1.7.1.
//!
//! `reference/` garde les réponses du programme d'origine, obtenues avec `reference/cronie.sh`.
//! CRONIE désigne un autre dossier de réponses, pour un essai plus long.
use novaos_cron::{horloge::{self, Suite}, table::{self, Faute, Titulaire}, Horloge};
use std::{fmt::Write, fs, path::PathBuf};

fn dossier() -> PathBuf {
    std::env::var_os("CRONIE").map_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/reference").into(), Into::into)
}
fn brut(v: &[u8]) -> String {
    v.iter().map(|&c| if c > 32 && c < 127 && c != b'\\' { char::from(c).to_string() } else { format!("\\{c:02x}") }).collect()
}
/// Même générateur que celui donné à cronie pour l'essai.
fn hasard(graine: u32) -> impl FnMut() -> u32 {
    let mut g = u64::from(graine);
    move || {
        g = (g * 1_103_515_245 + 12_345) & 0x7fff_ffff;
        g as u32
    }
}

fn decrire(i: usize, t: &[u8]) -> String {
    let mut s = format!("== {i}\n");
    let administrateur = i % 4 == 0;
    let v = table::verifier(t, administrateur, &mut hasard(0));
    for a in &v.avertissements {
        writeln!(s, "{a}").unwrap();
    }
    if let Some(Faute::Ligne(e)) = &v.erreur {
        writeln!(s, "\"t\":{}: {}", e.ligne, e.message).unwrap();
    }
    writeln!(s, "V {}", -i32::from(v.erreur.is_some())).unwrap();
    let qui = Titulaire { nom: "lea", dossier: "/home/lea", administrateur };
    // cronie répète ici les mêmes avertissements : sa table est lue deux fois.
    let t = table::charger(t, &qui, 1_503_238_553, &mut hasard(42)).expect("table trop longue");
    for e in &t.entrees {
        write!(s, "E {:x} {:x} {:x} {:x} {:x} ", e.minutes, e.heures, e.jours, e.mois, e.semaine).unwrap();
        let signes = [(e.minute_libre, 1), (e.heure_libre, 2), (e.jour_libre, 4), (e.semaine_libre, 8), (e.demarrage, 16), (e.muette, 32), (e.si_echec, 64)];
        write!(s, "{:x} {} {}", signes.iter().map(|&(b, n)| if b { n } else { 0 }).sum::<i32>(), e.retard, brut(&e.commande)).unwrap();
        for v in e.environnement.split_inclusive(|&c| c == 0).map(|v| &v[..v.len() - 1]) {
            write!(s, " {}", brut(v)).unwrap();
        }
        s.push('\n');
    }
    s
}

#[test]
fn tables() {
    let lire = |n: &str| fs::read(dossier().join(n)).unwrap();
    let cas = lire("tables");
    let attendu = String::from_utf8(lire("attendu")).unwrap().replace("SHELL=/bin/sh ", "SHELL=/bin/nsh ");
    let mut attendu = attendu.split("\n== ");
    let mut n = 0;
    for (i, t) in cas.split(|&o| o == 0x1e).enumerate() {
        let voulu = format!("== {}\n", attendu.next().unwrap().trim_start_matches("== ").trim_end());
        // Avertissements de la seconde lecture.
        let mut apres = false;
        let voulu: String = voulu.split_inclusive('\n').filter(|l| {
            apres |= l.starts_with("V ");
            !(apres && l.starts_with("Warning"))
        }).collect();
        let obtenu = decrire(i, t);
        assert_eq!(obtenu, voulu, "table {i} :\n{}", String::from_utf8_lossy(t));
        n += 1;
    }
    assert!(attendu.next().is_none() && n >= 400);
}

/// `boucles` : une horloge simulée par essai, avec des sauts, et ce que cronie a lancé.
#[test]
fn boucles() {
    let texte = fs::read_to_string(dossier().join("boucles")).unwrap();
    let mut n = 0;
    for essai in texte.split("== ").skip(1) {
        let (tete, reste) = essai.split_once('\n').unwrap();
        let nombres: Vec<Vec<i64>> = tete.split(' ').map(|m| m.split(':').map(|n| n.parse().unwrap()).collect()).collect();
        let (base, duree, sauts) = (nombres[0][0], nombres[1][0], &nombres[2..]);
        let (table, voulu) = reste.split_once("--\n").unwrap();
        let qui = Titulaire { nom: "root", dossier: "/root", administrateur: true };
        let t = table::charger(table.as_bytes(), &qui, 0, &mut || 0).unwrap();
        let heure = |reel: i64| base + reel + sauts.iter().filter(|s| reel >= s[0]).map(|s| s[1]).sum::<i64>();
        let (mut reel, mut lances) = (0, false);
        let mut h = Horloge::partir(heure(0));
        let mut obtenu = String::new();
        // Une ligne par commande, avec l'instant où cronie l'a lancée.
        loop {
            match h.suite(heure(reel), lances) {
                Suite::Attendre(s) if reel <= duree => reel += s as i64,
                Suite::Attendre(_) => break,
                Suite::Traiter(p) => {
                    // La dernière ligne de la table passe en premier.
                    lances = false;
                    if reel > duree {
                        break;
                    }
                    for e in t.entrees.iter().rev().filter(|e| horloge::due(e, &p)) {
                        lances = true;
                        writeln!(obtenu, "{reel} {}", String::from_utf8_lossy(&e.commande)).unwrap();
                    }
                }
            }
        }
        assert_eq!(obtenu, voulu, "{tete}\n{table}");
        n += 1;
    }
    assert!(n >= 40);
}

#[test]
fn entree_standard() {
    for (brute, commande, entree) in [
        ("echo a", "echo a", ""),
        ("cat%1%2", "cat", "1\n2\n"),
        ("a \\% b%c\\%d\\e\\", "a % b", "c%d\\e\\\n"),
        ("a\\b%", "a\\b", ""),
        ("a%b%", "a", "b\n"),
    ] {
        assert_eq!(table::commande(brute.as_bytes()), (commande.into(), entree.into()), "{brute}");
    }
}
