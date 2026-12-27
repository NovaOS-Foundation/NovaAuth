// SPDX-License-Identifier: MIT
//! Lecture d'une table. Même automate que `entry.c`, `env.c` et `misc.c` de cronie, caractère
//! rendu et numéro de ligne compris : une table acceptée ou refusée là-bas l'est ici, avec le
//! même message à la même ligne.
use alloc::{format, string::String, vec::Vec};

pub const ENVIRONNEMENTS_MAX: usize = 1000;
pub const ENTREES_MAX: usize = 10_000;
const REMPLISSAGE_MAX: usize = 32_768;
const JOUR: i64 = 24 * 60;

const MOIS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const JOURS: [&str; 8] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Une ligne de la table qui lance une commande.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entree {
    /// Un bit par valeur permise, le plus petit nombre du champ en premier.
    pub minutes: u64,
    pub heures: u64,
    pub jours: u64,
    pub mois: u64,
    /// Dimanche est 0 et 7.
    pub semaine: u64,
    /// Champ qui commence par « * ».
    pub minute_libre: bool,
    pub heure_libre: bool,
    pub jour_libre: bool,
    pub semaine_libre: bool,
    /// `@reboot`.
    pub demarrage: bool,
    /// « - » en tête de ligne : le lancement n'est pas noté.
    pub muette: bool,
    /// « -n » devant la commande : la sortie ne compte qu'après un échec.
    pub si_echec: bool,
    /// Minutes de retard tirées de RANDOM_DELAY.
    pub retard: i64,
    /// Chaque « NOM=valeur » que la commande reçoit, suivi d'un zéro. D'un seul tenant : une
    /// table courte ne doit pas coûter cher au service.
    pub environnement: Vec<u8>,
    /// Avec ses « % », voir `commande`.
    pub commande: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Erreur {
    pub ligne: i64,
    pub message: &'static str,
}

#[derive(Default)]
pub struct Table {
    pub entrees: Vec<Entree>,
    /// Lignes écartées, les autres servent.
    pub erreurs: Vec<Erreur>,
}

/// Verdict de `crontab` sur une table : `erreur` interdit de l'installer.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub avertissements: Vec<String>,
    pub erreur: Option<Faute>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Faute {
    Ligne(Erreur),
    TropEnvironnements,
    TropEntrees,
}

/// Fichier relu comme par `getc` et `ungetc`. `None` : fin.
struct Flux<'a> {
    octets: &'a [u8],
    lu: usize,
    rendus: Vec<u8>,
    fin: bool,
    ligne: i64,
}
impl Flux<'_> {
    fn lire(&mut self) -> Option<u8> {
        let c = self.rendus.pop().or_else(|| {
            let c = self.octets.get(self.lu).copied();
            self.lu += usize::from(c.is_some());
            c
        });
        self.fin |= c.is_none();
        self.ligne += i64::from(c == Some(b'\n'));
        c
    }
    fn rendre(&mut self, c: Option<u8>) {
        if let Some(c) = c {
            self.rendus.push(c);
            self.fin = false;
            self.ligne -= i64::from(c == b'\n');
        }
    }
    /// Jusqu'à l'un des signes de `fins`, rendu à part. Un octet nul arrête aussi.
    fn chaine(&mut self, fins: &[u8]) -> (Vec<u8>, Option<u8>) {
        let mut v = Vec::new();
        loop {
            match self.lire() {
                Some(c) if c != 0 && !fins.contains(&c) => v.push(c),
                c => return (v, c),
            }
        }
    }
    fn passer_blancs(&mut self, mut c: Option<u8>) -> Option<u8> {
        while blanc(c) {
            c = self.lire();
        }
        c
    }
    /// Commentaires et lignes vides. Faux : il y en a trop à la suite.
    fn passer_commentaires(&mut self) -> bool {
        let mut n = 0;
        let mut compter = || {
            n += 1;
            n <= REMPLISSAGE_MAX
        };
        loop {
            let mut c = self.lire();
            if c.is_none() {
                return true;
            }
            if !compter() {
                return false;
            }
            while blanc(c) {
                c = self.lire();
                if !compter() {
                    return false;
                }
            }
            if !matches!(c, Some(b'\n' | b'#')) {
                self.rendre(c);
                return true;
            }
            while !matches!(c, Some(b'\n') | None) {
                c = self.lire();
                if !compter() {
                    return false;
                }
            }
        }
    }
}
fn blanc(c: Option<u8>) -> bool {
    matches!(c, Some(b' ' | b'\t'))
}
fn espace(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

enum Ligne {
    /// Fin du fichier, et ce qui la précède sans saut de ligne.
    Fin(bool),
    Environnement(Vec<u8>),
    Autre,
}

/// `NOM = valeur`, chaque côté entre guillemets ou non.
fn environnement(f: &mut Flux) -> Ligne {
    #[derive(Clone, Copy, PartialEq)]
    enum E { NomDebut, Nom, Egal, Apres, ValeurDebut, Valeur, Fin }
    let (lu, rendus, ligne) = (f.lu, f.rendus.clone(), f.ligne);
    let (texte, fin) = f.chaine(b"\n");
    if fin.is_none() {
        return Ligne::Fin(!texte.is_empty());
    }
    let mut etat = E::NomDebut;
    let mut guillemet = None;
    let mut v = Vec::with_capacity(texte.len());
    let mut valeur = 0;
    let mut i = 0;
    let bon = loop {
        let Some(&c) = texte.get(i) else {
            break matches!(etat, E::Fin | E::Apres) || etat == E::Valeur && guillemet.is_none();
        };
        if matches!(etat, E::NomDebut | E::ValeurDebut) {
            etat = if etat == E::NomDebut { E::Nom } else { E::Valeur };
            if matches!(c, b'\'' | b'"') {
                guillemet = Some(c);
                i += 1;
            }
        }
        // Une ligne qui finit sur un guillemet ouvrant n'est pas une variable.
        let Some(&c) = texte.get(i) else { continue };
        match etat {
            E::Nom | E::Valeur => {
                if guillemet == Some(c) {
                    etat = if etat == E::Nom { E::Egal } else { E::Fin };
                    i += 1;
                    continue;
                }
                if etat == E::Nom {
                    if guillemet.is_some() {
                        if c == b'=' {
                            break false;
                        }
                    } else if espace(c) {
                        etat = E::Egal;
                        i += 1;
                        continue;
                    } else if c == b'=' {
                        etat = E::Egal;
                        continue;
                    }
                }
                v.push(c);
                i += 1;
            }
            E::Egal => {
                if c == b'=' {
                    etat = E::Apres;
                    guillemet = None;
                    v.push(c);
                    valeur = v.len();
                } else if !espace(c) {
                    break false;
                }
                i += 1;
            }
            E::Apres if espace(c) => i += 1,
            E::Apres => etat = E::ValeurDebut,
            E::Fin if espace(c) => i += 1,
            E::Fin => break false,
            E::NomDebut | E::ValeurDebut => unreachable!(),
        }
    };
    if !bon {
        (f.lu, f.rendus, f.fin, f.ligne) = (lu, rendus, false, ligne);
        return Ligne::Autre;
    }
    if etat == E::Valeur {
        while v.len() > valeur && espace(v[v.len() - 1]) {
            v.pop();
        }
    }
    Ligne::Environnement(v)
}

fn nom(variable: &[u8]) -> &[u8] {
    variable.split(|&c| c == b'=').next().unwrap()
}
/// Valeur de `cle` dans l'environnement d'une ligne.
pub fn valeur<'a>(environnement: &'a [u8], cle: &str) -> Option<&'a [u8]> {
    environnement.split(|&c| c == 0).find(|v| v.contains(&b'=') && nom(v) == cle.as_bytes()).map(|v| &v[cle.len() + 1..])
}
fn trouver<'a>(environnement: &'a [Vec<u8>], cle: &str) -> Option<&'a [u8]> {
    environnement.iter().find(|v| nom(v) == cle.as_bytes()).map(|v| &v[cle.len() + 1..])
}
fn poser(environnement: &mut Vec<Vec<u8>>, variable: Vec<u8>) {
    match environnement.iter_mut().find(|v| nom(v) == nom(&variable)) {
        Some(v) => *v = variable,
        None => environnement.push(variable),
    }
}

struct Lecteur<'a, 'b> {
    f: Flux<'a>,
    /// Trente et un bits au hasard, pour « 6~15 ».
    hasard: &'b mut dyn FnMut() -> u32,
    avertissements: Vec<String>,
}

impl Lecteur<'_, '_> {
    fn nombre(&mut self, bas: i64, noms: &[&str]) -> Option<i64> {
        let mut v = Vec::new();
        let c = loop {
            match self.f.lire() {
                Some(c) if c.is_ascii_alphanumeric() => v.push(c),
                c => break c,
            }
        };
        if !v.is_empty() {
            self.f.rendre(c);
            if v.iter().all(u8::is_ascii_digit) {
                let n = v.iter().fold(0i64, |n, d| n.saturating_mul(10).saturating_add((d - b'0').into()));
                return Some((n as i32).into());
            }
            if let Some(i) = noms.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(&v)) {
                return Some(i as i64 + bas);
            }
        }
        // Rendu une seconde fois après un mot inconnu, comme `get_number`.
        self.f.rendre(c);
        None
    }

    /// Une plage, et le signe qui la termine.
    fn plage(&mut self, bits: &mut u64, bas: i64, haut: i64, noms: &[&str]) -> Option<u8> {
        #[derive(Clone, Copy)]
        enum E { Debut, Etoile, Pas, Termes, Un, Plage, Deux, Hasard }
        let separe = |c| matches!(c, b'\t' | b'\n' | b' ' | b',');
        let (mut a, mut b, mut pas) = (0, 0, 1);
        let mut etat = E::Debut;
        let fin = loop {
            let c = self.f.lire()?;
            etat = match (etat, c) {
                (E::Debut, b'*') => {
                    (a, b) = (bas, haut);
                    E::Etoile
                }
                (E::Debut, b'~') => {
                    a = bas;
                    E::Hasard
                }
                (E::Debut, _) => {
                    self.f.rendre(Some(c));
                    a = self.nombre(bas, noms)?;
                    E::Un
                }
                (E::Etoile | E::Deux, b'/') => E::Pas,
                (E::Etoile | E::Deux | E::Termes, _) if separe(c) => break c,
                (E::Pas, _) => {
                    self.f.rendre(Some(c));
                    pas = self.nombre(0, &[]).filter(|n| *n != 0)?;
                    E::Termes
                }
                (E::Un, b'-') => E::Plage,
                (E::Un, b'~') => E::Hasard,
                (E::Un, _) if separe(c) => {
                    b = a;
                    break c;
                }
                (E::Plage, _) => {
                    self.f.rendre(Some(c));
                    b = self.nombre(bas, noms)?;
                    E::Deux
                }
                (E::Hasard, _) => {
                    let seul = separe(c);
                    b = if seul {
                        haut
                    } else {
                        self.f.rendre(Some(c));
                        self.nombre(bas, noms)?
                    };
                    if a > b {
                        return None;
                    }
                    a += i64::from((self.hasard)()) % (b - a + 1);
                    b = a;
                    if seul {
                        break c;
                    }
                    E::Termes
                }
                _ => return None,
            };
        };
        if pas > 1 && pas > b - a {
            let max = (b - a).max(1);
            self.avertissements.push(format!("Warning: Step size {pas} higher than possible maximum of {max}"));
        }
        let mut i = a;
        while i <= b {
            if !(bas..=haut).contains(&i) {
                self.f.rendre(Some(fin));
                return None;
            }
            *bits |= 1 << (i - bas);
            i += pas;
        }
        Some(fin)
    }

    /// Un champ, puis le premier signe du suivant.
    fn champ(&mut self, c: Option<u8>, bas: i64, haut: i64, noms: &[&str]) -> Option<(u64, u8)> {
        let mut bits = 0;
        self.f.rendre(c);
        let mut c = self.plage(&mut bits, bas, haut, noms)?;
        while c == b',' {
            c = self.plage(&mut bits, bas, haut, noms)?;
        }
        self.f.passer_blancs(Some(c)).map(|c| (bits, c))
    }

    /// Une ligne de commande. `administrateur` : l'équivalent de root pour « - » en tête.
    fn entree(&mut self, administrateur: bool) -> Result<Option<Entree>, &'static str> {
        let mut dernier = None;
        let r = self.lire_entree(administrateur, &mut dernier);
        if r.is_err() {
            // Le reste de la ligne est passé.
            while dernier != Some(b'\n') && !self.f.fin {
                dernier = self.f.lire();
            }
        }
        r
    }
    fn lire_entree(&mut self, administrateur: bool, dernier: &mut Option<u8>) -> Result<Option<Entree>, &'static str> {
        const TOUT: u64 = u64::MAX;
        let mut e = Entree::default();
        let mut c = self.f.lire();
        if c.is_none() {
            return Ok(None);
        }
        if c == Some(b'-') {
            if !administrateur {
                *dernier = c;
                return Err("bad option");
            }
            e.muette = true;
            c = self.f.lire();
            if c.is_none() {
                return Ok(None);
            }
        }
        if c == Some(b'@') {
            let (mot, fin) = self.f.chaine(b" \t\n");
            (e.minutes, e.heures, e.jours, e.mois, e.semaine) = match &mot[..] {
                b"reboot" => {
                    e.demarrage = true;
                    (0, 0, 0, 0, 0)
                }
                b"yearly" | b"annually" => {
                    e.semaine_libre = true;
                    (1, 1, 1, 1, TOUT)
                }
                b"monthly" => {
                    e.semaine_libre = true;
                    (1, 1, 1, TOUT, TOUT)
                }
                b"weekly" => {
                    e.jour_libre = true;
                    (1, 1, TOUT, TOUT, 1)
                }
                b"daily" | b"midnight" => (1, 1, TOUT, TOUT, TOUT),
                b"hourly" => {
                    e.heure_libre = true;
                    (1, TOUT, TOUT, TOUT, TOUT)
                }
                _ => {
                    *dernier = fin;
                    return Err("bad time specifier");
                }
            };
            for (champ, n) in [(&mut e.heures, 24), (&mut e.jours, 31), (&mut e.mois, 12), (&mut e.semaine, 8)] {
                *champ &= (1 << n) - 1;
            }
            c = self.f.passer_blancs(fin);
            if matches!(c, None | Some(b'\n')) {
                *dernier = c;
                return Err("bad command");
            }
        } else {
            let mut lire = |l: &mut Self, bas, haut, noms: &[&str], faute| {
                let (bits, suite) = l.champ(c, bas, haut, noms).ok_or(faute)?;
                Ok::<_, &'static str>((bits, core::mem::replace(&mut c, Some(suite)) == Some(b'*')))
            };
            (e.minutes, e.minute_libre) = lire(self, 0, 59, &[], "bad minute")?;
            (e.heures, e.heure_libre) = lire(self, 0, 23, &[], "bad hour")?;
            (e.jours, e.jour_libre) = lire(self, 1, 31, &[], "bad day-of-month")?;
            (e.mois, _) = lire(self, 1, 12, &MOIS, "bad month")?;
            (e.semaine, e.semaine_libre) = lire(self, 0, 7, &JOURS, "bad day-of-week")?;
        }
        if e.semaine & 0x81 != 0 {
            e.semaine |= 0x81;
        }
        if matches!(c, Some(b'\n' | b'*')) {
            *dernier = c;
            return Err("bad command");
        }
        while c == Some(b'-') {
            c = self.f.lire();
            if c != Some(b'n') || e.si_echec {
                *dernier = c;
                return Err("bad option");
            }
            e.si_echec = true;
            c = self.f.lire();
            if !blanc(c) {
                *dernier = c;
                return Err("bad option");
            }
            c = self.f.passer_blancs(c);
            if matches!(c, None | Some(b'\n')) {
                *dernier = c;
                return Err("bad command");
            }
        }
        self.f.rendre(c);
        let (commande, fin) = self.f.chaine(b"\n");
        if fin.is_none() {
            return Err("bad command");
        }
        e.commande = commande;
        Ok(Some(e))
    }
}

/// Ce que `crontab` dit d'une table avant de l'installer : la première faute l'arrête.
/// `hasard` : une plage « 6~15 » est tirée ici aussi, comme le fait cronie.
pub fn verifier(octets: &[u8], administrateur: bool, hasard: &mut dyn FnMut() -> u32) -> Verdict {
    let mut l = Lecteur { f: flux(octets), hasard, avertissements: Vec::new() };
    let (mut environnements, mut entrees) = (0, 0);
    let faute = loop {
        if !l.f.passer_commentaires() {
            break Some("too much non-parseable content (comments, empty lines, spaces)");
        }
        match environnement(&mut l.f) {
            Ligne::Fin(false) => break None,
            Ligne::Fin(true) => {
                l.f.ligne += 1;
                break Some("premature EOF");
            }
            Ligne::Environnement(_) => environnements += 1,
            Ligne::Autre => match l.entree(administrateur) {
                Ok(e) => entrees += usize::from(e.is_some()),
                Err(m) => break Some(m),
            },
        }
    };
    let ligne = l.f.ligne - 1;
    let faute = faute.map(|message| Faute::Ligne(Erreur { ligne, message }));
    Verdict {
        avertissements: l.avertissements,
        erreur: match faute {
            _ if environnements > ENVIRONNEMENTS_MAX => Some(Faute::TropEnvironnements),
            _ if entrees > ENTREES_MAX => Some(Faute::TropEntrees),
            f => f,
        },
    }
}
fn flux(octets: &[u8]) -> Flux<'_> {
    Flux { octets, lu: 0, rendus: Vec::new(), fin: false, ligne: 1 }
}

/// Compte à qui est la table, tel que cron le connaît.
pub struct Titulaire<'a> {
    pub nom: &'a str,
    pub dossier: &'a str,
    pub administrateur: bool,
}

/// Table telle que cron s'en sert : une ligne fautive est écartée, les autres restent. `part`
/// et `hasard` donnent trente et un bits : la première est tirée une fois, au départ de cron.
pub fn charger(octets: &[u8], qui: &Titulaire, part: u32, hasard: &mut dyn FnMut() -> u32) -> Option<Table> {
    let mut l = Lecteur { f: flux(octets), hasard, avertissements: Vec::new() };
    let mut t = Table::default();
    let mut commun: Vec<Vec<u8>> = Vec::new();
    let (mut environnements, mut entrees) = (0, 0);
    loop {
        if !l.f.passer_commentaires() {
            return None;
        }
        match environnement(&mut l.f) {
            Ligne::Fin(reste) => {
                if reste {
                    t.erreurs.push(Erreur { ligne: l.f.ligne, message: "missing newline before EOF" });
                }
                return Some(t);
            }
            Ligne::Environnement(v) => {
                environnements += 1;
                if environnements > ENVIRONNEMENTS_MAX {
                    return None;
                }
                poser(&mut commun, v);
            }
            Ligne::Autre => {
                entrees += 1;
                if entrees > ENTREES_MAX {
                    return None;
                }
                match l.entree(qui.administrateur) {
                    Ok(None) => (),
                    Ok(Some(mut e)) => {
                        completer(&mut e, commun.clone(), qui, part);
                        t.entrees.push(e);
                    }
                    Err(message) => t.erreurs.push(Erreur { ligne: l.f.ligne - 1, message }),
                }
            }
        }
    }
}

/// Valeurs par défaut, puis celles que la table ne peut pas changer.
fn completer(e: &mut Entree, mut env: Vec<Vec<u8>>, qui: &Titulaire, part: u32) {
    if let Some(minutes) = trouver(&env, "RANDOM_DELAY").map(entier).filter(|m| (0..=JOUR).contains(m)) {
        e.retard = (minutes * i64::from(part & 0x7fff_ffff)) >> 31;
    }
    for (cle, defaut) in [("SHELL", "/bin/nsh"), ("HOME", qui.dossier), ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")] {
        if trouver(&env, cle).is_none() {
            poser(&mut env, format!("{cle}={defaut}").into_bytes());
        }
    }
    for cle in ["LOGNAME", "USER"] {
        poser(&mut env, format!("{cle}={}", qui.nom).into_bytes());
    }
    e.environnement.reserve_exact(env.iter().map(|v| v.len() + 1).sum());
    for v in env {
        e.environnement.extend(v);
        e.environnement.push(0);
    }
}

/// `strtol` en base dix : ce qui suit le nombre est ignoré.
fn entier(v: &[u8]) -> i64 {
    let n = v.iter().position(|&c| !espace(c)).unwrap_or(v.len());
    let v = &v[n..];
    let (signe, v) = match v.first() {
        Some(b'-') => (-1, &v[1..]),
        Some(b'+') => (1, &v[1..]),
        _ => (1, v),
    };
    v.iter().take_while(|c| c.is_ascii_digit()).fold(0i64, |n, c| n.saturating_mul(10).saturating_add((c - b'0').into())) * signe
}

/// Commande et entrée standard. Le premier « % » les sépare, les suivants sont des sauts de
/// ligne, « \% » est un « % ».
pub fn commande(brute: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (mut c, mut entree) = (Vec::new(), Vec::new());
    let mut echappe = false;
    let mut i = 0;
    while i < brute.len() {
        let o = brute[i];
        i += 1;
        if echappe {
            if o == b'%' {
                c.pop();
            }
            echappe = false;
            c.push(o);
        } else if o == b'%' {
            break;
        } else {
            echappe = o == b'\\';
            c.push(o);
        }
    }
    let mut fin_de_ligne = true;
    let mut echappe = false;
    for &o in &brute[i..] {
        let mut o = o;
        if echappe {
            if o != b'%' {
                entree.push(b'\\');
            }
        } else if o == b'%' {
            o = b'\n';
        }
        echappe = o == b'\\';
        if !echappe {
            entree.push(o);
            fin_de_ligne = o == b'\n';
        }
    }
    if echappe {
        entree.push(b'\\');
    }
    if !fin_de_ligne {
        entree.push(b'\n');
    }
    (c, entree)
}
