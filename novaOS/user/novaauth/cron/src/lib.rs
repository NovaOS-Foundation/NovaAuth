// SPDX-License-Identifier: MIT
//! Tables crontab et horloge de cron, au format et avec les règles de cronie 1.7.1.
//!
//! Module pur : ni horloge, ni aléa, ni fichier. `crontab` s'en sert pour juger une table
//! avant de l'installer, et le service cron pour choisir ce qu'il lance. Les essais
//! comparent chaque décision à celle du programme d'origine.
#![no_std]
extern crate alloc;

pub mod fuseau;
pub mod horloge;
pub mod table;

pub use horloge::Horloge;
pub use table::{Entree, Erreur, Table, charger, verifier};
