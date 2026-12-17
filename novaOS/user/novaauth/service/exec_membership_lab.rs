//! Inclus exclusivement dans exec.rs de l'export QEMU sélectif.
//! Les installations actuellement résolues par R sont personnelles. Ce contrôle
//! atteste l'absence de dépendance de groupe, sans révoquer ces tickets.
//! Un scope inconnu ou en construction interdit l'acquittement ; il n'est jamais
//! reclassé implicitement comme personnel.
pub(super) fn membership_independent(s:&Core, issuer:Pid, subject:[u8;16], domain:[u8;16])->Res<u64> {
    let mut retained=0u64;
    for p in s.processes.slots.iter().flatten() {
        for ticket in &p.exec {
            if ticket.issuer!=issuer || ticket.binding.holder!=subject || ticket.binding.domain!=domain {continue;}
            if ticket.scope!=[0;3] || ticket.remote.is_none() || ticket.binding.installation==[0;16] {
                return Err(WOULD_BLOCK);
            }
            // Ne changer ni state, ni revoked, ni l'admission distante. Les
            // barrières d'époque et d'incarnation historiques restent actives.
            retained=retained.checked_add(1).ok_or(LIMIT)?;
        }
    }
    Ok(retained)
}

/// Même verrou Core que la consommation : aucun nom de programme n'est une
/// provenance. L'issue distante doit être drainée avant de rendre l'ACK.
pub(super) fn membership_close(s:&mut Core,issuer:Pid,subject:[u8;16],domain:[u8;16],group:[u8;16],revision:u64)->Res<u64> {
    if group==[0;16] || revision>=1<<63{return Err(DENIED);}
    let source=[u64::from_le_bytes(group[..8].try_into().unwrap()),u64::from_le_bytes(group[8..].try_into().unwrap()),revision];
    let mut retained=0u64;let mut waiting=false;
    for p in s.processes.slots.iter_mut().flatten() {
        for t in &mut p.exec {
            if t.issuer!=issuer || t.binding.holder!=subject || t.binding.domain!=domain {continue;}
            if t.scope!=[0;3] || t.remote.is_none() || t.binding.installation==[0;16]
                || t.membership_origin[2]>=1<<63
                || (t.membership_origin[..2]==[0;2] && t.membership_origin[2]!=0){waiting=true;continue;}
            if t.membership_origin==source {
                invalidate(t,REVOKED);
                if authority::pending(t){waiting=true;}
            }else {retained=retained.checked_add(1).ok_or(LIMIT)?;}
        }
    }
    if waiting{Err(WOULD_BLOCK)}else{Ok(retained)}
}
