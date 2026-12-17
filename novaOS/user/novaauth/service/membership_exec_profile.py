"""Provenance EXEC privée : restriction de groupe cumulative, aucune API ordinaire."""
from pathlib import Path

def install(root):
 root=Path(root)
 def edit(path,old,new):
  p=root/path;s=p.read_text()
  if s.count(old)!=1:raise ValueError('ancrage provenance EXEC '+path+': '+old[:70])
  p.write_text(s.replace(old,new))
 base='novaOS/kernel/src/sched/process/ipc/'
 edit(base+'exec.rs','    authentication_epoch:u64,','    authentication_epoch:u64,\n    membership_origin:[u64;3],')
 edit(base+'exec.rs','        authentication_epoch:0,','        authentication_epoch:0,\n        membership_origin:[0;3],')
 edit(base+'exec_snapshot_lab.rs','    authentication_epoch:Option<u64>,','    authentication_epoch:Option<u64>,\n    membership_origin:[u64;3],')
 edit(base+'exec_snapshot_lab.rs','            authentication_epoch:None,','            authentication_epoch:None,\n            membership_origin:[0;3],')
 edit(base+'exec_snapshot_lab.rs','        b"NXLDUSR1" if p == r.issuer => {', '''        b"NXMGORIG" if p==r.issuer => {
            let binding=a.binding.ok_or(DENIED)?;
            if a.role!=1 || a.scope!=[0;3] || a.membership_origin!=[0;3] || a.sealed.is_none()
                || q[24..56]!=a.head || q[56..72]!=binding.installation || q[72..104]!=binding.digest
                || q[104..120]==[0;16] || word(q,120)>=1<<63 {return Err(DENIED);}
            a.membership_origin=[word(q,104),word(q,112),word(q,120)];
        }
        b"NXLDUSR1" if p == r.issuer => {''')
 edit(base+'exec_snapshot_lab.rs','a.scope, a.head, a.administrative, authentication_epoch,','a.scope, a.head, a.administrative, authentication_epoch, a.membership_origin,')
 edit(base+'exec_delivery_lab.rs','    authentication_epoch:u64,','    authentication_epoch:u64,\n    membership_origin:[u64;3],')
 edit(base+'exec_delivery_lab.rs','    s.processes.get_mut(owner).exec[0].authentication_epoch=authentication_epoch;',
      '    s.processes.get_mut(owner).exec[0].membership_origin=membership_origin;\n    s.processes.get_mut(owner).exec[0].authentication_epoch=authentication_epoch;')
 # Les lecteurs historiques gardent une origine indépendante ; le message
 # d'atténuation ci-dessus refuse les rôles de pipeline non encore raccordés.
 edit(base+'session_pipeline_lab.rs','        v.authentication_epoch,\n    )','        v.authentication_epoch,\n        [0;3],\n    )')
 edit(base+'exec_authority_lab.rs','let mut words=[0u64;32];words[28]=r.generation;',
      'let mut words=[0u64;35];words[28]=r.generation;words[32..35].copy_from_slice(&t.membership_origin);')
 path='novaOS/user/novaauth/service/src/bin/common/exec_admission_guest.rs'
 edit(path,'pub fn poll(&mut self)->rt::Result<()> {','pub fn poll(&mut self,state:&novaos_identity::recuperation_view::View)->rt::Result<()> {')
 edit(path,'Ok(h) if h[80..112]==bytes::<32>(&m[18..22])=>h,','''Ok(h) if h[72..80]==state.head().generation.to_be_bytes() && h[80..112]==state.head().digest
                    && state.revalidate_execution(bytes::<16>(&m[29..31]),m[31],novaos_identity::policy::Image{installation:bytes::<16>(&m[12..14]),digest:bytes::<32>(&m[14..18])},
                    &novaos_identity::distribution::public_key(include_bytes!(env!("NOVA_PACKAGE_PUBLIC"))).map_err(|_|rt::REFUSED)?,
                    if cfg!(target_arch="aarch64"){novaos_identity::distribution::Machine::Aarch64}else{novaos_identity::distribution::Machine::X86_64}).is_ok()=>h,''')
 edit('novaOS/user/novaauth/service/src/bin/common/recovery_view.rs','admissions.poll().err()','admissions.poll(&state).err()')
 path='novaOS/user/novaauth/service/src/bin/common/shell_verifier.rs'
 edit(path,'mod membership_exec;','mod membership_exec;\n#[path="../../../membership_exec_origin.rs"]\nmod membership_exec_origin;')
 edit(path,'            match &m.payload[..8] {','            match &m.payload[..8] {\n                b"NSHEXGRP"=>{membership_exec_origin::bind(login,&m.payload)?;}')
 path='novaOS/user/novaauth/service/src/bin/common/recovery_view.rs'
 edit(path,'            let folder=', '''            if &m.payload[..8]==b"NXMGIMG1" {
                let q=&m.payload;let fresh=crate::tete::query(rt::config(8),&crate::incarnation::identity())?;
                if fresh[72..80]!=state.head().generation.to_be_bytes() || fresh[80..]!=state.head().digest || q[24..56]!=state.head().digest{return Err(rt::REVOKED);}
                let grant=state.resolve_verified_factor(q[8..24].try_into().unwrap()).map_err(|_|rt::DENIED)?;
                let image=novaos_identity::policy::Image{installation:q[72..88].try_into().unwrap(),digest:q[96..128].try_into().unwrap()};
                let source=state.executable_origin(grant,image,common::number(&q[88..]),q[56..72].try_into().unwrap()).map_err(|_|rt::DENIED)?;
                // Une réservation ferme déjà les nouvelles décisions de cette
                // origine. Le reçu frais est signé, même pour une liste vide.
                let mut query=[0;144];query[..112].copy_from_slice(&fresh);query[112..].copy_from_slice(&*common::random()?);
                let mut received=[0;novaos_recovery::framing::MAX];let size=crate::membership_transaction::exchange(novaos_recovery::membership::PENDING,&query,&mut received)?;
                let key=ed25519_dalek::VerifyingKey::from_bytes(include_bytes!(env!("NOVA_DECISION_PUB"))).map_err(|_|rt::REFUSED)?;
                let pending=novaos_recovery::membership::Reservations::verify(&key,&query,&received[novaos_recovery::framing::HEADER+8..novaos_recovery::framing::HEADER+8+size]).map_err(|_|rt::REFUSED)?;
                if pending.blocks_group(&source.subject(),&source.group(),source.revision()){return Err(rt::REVOKED);}
                answer[8..24].copy_from_slice(&source.group());answer[24..32].copy_from_slice(&source.revision().to_le_bytes());return Ok(());
            }
            let folder=''')

 edit(base+'session_relay.rs','exec::membership_independent(s,r.issuer,lease.subject,[7;16])?;',
      'exec::membership_close(s,r.issuer,lease.subject,[7;16],q[88..104].try_into().unwrap(),word(q,104))?;')
