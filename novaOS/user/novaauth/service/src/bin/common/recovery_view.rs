//! Le vérificateur obtient seulement une liaison de facteur sur une route
//! authentifiée par le noyau. La connaissance d'une référence ne crée pas une
//! session : la preuve cryptographique reste exigée dans le vérificateur.
use crate::{common,recovery_guest::Activated,runtime as rt};
use novaos_identity::{Head,recuperation_view::View};
fn head(b:&[u8;144])->Head {
    Head {domain:b[..16].try_into().unwrap(),
        volume:[b[16..32].try_into().unwrap(),b[32..48].try_into().unwrap()],
        recovery:b[48..64].try_into().unwrap(),
        objects:core::array::from_fn(|i|u64::from_be_bytes(b[64+8*i..72+8*i].try_into().unwrap())),
        generation:u64::from_be_bytes(b[88..96].try_into().unwrap()),
        request:b[96..112].try_into().unwrap(),digest:b[112..].try_into().unwrap()}
}
pub fn serve(mut recovered:Activated)->rt::Result<()> {
    let mut state=View::read(head(&recovered.head),recovered.lengths,|table,offset,out|
        recovered.storage.read(table,offset as usize,out)
            .map_err(|_|novaos_identity::Fault::Unavailable)).map_err(|_|rt::REFUSED)?;
    common::marker(b"NAR2 vue registre isole integre aucune decision locale NovaFS");
    #[cfg(feature="vfs-guest")]
    rt::send_for(rt::config(0),20,&[0],5000)?;
    let port=rt::config(14);if port==0 {return Err(rt::DENIED);}
    let mut sequence=0;
    let mut membership_io=crate::membership_io::Io::default();
    let mut administration=crate::administration_registry::Port::new();
    #[cfg(feature="exec-admission-guest")]
    let mut admissions=crate::exec_admission_guest::Pump::new();
    #[cfg(feature="exec-admission-guest")]
    let mut admission_error=None;
    #[cfg(feature="vfs-guest")]
    let mut pending:Option<crate::recovery_mutation::Pending>=None;
    loop {
        #[cfg(feature="exec-admission-guest")]
        {
            let error=admissions.poll(&state,&mut recovered.storage).err();
            if membership_io.exec_file_pending() || crate::exec_admission_guest::has_file_child().unwrap_or(false) {
                if let Err(code)=membership_io.exec_file_poll(&state,&mut recovered.storage) {
                    let mut marker=*b"NXEXFS traitement statut=00";
                    let last=marker.len()-2;
                    marker[last]=b'0'+((code/10)%10) as u8;
                    marker[last+1]=b'0'+(code%10) as u8;
                    common::marker(&marker);
                }
            }
            if error!=admission_error {
                let code=error.unwrap_or(0);let mut message=*b"NAEXEC registre statut=0000000000000000";
                let start=message.len()-16;
                for i in 0..16 {message[start+i]=b"0123456789abcdef"[((code>>(60-4*i))&15) as usize];}
                common::marker(&message);admission_error=error;
            }
        }
        match rt::receive_for(rt::config(1),0) {
            Err(rt::WOULD_BLOCK|rt::TIMED_OUT)=>(),
            #[cfg(feature="vfs-guest")]
            Ok(m) if m.kind==1 && m.tag==21 && m.len==128 && &m.payload[..8]==b"NARCAP01" && m.payload[8..]==[0;120] => {
                // Route du superviseur privé de laboratoire, distincte des
                // mutations utilisateurs. Aucun accès général au volume.
                let result=pending.as_mut().ok_or(rt::DENIED)
                    .and_then(|p|p.backup(recovered.epoch,recovered.recipients));
                let mut a=[0;128];a[..8].copy_from_slice(&result.err().unwrap_or(0).to_le_bytes());
                rt::send_for(rt::config(0),21,&a,5000)?;
            },
            _=>return Ok(())
        }
        let m=match rt::receive_for(port,2) {
            Err(rt::WOULD_BLOCK|rt::TIMED_OUT)=>continue,
            other=>other?
        };
        let mut answer=[0;128];
        let result=(|| {
            if m.kind!=1 || m.len!=128 || m.tag<=sequence {return Err(rt::BAD_ARGUMENT);}
            sequence=m.tag;
            if &m.payload[..8]==b"NXRTACK2" && administration.selective_in_progress() && membership_io.pending() {
                // RESERVE est déjà durable ; aucune publication/ACK de retrait
                // ne précède la consultation et l'issue individuelle du VFS.
                membership_io.reconcile(&mut recovered.storage)?;
                common::marker(b"NARM Q2 drainage VFS apres reservation avant fermeture");
            }
            if crate::membership_io::Io::accepts(&m.payload) {
                return membership_io.request(&state,&mut recovered.storage,&m.payload,&mut answer);
            }
            if let Err(code)=administration.reconcile_request(&mut state,&mut recovered.storage,&m.payload) {
                // Le retrait G ne ferme pas les consultations Direct/H.
                // Chaque demande recontrôle ensuite la tête et ses propres droits.
                // CONFIRM/OUTCOME conservent UNCERTAIN tant que les faits manquent.
                if !administration.selective_in_progress(){return Err(code);}
            }
            if crate::administration_registry::Port::accepts(&m.payload) {
                let result=administration.request_r2(&mut state,&mut recovered.storage,&m.payload,&mut answer);
                if result.is_err(){administration.clear();}
                return result;
            }
            administration.clear();
            #[cfg(feature="exec-admission-guest")]
            if &m.payload[..8]==b"NXRESOL1" {
                let n=m.payload[56] as usize;let part=m.payload[120] as usize;
                if n==0 || n>63 || part>1 || m.payload[57+n..120].iter().any(|b|*b!=0) || m.payload[121..]!=[0;7] {return Err(rt::BAD_ARGUMENT);}
                let fresh=crate::tete::query(rt::config(8),&crate::incarnation::identity())?;
                if fresh[72..80]!=state.head().generation.to_be_bytes() || fresh[80..112]!=state.head().digest || m.payload[24..56]!=state.head().digest {return Err(rt::REVOKED);}
                let grant=state.resolve_verified_factor(m.payload[8..24].try_into().unwrap()).map_err(|_|rt::DENIED)?;
                let key=novaos_identity::distribution::public_key(include_bytes!(env!("NOVA_PACKAGE_PUBLIC"))).map_err(|_|rt::DENIED)?;
                #[cfg(target_arch="aarch64")] let machine=novaos_identity::distribution::Machine::Aarch64;
                #[cfg(target_arch="x86_64")] let machine=novaos_identity::distribution::Machine::X86_64;
                let leaf=core::str::from_utf8(&m.payload[57..57+n]).map_err(|_|rt::BAD_ARGUMENT)?;
                let mut descriptor=state.executable(grant,&key,machine,leaf).map_err(|_|rt::DENIED)?;
                crate::exec_admission_guest::resolve_file(&state,&mut recovered.storage,grant,&mut descriptor,part==1)?;
                answer[8..].copy_from_slice(&descriptor[part*120..(part+1)*120]);return Ok(());
            }
            if &m.payload[..8]==b"NXEXBND1" {return crate::exec_admission_guest::register(&state,&mut recovered.storage,&m.payload);}
            let folder=&m.payload[..8]==b"NA5FOLD1";
            #[cfg(feature="vfs-guest")]
            let mutation=matches!(&m.payload[..8],b"NA5DROP1"|b"NA5ISSU1");
            #[cfg(not(feature="vfs-guest"))]
            let mutation=false;
            if (folder && m.payload[32..]!=[0;96]) ||
               (!folder && !mutation && (&m.payload[..8]!=b"NA3CHECK" || m.payload[24..]!=[0;104])) ||
               (mutation && m.payload[48..]!=[0;80]) {
                return Err(rt::DENIED);
            }
            if folder && !cfg!(feature="vfs-guest") {return Err(rt::DENIED);}
            #[cfg(feature="vfs-guest")]
            if &m.payload[..8]==b"NA5ISSU1" {
                let p=pending.as_mut().ok_or(rt::DENIED)?;
                if m.payload[8..24]!=p.reference() || m.payload[24..32]!=[0;8] || m.payload[32..48]!=p.plan.head().request {return Err(rt::DENIED);}
                // Le vérificateur conserve l'identité du titulaire ayant demandé
                // la mutation ; seul ce canal peut consulter son issue privée.
                p.reconcile()?;
                state=p.activate(&mut recovered.storage)?;
                common::marker(b"NARV retrait UNCERTAIN reconcilie aucune repetition");
                return Ok(());
            }
            // Chaque consultation opérationnelle exige une réponse fraîche.
            // Le reçu historique ne permet jamais d'utiliser cette vue seul.
            let current=crate::tete::query(rt::config(8),&crate::incarnation::identity())?;
            if current[72..80]!=state.head().generation.to_be_bytes() ||
                current[80..112]!=state.head().digest {return Err(rt::DENIED);}
            let grant=state.resolve_verified_factor(m.payload[8..24].try_into().unwrap())
                .map_err(|_|rt::DENIED)?;
            #[cfg(feature="vfs-guest")]
            if &m.payload[..8]==b"NA5DROP1" {
                if pending.is_some() {return Err(rt::DENIED);}
                let object=u64::from_le_bytes(m.payload[24..32].try_into().unwrap());
                let p=crate::recovery_mutation::Pending::new(&state,grant,object,
                    m.payload[32..48].try_into().unwrap(),current,m.payload[8..24].try_into().unwrap())?;
                pending=Some(p);
                let p=pending.as_mut().unwrap();
                p.submit(&mut recovered.storage)?;
                state=p.activate(&mut recovered.storage)?;
                common::marker(b"NARV retrait publie recu et tete authentifies generation suivante");
                return Ok(());
            }
            if folder {
                let object=u64::from_le_bytes(m.payload[24..32].try_into().unwrap());
                let seal=state.folder(grant,object).map_err(|_|rt::DENIED)?;
                answer[8..40].copy_from_slice(&seal);
                answer[40..72].copy_from_slice(&state.head().digest);
                return Ok(());
            }
            answer[64..72].copy_from_slice(&state.authentication_epoch(grant).map_err(|_|rt::DENIED)?.to_le_bytes());
            answer[8..24].copy_from_slice(&grant.subject());
            answer[24..56].copy_from_slice(&state.head().digest);
            answer[56]=state.groups(grant).map_err(|_|rt::DENIED)?.try_into().map_err(|_|rt::LIMIT)?;
            Ok(())
        })();
        if let Err(code)=result {answer=[0;128];answer[..8].copy_from_slice(&code.to_le_bytes());}
        match rt::send_for(port,m.tag,&answer,25) {
            Ok(())=>(),
            Err(rt::TIMED_OUT)=>(), // consultation ; aucune mutation répétée
            other=>other?
        }
    }
}


// Sans récupération approuvée, aucune vue locale n'est activée. Le vérificateur
// reçoit un refus explicite sur sa route privée et le VFS reste l'effecteur.
#[cfg(feature="vfs-guest")]
pub fn quarantine(_cause:u64)->rt::Result<()> {
    common::marker(b"NARV registre quarantaine generation non activable");
    rt::send_for(rt::config(0),20,&[5],5000)?;
    loop {
        match rt::receive_for(rt::config(1),0) {
            Err(rt::WOULD_BLOCK|rt::TIMED_OUT)=>(),_=>return Ok(())
        }
        let m=match rt::receive_for(rt::config(14),2) {
            Err(rt::WOULD_BLOCK|rt::TIMED_OUT)=>continue,other=>other?
        };
        let mut q=[0;128];q[..8].copy_from_slice(&rt::DENIED.to_le_bytes());
        match rt::send_for(rt::config(14),m.tag,&q,25) {
            Ok(())|Err(rt::TIMED_OUT)=>(),other=>other?
        }
    }
}
