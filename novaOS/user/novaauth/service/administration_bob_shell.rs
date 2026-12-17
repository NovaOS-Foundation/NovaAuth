//! Parcours de qualification dans le même ELF nsh, sans console ni VFS général.
//! Le collecteur des octets reste exclusivement dans le banc hôte.
use super::{rt, session_auth_lab};
fn mark(message:&[u8])->rt::Result<()> {
    rt::value(rt::call(rt::DEBUG_WRITE,message.as_ptr() as u64,message.len() as u64,0)).map(|_|())
}

fn probe(stage:u64, iteration:u64, kind:u64, native:u64) {
    let text=alloc::format!("R2PROBE s={} i={} k={} n={}",stage,iteration,kind,native);
    let _=mark(text.as_bytes());
}

pub(super) fn session()->rt::Result<()> {
    while rt::config(16)==0 || rt::config(17)==0 {
        match rt::receive_for(rt::config(1),2) {
            Err(rt::TIMED_OUT|rt::WOULD_BLOCK)=>(),
            _=>return Err(rt::CANCELLED),
        }
    }

    mark(b"NAR2 Bob attente declenchement authentification")?;
    // Canal privé préexistant du vérificateur, sans droit nouveau. Ce message
    // ordonne uniquement le banc : il ne constitue jamais une authentification.
    let event=rt::receive_for(rt::config(17),15000)?;
    if event.kind!=1 || event.tag!=0x4e58523253544152 || event.len!=128
        || &event.payload[..8]!=b"NXR2AU01" || event.payload[120..]!=[0;8]
        || event.payload[8..40]==[0;32] || event.payload[40..72]==[0;32]
        || event.payload[72..88]==[0;16] || event.payload[88..120]==[0;32] {
        return Err(rt::DENIED);
    }
    let target:[u8;32]=event.payload[8..40].try_into().unwrap();
    let mut label=*b"NAR2 Bob declenchement operation=00000000000000000000000000000000";
    for (i,b) in event.payload[72..88].iter().enumerate() {
        label[33+2*i]=b"0123456789abcdef"[(b>>4) as usize];
        label[34+2*i]=b"0123456789abcdef"[(b&15) as usize];
    }
    mark(&label)?;
    let mut login=session_auth_lab::Login::default();
    login.authenticate()?;
    if login.identity!=target {return Err(rt::DENIED);}
    mark(b"NAR2 Bob authentifie route distincte")?;
    // Deuxième étape du même scénario : ne charger/émettre aucun ticket avant
    // que l'ELF de confirmation d'Alice soit effectivement résident.
    let issue=rt::receive_for(rt::config(17),15000)?;
    if issue.kind!=1 || issue.tag!=event.tag || issue.len!=128
        || &issue.payload[..8]!=b"NXR2GO01" || issue.payload[8..]!=event.payload[8..] {
        return Err(rt::DENIED);
    }
    mark(b"NAR2 Bob preparation terminee emission ticket")?;
    let key=login.ticket("lecture-h", &["/travail/donnees.tsv"],5000,1,0)?;
    mark(b"NAR2 Bob ticket vivant non consomme")?;
    let done=rt::receive_for(rt::config(17),1500)?;
    if done.kind!=1 || done.tag!=event.tag || done.len!=128
        || &done.payload[..8]!=b"NXR2DN01" || done.payload[8..]!=event.payload[8..] {
        return Err(rt::DENIED);
    }
    mark(b"NAR2 Bob retrait selectif durable observe")?;
    let code=login.consume_existing(key)?;
    if code!=0 {return Err(code);}
    mark(b"NAR2 Bob ancien H consomme statut=0 collecte unique")?;
    login.close()?;
    mark(b"NAR2 Bob fermeture acquittee")?;
    Ok(())
}
