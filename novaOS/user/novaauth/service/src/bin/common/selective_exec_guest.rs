//! Descripteur du ticket EXEC. L'émission actuelle reste limitée au lancement
//! sans portée VFS ; une portée liée exige aussi un sceau vérifié sur P9.
use super::*;
use novaos_identity::{
 recuperation_view::View, policy::{Image,Origin},
 distribution::{ExecutionIdentity,Machine}, execution_selective::RequiredPermission,
};
use novaos_recovery::exec_descriptor::{Descriptor,DEPENDENCY,HEADER as DESCRIPTOR_HEADER};
const ALL:u64=0x4e5847415445414c;
fn machine()->Machine {if cfg!(target_arch="aarch64"){Machine::Aarch64}else{Machine::X86_64}}
fn distribution()->rt::Result<VerifyingKey>{novaos_identity::distribution::public_key(include_bytes!(env!("NOVA_PACKAGE_PUBLIC"))).map_err(|_|rt::REFUSED)}
fn number(p:&[u8],at:usize)->u64{u64::from_be_bytes(p[at..at+8].try_into().unwrap())}
fn put(p:&mut [u8],at:usize,n:u64){p[at..at+8].copy_from_slice(&n.to_be_bytes());}
fn query(op:[u8;16],answer:&mut [u8;MAX])->rt::Result<(usize,[u8;112])>{
 let mut q=[0;112];q[..16].copy_from_slice(&incarnation::SERVER);q[16..32].copy_from_slice(&incarnation::DOMAIN);
 q[32..64].copy_from_slice(&incarnation::identity());q[64..80].copy_from_slice(&op);q[80..].copy_from_slice(&*common::random()?);
 let n=exchange(63,&q,answer)?;novaos_recovery::exec_descriptor::verify_lookup(&key()?,&q,&answer[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;Ok((n,q))
}
/// La précision de portée est produite par R à partir de l'installation
/// attestée et du dossier de sa vue, sans accepter d'origine du demandeur.
pub(super) fn resolve_file(state: &View, storage: &mut Storage, grant: novaos_identity::Grant,
    descriptor: &mut [u8; 240], with_file: bool) -> rt::Result<()> {
    let image = Image {
        installation: descriptor[56..72].try_into().unwrap(),
        digest: descriptor[152..184].try_into().unwrap(),
    };
    let Some(required) = state.required_exec_read(grant, image).map_err(|e| {
        if matches!(e, novaos_identity::Fault::Conflict) { 24 } else { rt::REVOKED }
    })? else {
        return Ok(());
    };
    if state.execution_identity(grant, image, &distribution()?, machine())
        .map_err(|_| rt::REVOKED)?.administration != 0 {
        return Err(rt::DENIED);
    }
    descriptor[..8].copy_from_slice(b"NXRES002");
    descriptor[184..232].fill(0);
    if with_file {
        let operation = common::random()?[..16].try_into().unwrap();
        let scope = storage.select_exec_file(operation, state.head().volume,
            required.owner, required.object, required.seal)?;
        descriptor[184..192].copy_from_slice(&scope.directory.to_le_bytes());
        descriptor[192..200].copy_from_slice(&scope.file.to_le_bytes());
        descriptor[200..208].copy_from_slice(&scope.directory.to_le_bytes());
    }
    Ok(())
}

pub(crate) struct ChildFile {
    pub subject: [u8;16],
    pub group: [u8;16],
    pub revision: u64,
    pub epoch: u64,
    pub session: [u8;32],
}

pub(crate) fn authorize_child_file(state: &View, storage: &mut Storage, q: &[u8;128])
    -> rt::Result<ChildFile> {
    let operation = q[16..32].try_into().unwrap();
    let mut answer = [0; MAX];
    let (n,request)=query(operation,&mut answer)?;
    let (_, descriptor)=novaos_recovery::exec_descriptor::verify_lookup(&key()?,&request,
        &answer[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;
    let body = descriptor.bytes();
    let mut dependencies = descriptor.dependencies();
    let install = dependencies.next().ok_or(rt::REFUSED)?;
    let file = dependencies.next().ok_or(rt::REVOKED)?;
    let object = common::number(&q[80..88]);
    if body[8..24]!=incarnation::SERVER || body[24..40]!=incarnation::DOMAIN
        || body[40..72]!=incarnation::identity() || body[328..344]!=state.head().volume[0]
        || body[344..360]!=state.head().volume[1] || body[294]!=1 || body[504]!=0
        || dependencies.next().is_some() || file.origin()!=2 || file.rights()!=1
        || file.owner()!=q[104..120] || file.owner()!=body[136..152]
        || file.object()!=object || q[80..88]!=q[96..104]
    {
        return Err(rt::REVOKED);
    }
    let child=common::number(&q[64..72]);
    let mut attestation=[0u64;16];
    for (index,word) in attestation.iter_mut().enumerate() {
        let fact=rt::call(rt::IPC_NOTIFY,rt::config(14),0x4e58434852440000|index as u64,child);
        if fact.status!=0{return Err(fact.status);}
        *word=fact.value;
    }
    if attestation[..3]!=[object,common::number(&q[88..96]),object]
        || bytes::<16>(&attestation[3..5])!=operation
        || bytes::<16>(&attestation[5..7])!=file.owner()
        || bytes::<32>(&attestation[7..11])!=body[160..192]
        || bytes::<32>(&attestation[11..15])!=body[72..104]
        || attestation[15]!=number(body,152)
    {
        return Err(rt::REVOKED);
    }
    let subject = file.owner();
    let dir = common::number(&q[80..88]);
    let seal=storage.exec_seal(operation,state.head().volume,subject,dir,common::number(&q[88..96]))?;
    let required=RequiredPermission {owner:subject,object:dir,origin:Origin::Group(file.group()),
        rights:file.rights(), membership_revision:file.membership_revision(),
        rule_revision:file.rule_revision(),image_revision:file.image_revision(),seal};
    let expected=ExecutionIdentity{package:body[272..288].try_into().unwrap(),
        version:u32::from_be_bytes(body[288..292].try_into().unwrap()),
        machine:u16::from_be_bytes(body[292..294].try_into().unwrap()),
        manifest:body[392..424].try_into().unwrap(),object:number(body,360),revision:number(body,368),
        offset:number(body,376),size:number(body,384),image_revision:install.image_revision(),administration:body[504]};
    let epoch = number(body,152);
    state.revalidate_execution_subject(subject,epoch,
        Image{installation:body[240..256].try_into().unwrap(),digest:body[296..328].try_into().unwrap()},
        expected,&distribution()?,machine(),core::slice::from_ref(&required)).map_err(|_|rt::REVOKED)?;
    Ok(ChildFile {subject,group:file.group(),revision:file.membership_revision(),epoch,
        session:body[160..192].try_into().unwrap()})
}

/// La réservation durable est déjà vérifiée. Le registre compare chaque
/// descripteur à la porte noyau et n'en ferme aucune sur un rapprochement
/// incertain. Aucune preuve de drainage n'est déduite d'un timeout.
pub(crate) fn inspect_retirement(selection: &[u8;128]) -> rt::Result<()> {
    if &selection[48..56]!=b"NXMGSEL1" || selection[8..24]==[0;16]
        || selection[24..40]==[0;16] || selection[56..72]==[0;16]
        || selection[72..104]==[0;32] || crate::exec_admission_guest::has_file_child()?
    {
        return Err(22);
    }
    let mut cursor=0;
    for _ in 0..3 {
        let result=rt::call(rt::IPC_NOTIFY,rt::config(14),ALL,cursor);
        if result.status!=0{return Err(result.status);}
        let leaf=result.value;
        if leaf==0{return Ok(());}
        if leaf<=cursor{return Err(rt::REFUSED);}
        cursor=leaf;
        let m=metadata(leaf)?;
        if bytes::<16>(&m[29..31])!=selection[8..24] {continue;}
        if bytes::<32>(&m[43..47])!=selection[72..104]{return Err(rt::REVOKED);}
        if m[32..35]==[0;3]{continue;}
        let operation=bytes::<16>(&m[26..28]);
        if operation==[0;16]{return Err(22);}
        let mut response=[0;MAX];
        let (n,request)=query(operation,&mut response)?;
        let (_,descriptor)=novaos_recovery::exec_descriptor::verify_lookup(&key()?,&request,
            &response[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;
        let dep=descriptor.matches_launch_metadata(&m).map_err(|_|rt::REFUSED)?.ok_or(rt::REFUSED)?;
        let p=descriptor.bytes();
        if p[8..24]!=incarnation::SERVER || p[24..40]!=incarnation::DOMAIN
          || p[40..72]!=incarnation::identity() || dep.origin()!=2{
            return Err(rt::REFUSED);
        }
        if dep.group()!=selection[24..40] || dep.membership_revision()!=common::number(&selection[40..48]) {
            continue;
        }
        command(leaf,5,operation,0,[0;32])?;
        // Une porte déjà engagée n'est close qu'après confirmation terminale.
        if m[0]!=0 {return Err(22);}
    }
    Err(rt::LIMIT)
}

pub(super) fn validate(state:&View,storage:&mut Storage,d:Descriptor<'_>,m:&[u64;WORDS])->rt::Result<()> {
 let p=d.bytes();
 let file=d.matches_launch_metadata(m).map_err(|_|rt::REVOKED)?;
 if p[8..24]!=incarnation::SERVER || p[24..40]!=incarnation::DOMAIN || p[40..72]!=incarnation::identity()
  || p[328..344]!=state.head().volume[0] || p[344..360]!=state.head().volume[1] {return Err(rt::REVOKED);}
 let own=d.dependencies().next().ok_or(rt::REFUSED)?;
 let expected=ExecutionIdentity{package:p[272..288].try_into().unwrap(),version:u32::from_be_bytes(p[288..292].try_into().unwrap()),machine:u16::from_be_bytes(p[292..294].try_into().unwrap()),manifest:p[392..424].try_into().unwrap(),object:number(p,360),revision:number(p,368),offset:number(p,376),size:number(p,384),image_revision:own.image_revision(),administration:p[504]};
 let required=if let Some(dep)=file {
  let seal=storage.exec_seal(d.operation(),state.head().volume,dep.owner(),dep.object(),m[33])?;
  Some(RequiredPermission{
   owner:dep.owner(),object:dep.object(),rights:dep.rights(),
   origin:if dep.origin()==1{Origin::Direct}else{Origin::Group(dep.group())},
   membership_revision:dep.membership_revision(),rule_revision:dep.rule_revision(),
   image_revision:dep.image_revision(),seal,
  })
 }else{None};
 state.revalidate_execution_subject(p[136..152].try_into().unwrap(),m[31],Image{installation:bytes(&m[12..14]),digest:bytes(&m[14..18])},expected,&distribution()?,machine(),required.as_slice()).map_err(|_|rt::REVOKED)
}
pub(super) fn digest(state:&View,storage:&mut Storage,m:&[u64;WORDS])->rt::Result<[u8;32]>{
 let op=bytes::<16>(&m[26..28]);let mut a=[0;MAX];let(n,q)=query(op,&mut a)?;
 let(_,d)=novaos_recovery::exec_descriptor::verify_lookup(&key()?,&q,&a[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;
 validate(state,storage,d,m)?;Ok(d.digest())
}
pub(super) fn register(state:&View,storage:&mut Storage,q:&[u8;128])->rt::Result<()> {
 if &q[..8]!=b"NXEXBND1" || q[96..]!=[0;32]{return Err(rt::BAD_ARGUMENT);}
 let mut cursor=0;let mut found=None;
 // Au plus deux routes nsh. Ne jamais choisir une instance sur son seul PID.
 for _ in 0..2 {
  let call=rt::call(rt::IPC_NOTIFY,rt::config(14),ALL,cursor);
  if call.status!=0{return Err(call.status);}let leaf=call.value;if leaf==0{break;}cursor=leaf;
  let m=metadata(leaf)?;
  if m[1]==common::number(&q[88..]) && bytes::<32>(&m[4..8])==q[24..56] && bytes::<32>(&m[8..12])==q[56..88] {found=Some((leaf,m));break;}
 }
 let(leaf,m)=found.ok_or(rt::DENIED)?;
 let scoped=m[32..35]!=[0;3];
 if m[35]!=1 {
  return if scoped {Err(rt::REVOKED)} else {Ok(())};
 }
 if m[0]!=0 || m[26..28]!=[0;2]{return Err(rt::DENIED);}
 let fresh=tete::query(rt::config(8),&incarnation::identity())?;
 if fresh[72..80]!=state.head().generation.to_be_bytes() || fresh[80..]!=state.head().digest || fresh[80..]!=bytes::<32>(&m[18..22]) {return Err(rt::REVOKED);}
 let grant=state.resolve_verified_factor(q[8..24].try_into().unwrap()).map_err(|_|rt::DENIED)?;
 if grant.subject()!=bytes::<16>(&m[29..31]) || state.authentication_epoch(grant).map_err(|_|rt::REVOKED)?!=m[31]{return Err(rt::REVOKED);}
 let own=state.execution_identity(grant,Image{installation:bytes(&m[12..14]),digest:bytes(&m[14..18])},&distribution()?,machine()).map_err(|_|rt::DENIED)?;
 let image=Image{installation:bytes(&m[12..14]),digest:bytes(&m[14..18])};
 let file=if scoped {
  let need=state.required_exec_read(grant,image).map_err(|_|rt::REVOKED)?.ok_or(rt::REVOKED)?;
  if need.object!=m[32] || need.owner!=grant.subject() || !matches!(need.origin,Origin::Group(_)) {
   return Err(rt::REVOKED);
  }
  Some(need)
 } else {None};
 let mut buffer=[0;DESCRIPTOR_HEADER+2*DEPENDENCY];
 let n=if scoped {buffer.len()} else {DESCRIPTOR_HEADER+DEPENDENCY};
 let mut p=&mut buffer[..n];
 p[..8].copy_from_slice(novaos_recovery::exec_descriptor::MAGIC);p[8..24].copy_from_slice(&incarnation::SERVER);p[24..40].copy_from_slice(&incarnation::DOMAIN);p[40..72].copy_from_slice(&incarnation::identity());
 p[72..104].copy_from_slice(&q[24..56]);p[104..136].copy_from_slice(&bytes::<32>(&m[43..47]));p[136..152].copy_from_slice(&grant.subject());put(&mut p,152,m[31]);
 p[160..192].copy_from_slice(&q[56..88]);p[192..224].copy_from_slice(&q[24..56]);let op:[u8;16]=common::random()?[..16].try_into().unwrap();p[224..240].copy_from_slice(&op);
 p[240..256].copy_from_slice(&bytes::<16>(&m[12..14]));p[256..272].copy_from_slice(&grant.subject());p[272..288].copy_from_slice(&own.package);p[288..292].copy_from_slice(&own.version.to_be_bytes());p[292..294].copy_from_slice(&own.machine.to_be_bytes());p[294]=1;p[295]=1+u8::from(scoped);
 p[296..328].copy_from_slice(&bytes::<32>(&m[14..18]));p[328..344].copy_from_slice(&state.head().volume[0]);p[344..360].copy_from_slice(&state.head().volume[1]);
 for(at,n)in[(360,own.object),(368,own.revision),(376,own.offset),(384,own.size),(424,state.head().generation),(464,m[3])]{put(&mut p,at,n);}
 p[392..424].copy_from_slice(&own.manifest);p[432..464].copy_from_slice(&state.head().digest);
 // v2 : époque de démarrage du titulaire (owner[0..16]) ; l'heure invitée
 // (488..496) reste nulle, le signataire l'appose sous sa signature.
 p[472..488].copy_from_slice(&q[24..40]);p[504]=own.administration;
 p[512]=1;p[513]=1;p[520..536].copy_from_slice(&grant.subject());put(&mut p,536,own.object);put(&mut p,576,own.image_revision);
 if let Some(need)=file {
  let Origin::Group(group)=need.origin else {return Err(rt::DENIED);};
  let at=DESCRIPTOR_HEADER+DEPENDENCY;
  p[at]=2;p[at+1]=2;p[at+2]=need.rights;
  p[at+8..at+24].copy_from_slice(&need.owner);
  put(&mut p,at+24,need.object);
  p[at+32..at+48].copy_from_slice(&group);
  put(&mut p,at+48,need.membership_revision);
  put(&mut p,at+56,need.rule_revision);
  put(&mut p,at+64,need.image_revision);
 }
 let d=Descriptor::parse(&p).map_err(|_|rt::REFUSED)?;validate(state,storage,d,&m)?;
 let mut answer=[0;MAX];match exchange(62,&p,&mut answer) {
  Ok(n)=>{let a=&answer[HEADER+8..HEADER+8+n];if n!=p.len()+72 || !d.same_except_ticks(&a[8..8+p.len()]){return Err(rt::REFUSED);}
   // Reçu sur le descripteur horodaté par le signataire, jamais sur une heure nulle.
   let stamped=Descriptor::parse(&a[8..8+p.len()]).map_err(|_|rt::REFUSED)?;if stamped.guest_ticks()==0{return Err(rt::REFUSED);}
   stamped.verify_registration(&key()?,number(a,0),a[8+p.len()..].try_into().unwrap()).map_err(|_|rt::REFUSED)?;}
  Err(UNCERTAIN)=>{let(n,q)=query(op,&mut answer)?;let(_,found)=novaos_recovery::exec_descriptor::verify_lookup(&key()?,&q,&answer[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;if !d.same_except_ticks(found.bytes()) || found.guest_ticks()==0{return Err(rt::REFUSED);}}
  Err(e)=>return Err(e),
 }
 command(leaf,4,op,0,[0;32])?;common::marker(if scoped {b"NXSELECT descripteur Groupe durable lie avant remise"} else {b"NXSELECT descripteur Direct durable lie avant remise"});Ok(())
}

/// Réconciliation d'une annulation déjà établie par le noyau. Aucun contrôle de
/// politique ne peut transformer cette consultation en nouvelle admission.
pub(super) fn cancelled_digest(m:&[u64;WORDS],request:&Request)->rt::Result<[u8;32]>{
 let mut a=[0;MAX];let(n,q)=query(bytes::<16>(&m[26..28]),&mut a)?;
 let(_,d)=novaos_recovery::exec_descriptor::verify_lookup(&key()?,&q,&a[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)?;
 d.matches(request).map_err(|_|rt::REFUSED)?;Ok(d.digest())
}
