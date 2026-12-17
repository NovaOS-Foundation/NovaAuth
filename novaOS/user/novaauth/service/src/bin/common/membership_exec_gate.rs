//! Admission de groupe cumulative à l'admission EXEC historique, mêmes buffers.
use super::*;
use novaos_recovery::{membership as m,hash};
impl Pending {
 fn group_request(&self,meta:&[u64;WORDS])->rt::Result<Option<[u8;241]>> {
  if meta[32..35]==[0;3]{return Ok(None);}
  if meta[32..34]==[0;2] || meta[34]>=1<<63{return Err(rt::DENIED);}
  let mut a=[0;241];a[..112].copy_from_slice(&tete::query(rt::config(8),&incarnation::identity())?);
  // La demande originale reste liée à sa tête, même après une publication.
  a[72..112].copy_from_slice(&self.request.bytes()[72..112]);
  a[112..128].copy_from_slice(&self.request.bytes()[256..272]);a[128..144].copy_from_slice(&bytes::<16>(&meta[32..34]));
  a[144..152].copy_from_slice(&meta[34].to_be_bytes());a[152]=4;
  a[153..185].copy_from_slice(&crate::membership_transaction::identity(27)?);
  let digest=hash(self.request.bytes());a[185..201].copy_from_slice(&digest[..16]);
  a[201..209].copy_from_slice(&self.request.bytes()[272..280]);a[209..].copy_from_slice(&self.request.bytes()[144..176]);Ok(Some(a))
 }
 fn group_outcome(&self,a:&[u8;241])->rt::Result<m::OperationOutcome> {
  let mut q=[0;160];q[..112].copy_from_slice(&tete::query(rt::config(8),&incarnation::identity())?);
  q[112..128].copy_from_slice(&a[185..201]);q[128..].copy_from_slice(&*common::random()?);
  let mut reply=[0;MAX];let n=crate::membership_transaction::exchange(m::QUERY,&q,&mut reply)?;
  m::operation_outcome(&key()?,&q,a,&reply[HEADER+8..HEADER+8+n]).map_err(|_|rt::REFUSED)
 }
 pub(super) fn group_admit(&mut self,meta:&[u64;WORDS])->rt::Result<bool> {
  let Some(a)=self.group_request(meta)? else{return Ok(true)};
  if self.sent&4!=0{return Ok(true);}if self.sent&8!=0{return Ok(false);}
  if self.sent&2==0 {
   self.sent|=2;let mut reply=[0;MAX];
   match crate::membership_transaction::exchange(m::ADMIT,&a,&mut reply) {
    Ok(_)=>(),Err(UNCERTAIN)=>return Err(UNCERTAIN),
    Err(_)=>{self.sent|=8;return Ok(false);},
   }
  }
  if self.group_outcome(&a)?!=m::OperationOutcome::Pending{return Err(UNCERTAIN);}
  self.sent|=4;Ok(true)
 }
 pub(super) fn group_finish(&mut self,meta:&[u64;WORDS],state:u8,child:[u8;32])->rt::Result<()> {
  let Some(a)=self.group_request(meta)? else{return Ok(())};
  if self.sent&2==0 || self.sent&8!=0{return Ok(());}
  let expected=if state==1{m::OperationOutcome::Completed(child)}else{m::OperationOutcome::Cancelled};
  let previous=self.group_outcome(&a)?;
  if previous==expected{return Ok(());}
  if previous!=m::OperationOutcome::Pending || self.finish_sent&2!=0{return Err(UNCERTAIN);}
  self.finish_sent|=2;
  let mut q=[0;194];q[..112].copy_from_slice(&tete::query(rt::config(8),&incarnation::identity())?);
  q[112..128].copy_from_slice(&a[185..201]);q[128]=4;q[129..161].copy_from_slice(&a[153..185]);q[161]=state;q[162..].copy_from_slice(&child);
  let mut reply=[0;MAX];crate::membership_transaction::exchange(m::FINISH,&q,&mut reply)?;
  if self.group_outcome(&a)?!=expected{return Err(UNCERTAIN);}
  common::marker(b"NARM EXEC issue individuelle groupe durable");Ok(())
 }
}
