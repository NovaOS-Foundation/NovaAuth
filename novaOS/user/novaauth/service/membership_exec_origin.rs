//! Atténuation privée du ticket par une permission de groupe calculée par R.
//! Aucun droit d'installation ni droit de fichier transmis à l'enfant.
use super::*;
pub(super) fn bind(login:&mut Login,msg:&[u8;128])->rt::Result<()> {
 let sid=msg[8..40].try_into().unwrap();let current=login.inspected_binding(sid)?;
 let (nonce,session,head)=login.admission.ok_or(rt::DENIED)?;
 let n=msg[56] as usize;
 if sid!=session || head!=current.head || msg[40..56]==[0;16] || n==0 || n>63 || msg[57+n..]!=[0;128][57+n..]{return Err(rt::DENIED);}
 let reference=login.live.filter(|(id,_)|*id==sid).ok_or(rt::REVOKED)?.1;
 let port=administrative::port()?;let mut descriptor=[0;240];
 for part in 0..2 {
  let mut q=[0;128];q[..8].copy_from_slice(b"NXRESOL1");q[8..24].copy_from_slice(&reference);q[24..56].copy_from_slice(&head);
  q[56]=n as u8;q[57..57+n].copy_from_slice(&msg[57..57+n]);q[120]=part as u8;
  login.store_seq=login.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
  let a=rpc(port,port,login.store_seq,&q)?;if number(&a)!=0{return Err(number(&a));}descriptor[120*part..120*(part+1)].copy_from_slice(&a[8..]);
 }
 if &descriptor[..8]!=b"NXRES001" || descriptor[8..40]!=head || descriptor[40..56]!=current.subject{return Err(rt::DENIED);}
 let mut q=[0;128];q[..8].copy_from_slice(b"NXMGIMG1");q[8..24].copy_from_slice(&reference);q[24..56].copy_from_slice(&head);
 q[56..72].copy_from_slice(&msg[40..56]);q[72..88].copy_from_slice(&descriptor[56..72]);q[88..96].copy_from_slice(&descriptor[120..128]);q[96..].copy_from_slice(&descriptor[152..184]);
 login.store_seq=login.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
 let a=rpc(port,port,login.store_seq,&q)?;if number(&a)!=0{return Err(number(&a));}
 if a[8..24]!=msg[40..56] || a[32..]!=[0;96]{return Err(rt::REFUSED);}
 let mut origin=[0;128];origin[..8].copy_from_slice(b"NXMGORIG");origin[8..24].copy_from_slice(&nonce);origin[24..56].copy_from_slice(&head);
 origin[56..72].copy_from_slice(&descriptor[56..72]);origin[72..104].copy_from_slice(&descriptor[152..184]);origin[104..120].copy_from_slice(&a[8..24]);origin[120..].copy_from_slice(&a[24..32]);
 rt::send_for(rt::config(5),1,&origin,250)
}
