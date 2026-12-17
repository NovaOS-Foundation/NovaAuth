// Harnais des structures d'inventaire ; le code testé est celui inclus dans exec.rs.
#[cfg(test)] mod tests {
    use super::*;
    fn ticket(scope:[u64;3],remote:bool)->Ticket {
        Ticket{issuer:1,binding:Binding{holder:[2;16],domain:[7;16],installation:[3;16]},scope,
               remote:remote.then_some(()),unchanged_state:123,membership_origin:[0;3],revoked:false,pending:false}
    }
    fn core(tickets:Vec<Ticket>)->Core {Core{processes:Processes{slots:vec![Some(Process{exec:tickets})]}}}
    #[test] fn independent_ready_or_admitted_tickets_are_preserved() {
        let s=core(vec![ticket([0;3],true)]);
        assert_eq!(membership_independent(&s,1,[2;16],[7;16]),Ok(1));
        assert_eq!(s.processes.slots[0].as_ref().unwrap().exec[0].unchanged_state,123);
    }
    #[test] fn unresolved_file_scope_or_missing_independent_admission_cannot_ack() {
        for t in [ticket([1,0,0],true),ticket([0,1,0],true),ticket([0,0,1],true),ticket([0;3],false)] {
            assert_eq!(membership_independent(&core(vec![t]),1,[2;16],[7;16]),Err(WOULD_BLOCK));
        }
    }
    #[test] fn different_subject_issuer_and_domain_are_not_touched() {
        let s=core(vec![ticket([99;3],true)]);
        assert_eq!(membership_independent(&s,9,[2;16],[7;16]),Ok(0));
        assert_eq!(membership_independent(&s,1,[9;16],[7;16]),Ok(0));
        assert_eq!(membership_independent(&s,1,[2;16],[9;16]),Ok(0));
    }
}

#[cfg(test)] mod selective_tests {
 use super::*;
 fn t(origin:[u64;3])->Ticket {Ticket{issuer:1,binding:Binding{holder:[2;16],domain:[7;16],installation:[3;16]},scope:[0;3],remote:Some(()),unchanged_state:123,membership_origin:origin,revoked:false,pending:false}}
 fn s(ts:Vec<Ticket>)->Core {Core{processes:Processes{slots:vec![Some(Process{exec:ts})]}}}
 #[test] fn only_requested_group_revision_is_revoked() {
  let group=[8;16];let word=u64::from_le_bytes([8;8]);let mut s=s(vec![t([word,word,4]),t([0;3]),t([9,9,4]),t([word,word,5])]);
  assert_eq!(membership_close(&mut s,1,[2;16],[7;16],group,4),Ok(3));
  let ts=&s.processes.slots[0].as_ref().unwrap().exec;
  assert_eq!(ts.iter().map(|t|t.revoked).collect::<Vec<_>>(),[true,false,false,false]);
  assert!(ts.iter().all(|t|t.unchanged_state==123));
 }
 #[test] fn pending_remote_issue_prevents_ack_even_after_invalidation() {
  let word=u64::from_le_bytes([8;8]);let mut x=t([word,word,4]);x.pending=true;let mut s=s(vec![x]);
  assert_eq!(membership_close(&mut s,1,[2;16],[7;16],[8;16],4),Err(WOULD_BLOCK));
  let x=&mut s.processes.slots[0].as_mut().unwrap().exec[0];assert!(x.revoked);assert_eq!(x.unchanged_state,123);x.pending=false;
  assert_eq!(membership_close(&mut s,1,[2;16],[7;16],[8;16],4),Ok(0));
 }
 #[test] fn unknown_provenance_cannot_ack_or_be_treated_as_independent() {
  for origin in [[0,0,1],[1,2,1<<63]] {
   assert_eq!(membership_close(&mut s(vec![t(origin)]),1,[2;16],[7;16],[8;16],4),Err(WOULD_BLOCK));
  }
 }
 #[test] fn different_identity_never_revokes_another_subject() {
  for (issuer,subject,domain) in [(2,[2;16],[7;16]),(1,[3;16],[7;16]),(1,[2;16],[8;16])] {
   let word=u64::from_le_bytes([8;8]);let mut s=s(vec![t([word,word,4])]);
   assert_eq!(membership_close(&mut s,issuer,subject,domain,[8;16],4),Ok(0));assert!(!s.processes.slots[0].as_ref().unwrap().exec[0].revoked);
  }
 }
}
