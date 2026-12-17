//! Traitement des admissions fichier sur la conversation existante.
use super::*;
use novaos_identity::recuperation_view::seal_digest;

const PREPARE: u8 = 10;
const EFFECT: u8 = 11;
const TERMINAL: u8 = 12;
const DENIED: u8 = 13;
const UNCERTAIN: u64 = 22;

fn control(storage: &mut Storage, verb: &[u8; 8], digest: &[u8; 32]) -> rt::Result<[u8; 128]> {
    let mut q = [0; 128];
    q[..8].copy_from_slice(verb);
    q[8..40].copy_from_slice(digest);
    storage.exec_file_control(&q)
}

fn checked_fact(storage: &mut Storage, digest: &[u8; 32]) -> rt::Result<([u8; 32], u64)> {
    let fact = control(storage, b"NXEXFRS1", digest)?;
    if &fact[8..16] != b"NXEXFTR1" || fact[16..48] != *digest
        || fact[48..80] != storage.membership_instance()? || fact[80..112] == [0; 32]
        || fact[120..128] != [0; 8]
    {
        return Err(rt::REFUSED);
    }
    let code = common::number(&fact[112..120]);
    if code == UNCERTAIN { return Err(UNCERTAIN); }
    Ok((fact[80..112].try_into().unwrap(), code))
}

impl Io {
    pub fn exec_file_pending(&self) -> bool {
        self.phase >= PREPARE
    }

    pub fn exec_file_poll(&mut self, state: &View, storage: &mut Storage) -> rt::Result<()> {
        if self.exec_file_pending() {
            return self.exec_file_reconcile(storage).map(|_| ());
        }
        if self.phase != 0 {
            return Ok(());
        }
        let q = match control(storage, b"NXEXFN01", &[0; 32]) {
            Ok(q) => q,
            Err(rt::WOULD_BLOCK | rt::DENIED) => return Ok(()),
            Err(e) => return Err(e),
        };
        if &q[8..16] != b"NXEXFSQ1" || q[16..32] == [0; 16] || q[32..64] == [0; 32]
            || common::number(&q[64..72]) == 0 || common::number(&q[72..80]) == 0
            || q[121..128] != [0; 7] || !matches!(q[120], 4 | 7 | 11 | 17)
        {
            return Err(rt::REFUSED);
        }
        let current = tete::query(rt::config(8), &incarnation::identity())?;
        if current[72..80] != state.head().generation.to_be_bytes()
            || current[80..112] != state.head().digest
        {
            return Err(UNCERTAIN);
        }
        let request_digest = seal_digest(&q);
        let scope = crate::exec_admission_guest::authorize_child_file(state, storage, &q);
        let permitted = match scope {
            Ok(bound) => bound,
            Err(rt::REVOKED | rt::DENIED) => {
                let mut deny = q;
                deny.fill(0);
                deny[..8].copy_from_slice(b"NXEXFD01");
                deny[8..40].copy_from_slice(&request_digest);
                let mut saved = [0; 112];
                saved[32..64].copy_from_slice(&seal_digest(&deny));
                self.context = Some(saved);
                self.phase = DENIED;
                storage.exec_file_control(&deny)?;
                return self.exec_file_reconcile(storage).map(|_| ());
            }
            Err(e) => return Err(e),
        };
        let mut admission = [0; 241];
        admission[..112].copy_from_slice(&current);
        admission[112..128].copy_from_slice(&permitted.subject);
        admission[128..144].copy_from_slice(&permitted.group);
        admission[144..152].copy_from_slice(&permitted.revision.to_be_bytes());
        admission[152] = 1;
        admission[153..185].copy_from_slice(&storage.membership_instance()?);
        let operation: [u8; 16] = common::random()?[..16].try_into().unwrap();
        admission[185..201].copy_from_slice(&operation);
        admission[201..209].copy_from_slice(&permitted.epoch.to_be_bytes());
        admission[209..241].copy_from_slice(&permitted.session);
        let mut saved = [0; 112];
        saved[..32].copy_from_slice(&seal_digest(&admission));
        saved[32..64].copy_from_slice(&request_digest);
        saved[64..80].copy_from_slice(&operation);
        self.context = Some(saved);
        self.phase = PREPARE;
        let mut response = [0; MAX];
        tx::exchange(m::ADMIT, &admission, &mut response)?;
        self.exec_file_reconcile(storage).map(|_| ())
    }

    pub fn exec_file_reconcile(&mut self, storage: &mut Storage) -> rt::Result<u64> {
        let mut saved = self.context.ok_or(UNCERTAIN)?;
        let challenge = *common::random()?;
        let mut q = [0; 160];
        q[..112].copy_from_slice(&tete::query(rt::config(8), &incarnation::identity())?);
        q[112..128].copy_from_slice(&saved[64..80]);
        q[128..160].copy_from_slice(&challenge);
        let mut reply = [0; MAX];
        let mut admission = [0; 241];
        let (mut stage, position) = if self.phase != DENIED {
            let n = tx::exchange(m::QUERY, &q, &mut reply)?;
            let proof = &reply[HEADER + 8..HEADER + 8 + n];
            let (stage, exact) = m::recovered_operation(&key()?, &q,
                saved[..32].try_into().unwrap(), proof).map_err(|_| rt::REFUSED)?;
            admission.copy_from_slice(exact);
            (stage, u64::from_be_bytes(proof[409..417].try_into().unwrap()))
        } else {
            (m::OperationOutcome::Cancelled, 0)
        };
        if self.phase == PREPARE {
            if stage != m::OperationOutcome::Pending { return Err(UNCERTAIN); }
            let mut go = [0; 128];
            go[..8].copy_from_slice(b"NXEXFG01");
            go[8..40].copy_from_slice(&saved[32..64]);
            go[40..56].copy_from_slice(&saved[64..80]);
            go[56..64].copy_from_slice(&position.to_le_bytes());
            saved[32..64].copy_from_slice(&seal_digest(&go));
            self.context = Some(saved);
            self.phase = EFFECT;
            storage.exec_file_control(&go)?;
        }
        let digest = saved[32..64].try_into().unwrap();
        let (evidence, status) = checked_fact(storage, &digest)?;
        if self.phase != DENIED {
            let expected = m::OperationOutcome::Completed(evidence);
            if stage == m::OperationOutcome::Pending {
                if self.phase != EFFECT { return Err(UNCERTAIN); }
                let mut completion = [0; 194];
                completion[..112].copy_from_slice(&tete::query(rt::config(8), &incarnation::identity())?);
                completion[112..128].copy_from_slice(&saved[64..80]);
                completion[128] = 1;
                completion[129..161].copy_from_slice(&admission[153..185]);
                completion[161] = 1;
                completion[162..194].copy_from_slice(&evidence);
                self.phase = TERMINAL;
                tx::exchange(m::FINISH, &completion, &mut reply)?;
                stage = outcome(&admission)?.0;
            }
            if stage != expected { return Err(UNCERTAIN); }
        } else if status != rt::REVOKED {
            return Err(rt::REFUSED);
        }
        control(storage, b"NXEXFREL", &digest)?;
        self.context = None;
        self.phase = 0;
        Ok(status)
    }
}
