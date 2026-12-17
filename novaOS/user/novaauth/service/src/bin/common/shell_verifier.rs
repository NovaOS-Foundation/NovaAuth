//! La route vient du lanceur. Aucun champ reçu de nsh ne sélectionne un signataire ou un PID.
#[derive(Default)]
struct AuthTrace { token:[u8;32], issued:u64, until:u64, signed:u64, verified:u64 }
impl AuthTrace {
    fn emit(&self,tag:u64,code:u64,bail:u64,fin:u64) {
        // 7 + 64 + 1 + 8*17 = 208 octets, sans allocation ni secret.
        let mut out=[b' ';208];out[..7].copy_from_slice(b"NXAUTH ");
        let hex=b"0123456789abcdef";
        for (i,b) in self.token.iter().enumerate(){out[7+i*2]=hex[(b>>4) as usize];out[8+i*2]=hex[(b&15) as usize];}
        let mut pos=72;
        for n in [tag,self.issued,self.until,self.signed,self.verified,code,bail,fin] {
            for shift in (0..16).rev(){out[pos]=hex[((n>>(shift*4))&15) as usize];pos+=1;}
            pos+=1;
        }
        let _=rt::call(rt::DEBUG_WRITE,out.as_ptr() as u64,out.len() as u64,0);
    }
}
use super::*;
use novaos_auth_session::epoch_sessions::{EpochSessions as Sessions,EpochVerifier as Verifier,EpochBinding as Binding};
#[path="administration_channel.rs"]
mod administrative;
#[path="membership_exec.rs"]
mod membership_exec;

// Sonde de recette du bail. Aucun identifiant de session ou contenu IPC dans ce marqueur.
struct Trace { bytes: [u8; 192], len: usize }
impl core::fmt::Write for Trace {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        let end = self.len + value.len();
        self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}

struct Login<'a> {
    retirement_binding:Option<([u8;16],u64,[u8;32])>,
    kernel_retired:Option<[u8;32]>,
    slot: usize,
    r2_offered: bool,
    r2_ready: Option<[u8;32]>,
    admin_close_step:u64,
    auth_trace:AuthTrace,
    checked: Option<(u64, bool)>,
    race_close: bool,
    route: Route,
    verifier: Verifier,
    sessions: &'a core::cell::RefCell<Sessions>,
    signer_seq: u64,
    store_seq: u64,
    relay_seq: u64,
    relay_deadline: u64,
    relay_bound: bool,
    // Une seule route du lanceur. Aucun nouveau bail avant acquittement du nettoyage.
    retiring: Option<[u8; 32]>,
    last_closed: Option<[u8; 32]>,
    admission: Option<([u8; 16], [u8; 32], [u8; 32])>,
    live: Option<([u8; 32], [u8; 16])>,
}

impl<'a> Login<'a> {
    fn port(&self, n:usize)->u64 { assert!((15..=20).contains(&n)); duplex_word(n + self.slot * 21) }
    fn from_launcher(slot: usize, sessions: &'a core::cell::RefCell<Sessions>) -> Self {
        Self {
            slot, r2_offered:false, r2_ready:None,
            auth_trace:AuthTrace::default(),
            admin_close_step:0,
            retirement_binding:None, kernel_retired:None,
            checked: None,
            race_close: false,
            route: Route {
                client: duplex_identity(11 + slot * 21),
                issuer: identity(7),
            },
            verifier: Verifier::new(),
            sessions,
            signer_seq: 0,
            store_seq: 0,
            relay_seq: 0,
            relay_deadline: 0,
            relay_bound: false,
            retiring: None,
            last_closed: None,
            admission: None,
            live: None,
        }
    }
    fn signer(&mut self, op: &[u8; 8], challenge: [u8; 32]) -> rt::Result<[u8; 128]> {
        let mut q = [0; 128];
        q[..8].copy_from_slice(op);
        q[8..40].copy_from_slice(&self.route.client);
        q[40..72].copy_from_slice(&challenge);
        self.signer_seq = self.signer_seq.checked_add(1).ok_or(rt::LIMIT)?;
        let r = rpc(self.port(17), self.port(18), self.signer_seq, &q)?;
        if number(&r) != rt::OK {
            return Err(number(&r));
        }
        Ok(r)
    }
    fn current(&mut self, reference: [u8; 16]) -> rt::Result<Binding> {
        self.store_seq = self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
        administrative::binding(self.store_seq, reference)
    }
    fn open(&mut self, request: [u8; 16]) -> rt::Result<[u8; 32]> {
        self.maintain().map_err(|e| {administrative::trace(self.admin_close_step,e);e})?;
        if self.live.is_some() {
            return Err(rt::REFUSED);
        }
        let r = self.signer(b"NSHPUB01", [0; 32]).map_err(|e| {administrative::trace(10,e);e})?;
        let factor = Possession(
            VerifyingKey::from_bytes(r[8..40].try_into().unwrap()).map_err(|_| rt::DENIED)?,
        );
        let reference = Possession::reference_bytes(DOMAIN, factor.0.as_bytes());
        let selected = self.current(reference).map_err(|e| {administrative::trace(11,e);e})?;
        let issued_at = now()?;
        let (token, digest) = self
            .verifier
            .begin(selected, self.route, request, *random()?, issued_at, TTL_MS)
            .map_err(|_| rt::REFUSED)?;
        self.auth_trace=AuthTrace{token:digest,issued:issued_at,until:issued_at+u64::from(TTL_MS),..AuthTrace::default()};
        let signed = self.signer(b"NSHSIG01", digest)?;
        self.auth_trace.signed=now()?;
        let current = self.current(reference)?;
        let received_at = now()?;
        self.auth_trace.verified=received_at;
        let proof = self
            .verifier
            .finish(
                token,
                self.route,
                received_at,
                Some(current),
                &factor,
                signed[8..72].try_into().unwrap(),
            )
            .map_err(|_| {
                rt::DENIED
            })?;
        let current = self.current(reference)?;
        let session_start = now()?;
        let id = self
            .sessions.borrow_mut()
            .open(proof, current, session_start, 60_000)
            .map_err(|_| rt::REFUSED)?;
        self.live = Some((id, reference));
        self.retirement_binding=Some((current.subject,current.epoch,id));
        self.kernel_retired=None;
        self.relay_deadline = session_start.checked_add(60_000).ok_or(rt::LIMIT)?;
        self.relay_bound = false;
        // Le gestionnaire peut ne pas avoir encore démarré le courtier.
        // L’authentification des commandes ordinaires garde son indépendance.
        let _ = self.bind_relay(id);
        Ok(id)
    }
    fn relay_control(&mut self, op: &[u8; 8], sid: [u8; 32], deadline: u64) -> rt::Result<()> {
        let port = self.port(19);
        if port == 0 {
            return Err(rt::CLOSED);
        }
        self.relay_seq = self.relay_seq.checked_add(1).ok_or(rt::LIMIT)?;
        let mut q = [0; 128];
        q[..8].copy_from_slice(op);
        q[8..40].copy_from_slice(&sid);
        q[40..72].copy_from_slice(&self.route.client);
        q[72..80].copy_from_slice(&deadline.to_le_bytes());
        if op == b"NXRBIND1" {
            q[80..96].copy_from_slice(&self.inspect(sid)?);
        }
        rt::send_for(port, self.relay_seq, &q, 250)
    }
    fn bind_relay(&mut self, sid: [u8; 32]) -> rt::Result<()> {
        if !self.relay_bound {
            self.relay_control(b"NXRBIND1", sid, self.relay_deadline)?;
            self.relay_bound = true;
        }
        Ok(())
    }
    fn relay_offer(&mut self, msg: &[u8; 128], reply: &mut [u8; 128]) -> rt::Result<()> {
        let sid = msg[8..40].try_into().unwrap();
        self.inspect(sid)?;
        self.bind_relay(sid)?;
        let mut q = *msg;
        q[..8].copy_from_slice(b"NXROFFR1");
        q[40..72].copy_from_slice(&self.route.client);
        self.relay_seq = self.relay_seq.checked_add(1).ok_or(rt::LIMIT)?;
        let seq = self.relay_seq;
        let port = self.port(19);
        rt::send_for(port, seq, &q, 250)?;
        rt::send_for(port, seq, b"NXRELAY1", 250)?;
        // Le mot 20 est privé au profil et publié avant le mot 19.
        let ack_port = unsafe {
            (&*(0x401000 as *const core::sync::atomic::AtomicU64).add(20 + self.slot * 21))
                .load(core::sync::atomic::Ordering::Acquire)
        };
        let ack = rt::receive_for(ack_port, 500)?;
        if ack.kind != 1 || ack.tag != seq || ack.len != 16 {
            return Err(rt::REFUSED);
        }
        // L'accusé du courtier réveille le vérificateur. Le résultat faisant
        // autorité est celui mémorisé par le noyau pour le destinataire.
        let key = rt::value(rt::call(rt::IPC_NOTIFY, port, seq, 1))?;
        if number(&ack.payload) != rt::OK || number(&ack.payload[8..]) != key {
            return Err(rt::REFUSED);
        }
        reply[8..16].copy_from_slice(&key.to_le_bytes());
        Ok(())
    }
    fn admission(&mut self, msg: &[u8; 128], reply: &mut [u8; 128]) -> rt::Result<()> {
        let id: [u8; 32] = msg[8..40].try_into().unwrap();
        let current = self.inspected_binding(id)?;
        let holder = current.subject;
        self.bind_relay(id)?;
        let port = rt::config(5);
        match &msg[..8] {
            b"NSHEXBG1" => {
                if self.admission.is_some() {
                    return Err(rt::WOULD_BLOCK);
                }
                let len = number(&msg[40..48]);
                let n = msg[48] as usize;
                if n == 0
                    || n > 63
                    || msg[49 + n..112].iter().any(|b| *b != 0)
                    || !matches!(msg[120], 0 | 2)
                    || msg[121..127] != [0; 6]
                    || !matches!(msg[127], 0 | 1 | 2 | 3 | 5 | 7)
                    || (msg[127] & 3 >= 2) != (number(&msg[112..120]) != 0)
                {
                    return Err(rt::BAD_ARGUMENT);
                }
                let nonce: [u8; 16] = random()?[..16].try_into().unwrap();
                let mut q = [0; 128];
                q[..8].copy_from_slice(b"NXLDOPEN");
                q[8..24].copy_from_slice(&nonce);
                q[24..56].copy_from_slice(&id);
                q[56..72].copy_from_slice(&holder);
                q[72..104].copy_from_slice(&current.head);
                q[104..112].copy_from_slice(&len.to_le_bytes());
                q[112] = msg[127];
                q[113] = msg[120];
                q[120..].copy_from_slice(&msg[112..120]);
                rt::send_for(port, 1, &q, 250)?;
                self.admission = Some((nonce, id, current.head));
                let mut f = [0; 128];
                f[..8].copy_from_slice(b"NXPKBEGX");
                f[8..24].copy_from_slice(&holder);
                f[24..56].copy_from_slice(&id);
                f[56..88].copy_from_slice(&current.head);
                f[88..104].copy_from_slice(&nonce);
                let mut name = [0; 128];
                name[..8].copy_from_slice(b"NXPKNAME");
                name[8..24].copy_from_slice(&nonce);
                name[24] = n as u8;
                name[25..25 + n].copy_from_slice(&msg[49..49 + n]);
                #[cfg(feature="exec-admission-guest")]
                {
                    let reference=self.live.filter(|(session,_)|*session==id).ok_or(rt::DENIED)?.1;
                    let rport=unsafe {(&*(0x401000 as *const core::sync::atomic::AtomicU64).add(21)).load(core::sync::atomic::Ordering::Acquire)};
                    if rport==0 {return Err(rt::DENIED);}
                    let mut descriptor=[0;240];
                    for part in 0..2 {
                        let mut q=[0;128];q[..8].copy_from_slice(b"NXRESOL1");q[8..24].copy_from_slice(&reference);
                        q[24..56].copy_from_slice(&current.head);q[56]=n as u8;q[57..57+n].copy_from_slice(&msg[49..49+n]);q[120]=part as u8;
                        self.store_seq=self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                        let a=rpc(rport,rport,self.store_seq,&q)?;if number(&a)!=0 {return Err(number(&a));}
                        descriptor[part*120..(part+1)*120].copy_from_slice(&a[8..]);
                    }
                    if !matches!(&descriptor[..8],b"NXRES001"|b"NXRES002") || descriptor[8..40]!=current.head || descriptor[40..56]!=holder {return Err(rt::DENIED);}
                    self.store_seq=self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                    let a=rpc(port,rt::config(6),self.store_seq,&f)?;if number(&a)!=0 {return Err(number(&a));}
                    for (part,chunk) in descriptor.chunks(96).enumerate() {
                        let mut q=[0;128];q[..8].copy_from_slice(b"NXPKDSC1");q[8..24].copy_from_slice(&nonce);
                        q[24..32].copy_from_slice(&(part as u64).to_le_bytes());q[32..32+chunk.len()].copy_from_slice(chunk);
                        self.store_seq=self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                        let a=rpc(port,rt::config(6),self.store_seq,&q)?;if number(&a)!=0 {return Err(number(&a));}
                    }
                    administrative::authorize_installation(self,nonce,id,&descriptor)?;
                }
                #[cfg(not(feature="exec-admission-guest"))]
                for request in [&f, &name] {
                    self.store_seq = self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                    let ack = rpc(port, rt::config(6), self.store_seq, request)?;
                    if number(&ack) != rt::OK {
                        return Err(number(&ack));
                    }
                }
            }
            b"NSHEXARG" => {
                let (nonce, sid, head) = self.admission.ok_or(rt::DENIED)?;
                if id != sid || head != current.head {
                    return Err(rt::REVOKED);
                }
                let n = msg[48] as usize;
                if n == 0 || n > 79 || msg[49 + n..].iter().any(|b| *b != 0) {
                    return Err(rt::BAD_ARGUMENT);
                }
                let mut q = [0; 128];
                q[..8].copy_from_slice(b"NXLDARGV");
                q[8..24].copy_from_slice(&nonce);
                q[24..32].copy_from_slice(&msg[40..48]);
                q[32..40].copy_from_slice(&(n as u64).to_le_bytes());
                q[40..40 + n].copy_from_slice(&msg[49..49 + n]);
                rt::send_for(port, 1, &q, 250)?;
            }
            b"NSHEXEND" => {
                let (nonce, sid, head) = self.admission.ok_or(rt::DENIED)?;
                if id != sid || head != current.head {
                    return Err(rt::REVOKED);
                }
                let mut q = [0; 128];
                q[..8].copy_from_slice(b"NXLDISUE");
                q[8..24].copy_from_slice(&nonce);
                q[24..56].copy_from_slice(&head);
                q[56..88].copy_from_slice(&id);
                q[88..96].copy_from_slice(&msg[40..48]);
                let f = rt::SendV1 {
                    version: rt::VERSION,
                    size: 160,
                    timeout: 250,
                    tag: 1,
                    len: 128,
                    flags: 1,
                    payload: q,
                };
                let key = rt::value(rt::call(rt::IPC_SEND, port, (&raw const f) as u64, 160))?;
                self.admission = None;
                if key == 0 {
                    return Ok(());
                }
                let reference=self.live.filter(|(s,_)|s==&id).ok_or(rt::REVOKED)?.1;
                let mut bind=[0;128];bind[..8].copy_from_slice(b"NXEXBND1");bind[8..24].copy_from_slice(&reference);
                bind[24..56].copy_from_slice(&self.route.client);bind[56..88].copy_from_slice(&id);bind[88..96].copy_from_slice(&key.to_le_bytes());
                self.store_seq=self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                let registry=administrative::port()?;let result=rpc(registry,registry,self.store_seq,&bind)?;
                if number(&result)!=0{return Err(number(&result));}
                self.offer_ticket(id, key, reply)?;
            }
            b"NSHEXRD1" => {
                let mut q = [0; 128];
                q[..8].copy_from_slice(b"NXLDTAKE");
                q[8..40].copy_from_slice(&id);
                q[40..72].copy_from_slice(&current.head);
                q[72..80].copy_from_slice(&msg[40..48]);
                let f = rt::SendV1 {
                    version: rt::VERSION,
                    size: 160,
                    timeout: 250,
                    tag: 1,
                    len: 128,
                    flags: 1,
                    payload: q,
                };
                let key = rt::value(rt::call(rt::IPC_SEND, port, (&raw const f) as u64, 160))?;
                self.offer_ticket(id, key, reply)?;
            }
            _ => return Err(rt::BAD_ARGUMENT),
        }
        Ok(())
    }
    fn offer_ticket(&mut self, id: [u8; 32], key: u64, reply: &mut [u8; 128]) -> rt::Result<()> {
        let mut offer = [0; 128];
        offer[..8].copy_from_slice(b"NSHROFR1");
        offer[8..40].copy_from_slice(&id);
        offer[72..80].copy_from_slice(&self.relay_deadline.to_le_bytes());
        offer[80..88].copy_from_slice(&1u64.to_le_bytes());
        offer[88..96].copy_from_slice(&key.to_le_bytes());
        offer[96..128].copy_from_slice(&self.route.client);
        self.relay_offer(&offer, reply)?;
        self.r2_offered=true;
        if self.slot==1 {self.r2_ready=Some(id);}
        Ok(())
    }

    fn abort_admission(&mut self) {
        if let Some((nonce, _, _)) = self.admission.take() {
            let mut q = [0; 128];
            q[..8].copy_from_slice(b"NXLDABRT");
            q[8..24].copy_from_slice(&nonce);
            let _ = rt::send_for(rt::config(5), 1, &q, 250);
        }
    }

    fn inspect(&mut self, id: [u8; 32]) -> rt::Result<[u8; 16]> {
        self.inspected_binding(id).map(|binding| binding.subject)
    }

    // L'identité vérifiée et la tête présentée à P9 proviennent de la même lecture.
    fn inspected_binding(&mut self, id: [u8; 32]) -> rt::Result<Binding> {
        if self.live.is_none_or(|(active, _)| active != id) {
            self.checked = Some((now()?, false));
            return Err(rt::DENIED);
        }
        let reference = self
            .live
            .filter(|(active, _)| active == &id)
            .ok_or(rt::DENIED)?
            .1;
        let current = self.current(reference)?;
        let tick = now()?;
        let inspected = self.sessions.borrow_mut().inspect(id, self.route, Some(current), tick);
        self.checked = Some((tick, inspected.is_ok()));
        if inspected.is_err() {
            self.close(id)?;
            return Err(rt::DENIED);
        }
        Ok(current)
    }
    fn forward(&mut self, msg: &[u8; 128], reply: &mut [u8; 128]) -> rt::Result<()> {
        let mut q = [0; 128];
        match &msg[..8] {
            b"NXPKDATA" => {
                // Les fragments portent un ID de mutation, aucun ID de session.
                // Seule la session courante peut continuer son transfert.
                self.maintain()?;
                self.live.ok_or(rt::DENIED)?;
                q.copy_from_slice(msg);
            }
            b"NXPKBEG1" | b"NXPKEND1" | b"NXPKVIEW" | b"NXPKHIST" => {
                let sid: [u8; 32] = msg[8..40].try_into().unwrap();
                let current = self.inspected_binding(sid)?;
                let subject = current.subject;
                q[..8].copy_from_slice(&msg[..8]);
                q[8..24].copy_from_slice(&subject);
                q[24..56].copy_from_slice(&sid);
                q[56..88].copy_from_slice(&current.head);
                if &msg[..8] == b"NXPKBEG1" {
                    let request: [u8; 16] = random()?[..16].try_into().unwrap();
                    q[88..104].copy_from_slice(&request);
                    q[104..108].copy_from_slice(&msg[40..44]);
                    reply[16..32].copy_from_slice(&request);
                } else if &msg[..8] == b"NXPKVIEW" {
                    q[88..128].copy_from_slice(&msg[40..80]);
                } else if &msg[..8] == b"NXPKHIST" {
                    q[88..104].copy_from_slice(&msg[40..56]);
                }
            }
            _ => return Err(rt::BAD_ARGUMENT),
        }
        self.store_seq = self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
        let ack = rpc(rt::config(5), rt::config(6), self.store_seq, &q).map_err(|e| {
            if &msg[..8] == b"NXPKEND1" {
                files::UNCERTAIN
            } else {
                e
            }
        })?;
        let status = number(&ack);
        if status != rt::OK {
            return Err(status);
        }
        if &msg[..8] == b"NXPKVIEW" {
            reply[8..56].copy_from_slice(&ack[8..56]);
        } else {
            reply[8..16].copy_from_slice(&ack[8..16]);
        }
        Ok(())
    }

    fn maintain(&mut self) -> rt::Result<()> {
        if let Some(id) = self.retiring {
            self.close(id)?;
        }
        if let Some((id, _)) = self.live {
            if now()? >= self.relay_deadline {
                self.close(id)?;
            }
        }
        Ok(())
    }

    fn close(&mut self, id: [u8; 32]) -> rt::Result<()> {
        if self.last_closed == Some(id) {
            return Ok(());
        }
        if self.retiring != Some(id) {
            if self.live.map(|(active, _)| active) != Some(id) {
                return Err(rt::DENIED);
            }
            // inspect peut avoir déjà purgé la table volatile. Cette route privée
            // n'a qu'un seul bail. La retirer est idempotent, même après expiration.
            self.live = None;
            self.retiring = Some(id);
            self.sessions.borrow_mut().disconnect(self.route);
        }
        if core::mem::take(&mut self.race_close) {
            let before = now()?;
            let left = self.relay_deadline.checked_sub(before).ok_or(rt::TIMED_OUT)?;
            if left > 15_000 { return Err(rt::BAD_ARGUMENT); }
            // La route est déjà en retrait. Laisser l'expiration réelle du noyau
            // retirer les feuilles pendant que cette fermeture est en vol.
            if rt::receive_for(self.port(18), left / 4 + 2).err() != Some(rt::TIMED_OUT)
                || now()? < self.relay_deadline { return Err(rt::REFUSED); }
            marker(b"NXBAIL expiration pendant fermeture");
        }
        self.admin_close_step=1;
        if self.relay_bound {
            match self.relay_control(b"NXRSTOP1", id, 0) {
                Ok(()) => {self.kernel_retired=Some(id);},
                Err(rt::CLOSED | rt::REVOKED) => (),
                Err(e) => return Err(e),
            }
        }
        self.relay_bound = false;
        self.abort_admission();
        // NXRSTOP1 abandonne les admissions et les délégations de cet ID.
        // NXPKDROP abandonne seulement les préparations volatiles. Les reçus
        // durables des mutations restent consultables par identifiant.
        self.store_seq = self.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
        let mut drop = [0; 128];
        drop[..8].copy_from_slice(b"NXPKDROP");
        drop[8..40].copy_from_slice(&id);
        self.admin_close_step=2;
        let result = rpc(rt::config(5), rt::config(6), self.store_seq, &drop)?;
        self.admin_close_step=3;
        if number(&result) != 0 {
            return Err(number(&result));
        }
        self.retiring = None;
        self.last_closed = Some(id);
        self.admin_close_step=4;
        Ok(())
    }
}

pub(super) fn serve() -> rt::Result<()> {
    // Le lanceur publie le mot 15 après les autres mots de la route et du signataire.
    while rt::config(15) == 0 || duplex_word(36) == 0 {
        match rt::receive_for(rt::config(1), 25) {
            Err(rt::TIMED_OUT) => (),
            Ok(m) if m.kind == 1 && m.len == 1 && m.payload[0] == 0 => return Ok(()),
            _ => return Err(rt::CANCELLED),
        }
    }
    let sessions=core::cell::RefCell::new(Sessions::new());
    let mut logins = [Login::from_launcher(0,&sessions), Login::from_launcher(1,&sessions)];
    let mut channels = [administrative::Channels::new(), administrative::Channels::new()];
    if logins.iter().any(|l|l.route.client==[0;32] || l.route.issuer==[0;32])
        || logins[0].route.client == logins[1].route.client {return Err(rt::DENIED);}
    let mut last_tags = [0;2];
    let mut dead = [false;2];
    let (mut store_seq, mut relay_seq) = (0,0);
    loop { for slot in 0..2 {
        let (a,b)=logins.split_at_mut(1);
        let (login,peer)=if slot==0 {(&mut a[0],&mut b[0])} else {(&mut b[0],&mut a[0])};
        let last = &mut last_tags[slot];
        // Les ports vers registre/NovaFS sont partagés, donc leurs séquences
        // sont communes. Les conversations de connexion restent indépendantes.
        login.store_seq=store_seq; login.relay_seq=relay_seq;
        if dead[slot] {
            // Aucun acquittement de retrait n'est inventé. Une fermeture dont
            // l'effecteur ne répond plus reste retiring, tandis qu'Alice continue.
            let _ = login.maintain();
            store_seq=login.store_seq; relay_seq=login.relay_seq;
            match rt::receive_for(rt::config(1),2) {
                Err(rt::TIMED_OUT|rt::WOULD_BLOCK)=>(),
                Ok(m) if m.kind==1 && m.len==1 && m.payload[0]==0=>return Ok(()),
                _=>return Err(rt::CANCELLED),
            }
            continue;
        }
        channels[slot].poll(login,peer);
        let m = match rt::receive_for(login.port(15), 2) {
            Err(rt::DENIED|rt::CLOSED|rt::REVOKED) => {
                dead[slot]=true;
                login.verifier.disconnect(login.route);
                if let Some((id,_))=login.live {let _=login.close(id);}
                store_seq=login.store_seq; relay_seq=login.relay_seq;
                marker(b"NAR2 route auth fermee autres routes preservees");
                continue;
            }
            Err(rt::TIMED_OUT) => {
                // Un échec de nettoyage laisse retiring en place et ferme l'admission.
                let _ = login.maintain();
                store_seq=login.store_seq; relay_seq=login.relay_seq;
                continue;
            }
            r => r?,
        };
        login.checked = None;
        login.auth_trace=AuthTrace::default();
        let mut reply = [0; 128];
        let result: rt::Result<()> = (|| {
            if m.kind != 1 || m.len != 128 || m.tag <= *last {
                return Err(rt::BAD_ARGUMENT);
            }
            *last = m.tag;
            match &m.payload[..8] {
                b"NSHMGRC1" => {
                    if login.slot!=0 || m.payload[40..]!=[0;88]{return Err(rt::DENIED);}
                    let sid=m.payload[8..40].try_into().unwrap();login.inspected_binding(sid)?;
                    let mut q=[0;128];q[..8].copy_from_slice(b"NXMGREC1");
                    login.store_seq=login.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                    let port=administrative::port()?;let a=rpc(port,port,login.store_seq,&q)?;
                    if number(&a)!=0{return Err(number(&a));}reply[8..16].copy_from_slice(&a[8..16]);
                }
                b"NSHMGVF1"|b"NSHMGVH1" => {
                    if login.slot!=0{return Err(rt::DENIED);}
                    let sid=m.payload[8..40].try_into().unwrap();login.inspected_binding(sid)?;
                    let reference=login.live.filter(|(s,_)|s==&sid).ok_or(rt::REVOKED)?.1;
                    let mut ctx=[0;128];ctx[..8].copy_from_slice(b"NXMGCTX1");ctx[8..24].copy_from_slice(&reference);ctx[24..56].copy_from_slice(&sid);ctx[56..88].copy_from_slice(&login.route.client);
                    for i in 0..4 {let v=unsafe {(&*(0x401000 as *const core::sync::atomic::AtomicU64).add(44+i)).load(core::sync::atomic::Ordering::Acquire)};ctx[88+8*i..96+8*i].copy_from_slice(&v.to_le_bytes());}
                    let mut q=m.payload;q[..8].copy_from_slice(if &m.payload[..8]==b"NSHMGVH1"{b"NXMGHLD1"}else{b"NXMGOP01"});
                    for request in [&ctx,&q] {
                        login.store_seq=login.store_seq.checked_add(1).ok_or(rt::LIMIT)?;
                        let port=administrative::port()?;let a=rpc(port,port,login.store_seq,request)?;
                        if number(&a)!=0{return Err(number(&a));}
                        reply[8..16].copy_from_slice(&a[8..16]);
                    }
                }
                b"NSHR2COL" => {
                    channels[slot].collected(login,peer,&m.payload)?;
                }
                b"NSHOPEN1" if m.payload[24..].iter().all(|b| *b == 0) => {
                    let id = login.open(m.payload[8..24].try_into().unwrap())?;
                    reply[8..40].copy_from_slice(&id);
                    reply[40..72].copy_from_slice(&login.route.client);
                }
                b"NSHLIVE1" if m.payload[40..].iter().all(|b| *b == 0) => {
                    let owner = login.inspect(m.payload[8..40].try_into().unwrap())?;
                    reply[8..24].copy_from_slice(&owner);
                    // NSHLIVE après réception du ticket : même route, session
                    // réellement inspectée ; aucune nouvelle authentification.
                    if login.slot==1 && login.r2_offered {
                        login.r2_ready=Some(m.payload[8..40].try_into().unwrap());
                    }
                }
                b"NSHEXBG1" | b"NSHEXARG" | b"NSHEXEND" | b"NSHEXRD1" => {
                    if let Err(e) = login.admission(&m.payload, &mut reply) {
                        login.abort_admission();
                        return Err(e);
                    }
                }
                b"NXBRACE1" => {
                    let sid = m.payload[8..40].try_into().unwrap();
                    login.inspect(sid)?;
                    login.race_close = true;
                    reply[8..16].copy_from_slice(&login.relay_deadline.to_le_bytes());
                    reply[16..24].copy_from_slice(&now()?.to_le_bytes());
                }
                b"NSHRPRE1" => {
                    let sid = m.payload[8..40].try_into().unwrap();
                    login.inspect(sid)?;
                    login.bind_relay(sid)?;
                    let port = login.port(19);
                    // Aucun cinquième canal, par création directe ni via le courtier.
                    if rt::call(rt::IPC_CREATE, 0, 0, 0).status != rt::LIMIT
                        || rt::call(rt::IPC_DUP, port, rt::SEND.into(), 0).status != rt::DENIED
                        || rt::send_for(port, 1, b"NXCREATE", 100) != Err(rt::DENIED)
                    {
                        return Err(rt::REFUSED);
                    }
                    reply[8..16].copy_from_slice(&login.relay_deadline.to_le_bytes());
                }
                b"NSHROFR1" => login.relay_offer(&m.payload, &mut reply)?,
                b"NSHCLOS1" if m.payload[40..].iter().all(|b| *b == 0) => {
                    login.close(m.payload[8..40].try_into().unwrap())?;
                }
                b"NXPKBEG1" | b"NXPKEND1" | b"NXPKDATA" | b"NXPKVIEW" | b"NXPKHIST" => {
                    login.forward(&m.payload, &mut reply)?
                }
                _ => return Err(rt::BAD_ARGUMENT),
            }
            Ok(())
        })();
        // Le quota DEBUG_WRITE reste inchangé. NXPKDATA peut produire des centaines de trames.
        let op = &m.payload[..8];
        if op==b"NSHOPEN1" {login.auth_trace.emit(m.tag,result.err().unwrap_or(0),login.relay_deadline,now().unwrap_or(0));}
        // Admissions, révocations, PID et VFS restent tracés par leurs
        // effecteurs. Les succès de relais redondants ne consomment plus le quota.
        if op!=b"NSHOPEN1" && result.is_err() {
            use core::fmt::Write;
            let mut trace = Trace { bytes: [0; 192], len: 0 };
            let code = result.err().unwrap_or(0);
            let (tick, permitted) = login.checked.unwrap_or((0, false));
            if write!(&mut trace, "NXBAIL op={} tag={} decision={} valide={} echeance={} retour={} fin={}",
                core::str::from_utf8(op).unwrap_or("?"), m.tag, tick, permitted as u8,
                login.relay_deadline, code, now().unwrap_or(0)).is_ok() {
                marker(&trace.bytes[..trace.len]);
            }
        }
        reply[..8].copy_from_slice(&result.err().unwrap_or(0).to_le_bytes());
        match rt::send_for(login.port(16), m.tag, &reply, 5000) {
            // Le retrait est acquis. Un accusé perdu ne remet pas le bail en service
            // et une seconde fermeture du même ID retrouve le résultat sans mutation.
            Err(rt::TIMED_OUT | rt::REVOKED | rt::CLOSED) if &m.payload[..8] == b"NSHCLOS1" && result.is_ok() => (),
            Err(rt::DENIED|rt::CLOSED|rt::REVOKED) => {
                dead[slot]=true;
                login.verifier.disconnect(login.route);
                if let Some((id,_))=login.live {let _=login.close(id);}
                marker(b"NAR2 route reponse fermee autres routes preservees");
            },
            outcome => outcome?,
        }
        store_seq=login.store_seq; relay_seq=login.relay_seq;
    }}
}

fn duplex_word(n:usize)->u64 {
    assert!((11..=20).contains(&n) || (32..=41).contains(&n));
    unsafe { (&*(0x401000 as *const core::sync::atomic::AtomicU64).add(n))
        .load(core::sync::atomic::Ordering::Acquire) }
}
fn duplex_identity(offset:usize)->[u8;32] {
    assert!(offset==11 || offset==32);
    let mut id=[0;32];
    for i in 0..4 {id[i*8..i*8+8].copy_from_slice(&duplex_word(offset+i).to_le_bytes());}
    id
}
