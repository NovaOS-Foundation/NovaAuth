//! Voie privée du registre dans l'export expérimental.
use super::*;
use context::ChildRequest;
use novaos_identity::recuperation_view::seal_digest;

#[path = "exec_child_context.rs"]
mod context;

const QUEUED: &[u8; 8] = b"NXEXFQP1";
const COMPLETED: &[u8; 8] = b"NXEXFCT1";

fn word(frame: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(frame[at..at + 8].try_into().unwrap())
}

fn capture(lane: usize, cfg: &[u64; 16]) -> ChildRequest {
    let mut launch = [0; 16];
    let mut owner = [0; 16];
    for i in 0..2 {
        launch[i * 8..(i + 1) * 8].copy_from_slice(&cfg[14 + i].to_le_bytes());
        owner[i * 8..(i + 1) * 8].copy_from_slice(&cfg[6 + i].to_le_bytes());
    }
    ChildRequest {
        lane: lane as u64,
        child: cfg[0],
        output: cfg[2],
        launch,
        directory: cfg[3],
        file: cfg[4],
        cwd: cfg[5],
        owner,
    }
}

fn capture_now(lane: usize) -> rt::Result<(ChildRequest, [u64; 16])> {
    if lane > 1 { return Err(rt::DENIED); }
    let base = 96 + 16 * lane;
    let pid = exec_files_lab::config(base);
    let mut cfg = core::array::from_fn(|n| exec_files_lab::config(base + n));
    if pid == 0 || cfg[0] != pid || exec_files_lab::config(base) != pid {
        return Err(rt::REVOKED);
    }
    // Une requête déjà reçue conserve son identité pendant le drainage.
    cfg[0] &= !(1u64 << 63);
    Ok((capture(lane, &cfg), cfg))
}

pub(in crate::files) fn enqueue(slot: &mut Exchange, lane: usize, cfg: &[u64; 16], tag: u64, frame: Frame)
    -> rt::Result<()> {
    if slot.context.is_some() || slot.pending.is_some() { return Err(rt::WOULD_BLOCK); }
    let bound = capture(lane, cfg).encode().ok_or(rt::DENIED)?;
    if tag == 0 || frame[0] != w::VERSION || !matches!(frame[1], w::OPEN_AT | w::READ | w::STAT | w::CLOSE) {
        return Err(rt::DENIED);
    }
    slot.context = Some(bound);
    slot.pending = Some((tag, frame));
    Ok(())
}

fn work(slot: &Exchange) -> rt::Result<(ChildRequest, [u64; 16], Frame)> {
    let bound = ChildRequest::decode(slot.context.as_ref().ok_or(rt::WOULD_BLOCK)?).ok_or(rt::DENIED)?;
    let (actual, config) = capture_now(bound.lane as usize)?;
    if actual != bound { return Err(rt::REVOKED); }
    let (tag, frame) = slot.pending.as_ref().ok_or(rt::WOULD_BLOCK)?;
    Ok((bound, config, bound.snapshot(*tag, frame)))
}

fn terminal(slot: &Exchange, digest: &[u8]) -> rt::Result<Frame> {
    let ctx = slot.context.as_ref().ok_or(rt::WOULD_BLOCK)?;
    if &ctx[..8] != COMPLETED || ctx[8..40] != *digest {
        return Err(rt::DENIED);
    }
    let mut result = [0; 128];
    result[8..16].copy_from_slice(b"NXEXFTR1");
    result[16..48].copy_from_slice(digest);
    result[48..80].copy_from_slice(&identity(468));
    result[80..112].copy_from_slice(&ctx[40..72]);
    result[112..120].copy_from_slice(&ctx[72..80]);
    Ok(result)
}

pub(in crate::files) fn control(s: &mut Session<'_, '_>, q: &Frame) -> rt::Result<Frame> {
    match &q[..8] {
        b"NXEXFN01" => {
            if q[8..] != [0; 120] { return Err(rt::DENIED); }
            return work(&s.membership_io).map(|(_, _, snapshot)| snapshot);
        }
        b"NXEXFRS1" | b"NXEXFREL" => {
            if q[8..40] == [0; 32] || q[40..] != [0; 88] { return Err(rt::DENIED); }
            if &q[..8] == b"NXEXFRS1" { return terminal(&s.membership_io, &q[8..40]); }
            if s.membership_io.context.is_none() && s.membership_io.pending.is_none() {
                return Ok([0; 128]);
            }
            terminal(&s.membership_io, &q[8..40])?;
            let ctx = s.membership_io.context.as_ref().unwrap();
            let lane = word(ctx, 96) as usize;
            let same_capture = capture_now(lane).is_ok_and(|(seen, _)| {
                seen.child == word(ctx, 80) && seen.output == word(ctx, 88)
                    && seen.launch == ctx[104..120]
            });
            let (tag, data) = s.membership_io.pending.as_ref().ok_or(rt::REFUSED)?;
            if same_capture {
                match rt::send_frame(word(ctx, 88), *tag, data, 0, false) {
                    Ok(()) | Err(rt::CLOSED | rt::REVOKED) => (),
                    Err(_) => return Err(w::UNCERTAIN),
                }
            }
            s.membership_io.context = None;
            s.membership_io.pending = None;
            return Ok([0; 128]);
        }
        b"NXEXFG01" | b"NXEXFD01" => (),
        _ => return Err(rt::DENIED),
    }
    let (bound, config, observed) = work(&s.membership_io)?;
    let allowed = &q[..8] == b"NXEXFG01";
    if q[8..40] != seal_digest(&observed) || q[64..] != [0; 64]
        || (allowed && (q[40..56] == [0; 16] || !(1..1 << 63).contains(&word(q, 56))))
        || (!allowed && q[40..64] != [0; 24])
    {
        return Err(rt::DENIED);
    }
    let (tag, input) = s.membership_io.pending.take().ok_or(rt::WOULD_BLOCK)?;
    let mut result = w::frame(input[1], 1, 0);
    // Le registre a contrôlé la provenance sur la tête fraîche et a obtenu
    // le reçu de cette admission. L'effecteur recontrôle l'objet et le canal.
    let status = if allowed {
        s.exec_file_effect(bound.lane as usize, &config, &input, &mut result).err().unwrap_or(0)
    } else {
        rt::REVOKED
    };
    result[3] = status as u8;
    let mut ctx = [0; 120];
    ctx[..8].copy_from_slice(COMPLETED);
    ctx[8..40].copy_from_slice(&seal_digest(q));
    ctx[40..72].copy_from_slice(&seal_digest(&result));
    ctx[72..80].copy_from_slice(&status.to_le_bytes());
    ctx[80..88].copy_from_slice(&bound.child.to_le_bytes());
    ctx[88..96].copy_from_slice(&bound.output.to_le_bytes());
    ctx[96..104].copy_from_slice(&bound.lane.to_le_bytes());
    ctx[104..120].copy_from_slice(&bound.launch);
    s.membership_io.context = Some(ctx);
    s.membership_io.pending = Some((tag, result));
    terminal(&s.membership_io, &seal_digest(q))
}
