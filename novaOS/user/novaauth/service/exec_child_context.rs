//! Une requête en attente n'autorise aucune ouverture ou lecture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChildRequest {
    pub lane: u64,
    pub child: u64,
    pub output: u64,
    pub launch: [u8; 16],
    pub directory: u64,
    pub file: u64,
    pub cwd: u64,
    pub owner: [u8; 16],
}

impl ChildRequest {
    pub fn encode(self) -> Option<[u8; 120]> {
        if self.lane > 1
            || self.child == 0
            || self.output == 0
            || self.launch == [0; 16]
            || self.owner == [0; 16]
            || !(1..1 << 63).contains(&self.file)
            || !(1..1 << 63).contains(&self.directory)
            || self.file == self.directory
            || self.cwd != self.directory
        {
            return None;
        }
        let mut frame = [0; 120];
        frame[..8].copy_from_slice(b"NXEXFQP1");
        for (at, value) in [(8, self.lane), (16, self.child), (24, self.output),
            (48, self.directory), (56, self.file), (64, self.cwd)] {
            frame[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        frame[32..48].copy_from_slice(&self.launch);
        frame[72..88].copy_from_slice(&self.owner);
        Some(frame)
    }

    pub fn decode(frame: &[u8; 120]) -> Option<Self> {
        let value = |at| u64::from_le_bytes(frame[at..at + 8].try_into().unwrap());
        let context = Self {
            lane: value(8),
            child: value(16),
            output: value(24),
            launch: frame[32..48].try_into().unwrap(),
            directory: value(48),
            file: value(56),
            cwd: value(64),
            owner: frame[72..88].try_into().unwrap(),
        };
        (context.encode()? == *frame).then_some(context)
    }

    pub fn snapshot(self, tag: u64, request: &[u8; 128]) -> [u8; 128] {
        let mut frame = [0; 128];
        frame[8..16].copy_from_slice(b"NXEXFSQ1");
        frame[16..32].copy_from_slice(&self.launch);
        let mut binding = [0; 248];
        binding[..120].copy_from_slice(&self.encode().expect("capture déjà validée"));
        binding[120..].copy_from_slice(request);
        frame[32..64].copy_from_slice(&novaos_identity::recuperation_view::seal_digest(&binding));
        for (at, value) in [(64, self.child), (72, tag), (80, self.directory),
            (88, self.file), (96, self.cwd)] {
            frame[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        frame[104..120].copy_from_slice(&self.owner);
        frame[120] = request[1];
        frame
    }
}

pub(super) const QUEUE_BYTES: usize = 272;

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> ChildRequest {
        ChildRequest { lane: 0, child: 9, output: 12, launch: [1; 16],
            directory: 7, file: 8, cwd: 7, owner: [2; 16] }
    }

    #[test]
    fn capture_round_trip_and_snapshot_bind_the_full_request() {
        let context = context();
        let saved = context.encode().unwrap();
        assert_eq!(ChildRequest::decode(&saved), Some(context));
        let mut request = [0; 128];
        request[1] = 4;
        request[127] = 0x81;
        let first = context.snapshot(1, &request);
        assert_ne!(first, context.snapshot(2, &request));
        request[127] ^= 1;
        assert_ne!(first, context.snapshot(1, &request));
        let other = ChildRequest { output: 13, ..context };
        assert_ne!(saved, other.encode().unwrap());
        assert_ne!(context.snapshot(1, &request), other.snapshot(1, &request));
    }

    #[test]
    fn malformed_or_unidentifiable_capture_is_never_accepted() {
        let context = context();
        for bad in [ChildRequest { lane: 2, ..context }, ChildRequest { child: 0, ..context },
            ChildRequest { launch: [0; 16], ..context }, ChildRequest { file: 7, ..context },
            ChildRequest { cwd: 6, ..context }, ChildRequest { owner: [0; 16], ..context }] {
            assert!(bad.encode().is_none());
        }
        let mut bad = context.encode().unwrap();
        bad[119] = 1;
        assert!(ChildRequest::decode(&bad).is_none());
    }
}
