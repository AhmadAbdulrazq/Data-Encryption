use std::thread;
use std::time::Duration;

use blake3::Hasher;

pub struct NebulaGuard {
    attempts: u32,
    base_delay_ms: u64,
}

impl NebulaGuard {
    pub fn new(base_delay_ms: u64) -> Self {
        Self {
            attempts: 0,
            base_delay_ms,
        }
    }

    pub fn engage(&mut self, bad_secret: &[u8]) -> Vec<u8> {
        self.attempts = self.attempts.saturating_add(1);
        let shift = self.attempts.min(10);
        let wait_ms = self.base_delay_ms.saturating_mul(1u64 << shift);
        thread::sleep(Duration::from_millis(wait_ms.min(5000)));

        let mut h = Hasher::new();
        h.update(b"des01-nebula-decoy");
        h.update(bad_secret);
        h.update(&self.attempts.to_le_bytes());

        let mut xof = h.finalize_xof();
        let mut decoy = vec![0u8; 64];
        xof.fill(&mut decoy);
        decoy
    }

    pub fn attempt_count(&self) -> u32 {
        self.attempts
    }
}