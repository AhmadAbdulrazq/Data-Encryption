use std::io::{self, BufRead};
use std::time::Instant;

use blake3::Hasher;
use rand::{rngs::OsRng, RngCore};

pub struct PoheBundle {
    pub seed: [u8; 32],
    pub proof_hash: [u8; 32],
    pub samples: usize,
}

pub fn capture_from_timings(deltas_ns: &[u64]) -> Result<PoheBundle, &'static str> {
    if deltas_ns.len() < 4 {
        return Err("insufficient_entropy_samples");
    }

    let mut sys_noise = [0u8; 32];
    OsRng.fill_bytes(&mut sys_noise);

    let mut hasher = Hasher::new();
    hasher.update(b"des01-pohe-v1");
    hasher.update(&sys_noise);

    let mut jitter_acc: u64 = 0;
    for (i, &dt) in deltas_ns.iter().enumerate() {
        jitter_acc ^= dt.rotate_left((i as u32) & 63);
        hasher.update(&dt.to_le_bytes());
    }
    hasher.update(&jitter_acc.to_le_bytes());

    let seed: [u8; 32] = *hasher.finalize().as_bytes();

    let mut proof_hasher = Hasher::new();
    proof_hasher.update(b"des01-pohe-proof");
    proof_hasher.update(&seed);
    proof_hasher.update(&(deltas_ns.len() as u64).to_le_bytes());
    let proof_hash: [u8; 32] = *proof_hasher.finalize().as_bytes();

    Ok(PoheBundle {
        seed,
        proof_hash,
        samples: deltas_ns.len(),
    })
}

pub fn collect_interactive(rounds: usize) -> Result<PoheBundle, &'static str> {
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut deltas = Vec::with_capacity(rounds);
    let mut line = String::new();

    for i in 0..rounds {
        print!("pohe_sample [{}/{}] > ", i + 1, rounds);
        io::Write::flush(&mut io::stdout()).map_err(|_| "stdout_err")?;

        let start = Instant::now();
        line.clear();
        handle.read_line(&mut line).map_err(|_| "stdin_err")?;
        let elapsed = start.elapsed().as_nanos() as u64;

        let char_mix = line.bytes().fold(0u64, |acc, b| acc.rotate_left(5) ^ (b as u64));
        deltas.push(elapsed ^ char_mix);
    }

    capture_from_timings(&deltas)
}