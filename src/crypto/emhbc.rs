use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroize;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

pub fn derive_key(secret: &[u8], salt: &[u8; SALT_LEN], seed: &[u8; 32]) -> [u8; 32] {
    let mut state = [0u8; 32];

    let mut hasher = Hasher::new();
    hasher.update(b"des01-emhbc-v1");
    hasher.update(secret);
    hasher.update(salt);
    hasher.update(seed);
    state.copy_from_slice(hasher.finalize().as_bytes());

    for round in 0u32..1024 {
        let mut h = Hasher::new();
        h.update(&state);
        h.update(&round.to_le_bytes());

        let shift = (state[(round as usize) & 31] & 7) as u32;
        for b in state.iter_mut() {
            *b = b.rotate_left(shift) ^ (round as u8);
        }

        h.update(&state);
        state.copy_from_slice(h.finalize().as_bytes());
    }

    state
}

pub fn encrypt(data: &[u8], secret: &[u8], seed: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_raw = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_raw);

    let mut key = derive_key(secret, &salt, seed);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::from_slice(&nonce_raw);

    let ct = cipher.encrypt(nonce, data).map_err(|_| "encrypt_err")?;
    key.zeroize();

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_raw);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(packet: &[u8], secret: &[u8], seed: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    if packet.len() < SALT_LEN + NONCE_LEN + 16 {
        return Err("bad_packet");
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&packet[..SALT_LEN]);
    let nonce = Nonce::from_slice(&packet[SALT_LEN..SALT_LEN + NONCE_LEN]);
    let ct = &packet[SALT_LEN + NONCE_LEN..];

    let mut key = derive_key(secret, &salt, seed);
    let cipher = ChaCha20Poly1305::new((&key).into());

    let pt = cipher.decrypt(nonce, ct).map_err(|_| "auth_err");
    key.zeroize();
    pt
}