use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const MAGIC_VAULT: &[u8; 4] = b"ZO01";
const MAGIC_SIGNED: &[u8; 4] = b"ZOS1";
const MAGIC_PAYMENT: &[u8; 4] = b"ZOP1";
const MAGIC_PEER: &[u8; 4] = b"ZOB1";
const VAULT_VERSION: u8 = 1;
const PEER_VERSION: u8 = 1;
const CHUNK_LEN: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub struct ProofReceipt {
    pub valid: bool,
    pub signer_addr: String,
    pub payload_sha256: String,
    pub original_name: String,
}

fn derive_key(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut state = Sha256::new();
    state.update(b"ZEROONE_KDF_V1:");
    state.update(salt);
    state.update(passphrase.as_bytes());
    let mut acc = state.finalize();

    for i in 0..4096u32 {
        let mut round = Sha256::new();
        round.update(&acc);
        round.update(salt);
        round.update(&i.to_le_bytes());
        acc = round.finalize();
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&acc);
    key
}

pub fn lock_file_with_pass(input_path: &Path, passphrase: &str) -> Result<String, &'static str> {
    if passphrase.trim().len() < 4 {
        return Err("KEY_TOO_SHORT");
    }

    let fname = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("payload.bin")
        .as_bytes();
    if fname.len() > 255 {
        return Err("FILENAME_TOO_LONG");
    }

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let out_path = format!("{}.zo", input_path.display());
    let mut input = BufReader::new(File::open(input_path).map_err(|_| "FILE_READ_ERR")?);
    let mut output = BufWriter::new(File::create(&out_path).map_err(|_| "WRITE_ERR")?);
    let mut header = Vec::with_capacity(4 + 1 + 16 + 24 + 1 + fname.len());
    header.extend_from_slice(MAGIC_VAULT);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    header.push(fname.len() as u8);
    header.extend_from_slice(fname);
    output.write_all(&header).map_err(|_| "WRITE_ERR")?;

    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut chunk = vec![0u8; CHUNK_LEN];
    let mut chunk_index = 0u64;
    loop {
        let n = input.read(&mut chunk).map_err(|_| "FILE_READ_ERR")?;
        if n == 0 {
            break;
        }
        let mut nonce = nonce_bytes;
        let idx = chunk_index.to_le_bytes();
        for i in 0..8 {
            nonce[16 + i] ^= idx[i];
        }
        let mut aad = header.clone();
        aad.extend_from_slice(&chunk_index.to_le_bytes());
        aad.extend_from_slice(&(n as u64).to_le_bytes());
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &chunk[..n], aad: &aad })
            .map_err(|_| "ENCRYPT_ERR")?;
        output.write_all(&(n as u32).to_le_bytes()).map_err(|_| "WRITE_ERR")?;
        output.write_all(&ciphertext).map_err(|_| "WRITE_ERR")?;
        chunk_index = chunk_index.wrapping_add(1);
    }
    output.flush().map_err(|_| "WRITE_ERR")?;
    key.zeroize();
    Ok(out_path)
}

pub fn unlock_file_with_pass(zo_path: &Path, passphrase: &str) -> Result<String, &'static str> {
    let mut input = BufReader::new(File::open(zo_path).map_err(|_| "FILE_READ_ERR")?);
    let mut fixed = [0u8; 4 + 1 + 16 + 24];
    input.read_exact(&mut fixed).map_err(|_| "NOT_A_ZO_VAULT_FILE")?;
    if &fixed[0..4] != MAGIC_VAULT || fixed[4] != VAULT_VERSION {
        return Err("NOT_A_ZO_VAULT_FILE");
    }

    let mut name_len_bytes = [0u8; 1];
    input.read_exact(&mut name_len_bytes).map_err(|_| "CORRUPT_HEADER")?;
    let name_len = name_len_bytes[0] as usize;
    let mut name = vec![0u8; name_len];
    input.read_exact(&mut name).map_err(|_| "CORRUPT_HEADER")?;
    let mut header = Vec::with_capacity(fixed.len() + 1 + name_len);
    header.extend_from_slice(&fixed);
    header.push(name_len_bytes[0]);
    header.extend_from_slice(&name);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&fixed[5..21]);
    let nonce_bytes = &fixed[21..45];

    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let orig_name = String::from_utf8_lossy(&name).to_string();
    let parent = zo_path.parent().unwrap_or_else(|| Path::new("."));
    let out_path = parent.join(format!("unlocked_{}", orig_name));
    let mut output = BufWriter::new(File::create(&out_path).map_err(|_| "WRITE_ERR")?);
    let mut chunk_index = 0u64;
    loop {
        let mut len_bytes = [0u8; 4];
        match input.read_exact(&mut len_bytes) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => return Err("CORRUPT_CHUNK"),
        }
        let n = u32::from_le_bytes(len_bytes) as usize;
        if n == 0 || n > CHUNK_LEN {
            return Err("CORRUPT_CHUNK");
        }
        let mut ciphertext = vec![0u8; n + 16];
        input.read_exact(&mut ciphertext).map_err(|_| "CORRUPT_CHUNK")?;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(nonce_bytes);
        let idx = chunk_index.to_le_bytes();
        for i in 0..8 {
            nonce[16 + i] ^= idx[i];
        }
        let mut aad = header.clone();
        aad.extend_from_slice(&chunk_index.to_le_bytes());
        aad.extend_from_slice(&(n as u64).to_le_bytes());
        let decrypted = cipher
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ciphertext, aad: &aad })
            .map_err(|_| "WRONG_KEY_OR_CORRUPT")?;
        output.write_all(&decrypted).map_err(|_| "WRITE_ERR")?;
        chunk_index = chunk_index.wrapping_add(1);
    }
    output.flush().map_err(|_| "WRITE_ERR")?;
    key.zeroize();

    Ok(out_path.display().to_string())
}

pub fn read_payment_requirement(zo_path: &Path) -> Result<(String, u64), &'static str> {
    let mut input = BufReader::new(File::open(zo_path).map_err(|_| "FILE_READ_ERR")?);
    let mut fixed = [0u8; 4 + 1 + 16 + 24];
    input.read_exact(&mut fixed).map_err(|_| "NOT_A_PAYMENT_ZO")?;
    if &fixed[0..4] != MAGIC_PAYMENT || fixed[4] != VAULT_VERSION {
        return Err("NOT_A_PAYMENT_ZO");
    }
    let mut name_len = [0u8; 1];
    input.read_exact(&mut name_len).map_err(|_| "CORRUPT_HEADER")?;
    let mut name = vec![0u8; name_len[0] as usize];
    input.read_exact(&mut name).map_err(|_| "CORRUPT_HEADER")?;
    let mut addr_len = [0u8; 1];
    input.read_exact(&mut addr_len).map_err(|_| "CORRUPT_HEADER")?;
    let mut addr = vec![0u8; addr_len[0] as usize];
    input.read_exact(&mut addr).map_err(|_| "CORRUPT_HEADER")?;
    let mut amount = [0u8; 8];
    input.read_exact(&mut amount).map_err(|_| "CORRUPT_HEADER")?;
    Ok((String::from_utf8(addr).map_err(|_| "CORRUPT_HEADER")?, u64::from_le_bytes(amount)))
}

pub fn lock_file_with_pass_payment(
    input_path: &Path,
    passphrase: &str,
    pay_addr: &str,
    amount_bits: u64,
) -> Result<String, &'static str> {
    if passphrase.trim().len() < 4 || !pay_addr.starts_with("enc1") || pay_addr.len() > 255 {
        return Err("INVALID_PAYMENT_REQUIREMENT");
    }
    let fname = input_path.file_name().and_then(|n| n.to_str()).unwrap_or("payload.bin").as_bytes();
    if fname.len() > 255 {
        return Err("FILENAME_TOO_LONG");
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC_PAYMENT);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    header.push(fname.len() as u8);
    header.extend_from_slice(fname);
    header.push(pay_addr.len() as u8);
    header.extend_from_slice(pay_addr.as_bytes());
    header.extend_from_slice(&amount_bits.to_le_bytes());
    let out_path = format!("{}.zo", input_path.display());
    let mut input = BufReader::new(File::open(input_path).map_err(|_| "FILE_READ_ERR")?);
    let mut output = BufWriter::new(File::create(&out_path).map_err(|_| "WRITE_ERR")?);
    output.write_all(&header).map_err(|_| "WRITE_ERR")?;
    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut chunk = vec![0u8; CHUNK_LEN];
    let mut chunk_index = 0u64;
    loop {
        let n = input.read(&mut chunk).map_err(|_| "FILE_READ_ERR")?;
        if n == 0 {
            break;
        }
        let mut nonce = nonce_bytes;
        let idx = chunk_index.to_le_bytes();
        for i in 0..8 {
            nonce[16 + i] ^= idx[i];
        }
        let mut aad = header.clone();
        aad.extend_from_slice(&chunk_index.to_le_bytes());
        aad.extend_from_slice(&(n as u64).to_le_bytes());
        let ciphertext = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &chunk[..n], aad: &aad }).map_err(|_| "ENCRYPT_ERR")?;
        output.write_all(&(n as u32).to_le_bytes()).map_err(|_| "WRITE_ERR")?;
        output.write_all(&ciphertext).map_err(|_| "WRITE_ERR")?;
        chunk_index = chunk_index.wrapping_add(1);
    }
    output.flush().map_err(|_| "WRITE_ERR")?;
    key.zeroize();
    Ok(out_path)
}

pub fn unlock_file_with_payment(
    zo_path: &Path,
    passphrase: &str,
    local_balance_bits: u64,
) -> Result<String, &'static str> {
    let mut input = BufReader::new(File::open(zo_path).map_err(|_| "FILE_READ_ERR")?);
    let mut fixed = [0u8; 4 + 1 + 16 + 24];
    input.read_exact(&mut fixed).map_err(|_| "NOT_A_PAYMENT_ZO")?;
    if &fixed[0..4] != MAGIC_PAYMENT || fixed[4] != VAULT_VERSION {
        return Err("NOT_A_PAYMENT_ZO");
    }
    let mut name_len = [0u8; 1];
    input.read_exact(&mut name_len).map_err(|_| "CORRUPT_HEADER")?;
    let mut name = vec![0u8; name_len[0] as usize];
    input.read_exact(&mut name).map_err(|_| "CORRUPT_HEADER")?;
    let mut addr_len = [0u8; 1];
    input.read_exact(&mut addr_len).map_err(|_| "CORRUPT_HEADER")?;
    let mut addr = vec![0u8; addr_len[0] as usize];
    input.read_exact(&mut addr).map_err(|_| "CORRUPT_HEADER")?;
    let mut amount = [0u8; 8];
    input.read_exact(&mut amount).map_err(|_| "CORRUPT_HEADER")?;
    let amount_bits = u64::from_le_bytes(amount);
    if local_balance_bits < amount_bits {
        return Err("PAYMENT_REQUIREMENT_NOT_MET");
    }
    let mut header = Vec::new();
    header.extend_from_slice(&fixed);
    header.push(name_len[0]);
    header.extend_from_slice(&name);
    header.push(addr_len[0]);
    header.extend_from_slice(&addr);
    header.extend_from_slice(&amount);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&fixed[5..21]);
    let nonce_bytes = &fixed[21..45];
    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let orig_name = String::from_utf8_lossy(&name).to_string();
    let parent = zo_path.parent().unwrap_or_else(|| Path::new("."));
    let out_path = parent.join(format!("unlocked_{}", orig_name));
    let mut output = BufWriter::new(File::create(&out_path).map_err(|_| "WRITE_ERR")?);
    let mut chunk_index = 0u64;
    loop {
        let mut len_bytes = [0u8; 4];
        match input.read_exact(&mut len_bytes) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => return Err("CORRUPT_CHUNK"),
        }
        let n = u32::from_le_bytes(len_bytes) as usize;
        if n == 0 || n > CHUNK_LEN {
            return Err("CORRUPT_CHUNK");
        }
        let mut ciphertext = vec![0u8; n + 16];
        input.read_exact(&mut ciphertext).map_err(|_| "CORRUPT_CHUNK")?;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(nonce_bytes);
        let idx = chunk_index.to_le_bytes();
        for i in 0..8 {
            nonce[16 + i] ^= idx[i];
        }
        let mut aad = header.clone();
        aad.extend_from_slice(&chunk_index.to_le_bytes());
        aad.extend_from_slice(&(n as u64).to_le_bytes());
        let decrypted = cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: &ciphertext, aad: &aad }).map_err(|_| "WRONG_KEY_OR_CORRUPT")?;
        output.write_all(&decrypted).map_err(|_| "WRITE_ERR")?;
        chunk_index = chunk_index.wrapping_add(1);
    }
    output.flush().map_err(|_| "WRITE_ERR")?;
    key.zeroize();
    Ok(out_path.display().to_string())
}

pub fn seal_for_peer(plaintext: &[u8], peer_x25519_pub: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_sk = StaticSecret::from(eph_bytes);
    let eph_pk = PublicKey::from(&eph_sk);
    eph_bytes.zeroize();

    let peer_pk = PublicKey::from(*peer_x25519_pub);
    let shared = eph_sk.diffie_hellman(&peer_pk);

    let mut kdf = Sha256::new();
    kdf.update(b"ZEROONE_HYBRID_ENVELOPE_V1:");
    kdf.update(shared.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&kdf.finalize());

    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let mut header = Vec::with_capacity(4 + 1 + 32 + 24);
    header.extend_from_slice(MAGIC_PEER);
    header.push(PEER_VERSION);
    header.extend_from_slice(eph_pk.as_bytes());
    header.extend_from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, Payload { msg: plaintext, aad: &header }).map_err(|_| {
        key.zeroize();
        "SEAL_ERR"
    })?;
    key.zeroize();

    let mut out = Vec::with_capacity(header.len() + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_for_peer(
    envelope: &[u8],
    recipient_secret: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    if envelope.len() < 4 + 1 + 32 + 24 + 16
        || &envelope[0..4] != MAGIC_PEER
        || envelope[4] != PEER_VERSION
    {
        return Err("NOT_A_PEER_ENVELOPE");
    }
    let mut eph_arr = [0u8; 32];
    eph_arr.copy_from_slice(&envelope[5..37]);
    let eph_pk = PublicKey::from(eph_arr);
    let secret = StaticSecret::from(*recipient_secret);
    let shared = secret.diffie_hellman(&eph_pk);
    let mut kdf = Sha256::new();
    kdf.update(b"ZEROONE_HYBRID_ENVELOPE_V1:");
    kdf.update(shared.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&kdf.finalize());
    let cipher = XChaCha20Poly1305::new((&key).into());
    let nonce = XNonce::from_slice(&envelope[37..61]);
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: &envelope[61..], aad: &envelope[..61] })
        .map_err(|_| "WRONG_RECIPIENT_OR_CORRUPT")?;
    key.zeroize();
    Ok(plaintext)
}

pub fn generate_recipient_keypair() -> ([u8; 32], [u8; 32]) {
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret).to_bytes();
    secret_bytes.zeroize();
    (secret.to_bytes(), public)
}

pub fn lock_text_with_pass(text: &str, passphrase: &str) -> Result<Vec<u8>, &'static str> {
    if passphrase.trim().len() < 4 {
        return Err("KEY_TOO_SHORT");
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut header = Vec::with_capacity(4 + 1 + 16 + 24);
    header.extend_from_slice(MAGIC_VAULT);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: text.as_bytes(), aad: &header })
        .map_err(|_| "ENCRYPT_ERR")?;
    key.zeroize();
    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unlock_text_with_pass(container: &[u8], passphrase: &str) -> Result<String, &'static str> {
    if container.len() < 45 || &container[0..4] != MAGIC_VAULT || container[4] != VAULT_VERSION {
        return Err("NOT_A_ZO_TEXT");
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&container[5..21]);
    let mut key = derive_key(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&container[21..45]),
            Payload { msg: &container[45..], aad: &container[..45] },
        )
        .map_err(|_| "WRONG_KEY_OR_CORRUPT")?;
    key.zeroize();
    String::from_utf8(plaintext).map_err(|_| "NOT_UTF8_TEXT")
}

pub fn sign_proof_file(input_path: &Path, wallet_secret: &[u8; 32]) -> Result<String, &'static str> {
    let raw = fs::read(input_path).map_err(|_| "FILE_READ_ERR")?;
    let fname = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.bin")
        .as_bytes();
    if fname.len() > 255 {
        return Err("FILENAME_TOO_LONG");
    }

    let sk = SigningKey::from_bytes(wallet_secret);
    let vk: VerifyingKey = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let mut h = Sha256::new();
    h.update(b"ZO_PROOF_V1:");
    h.update(fname);
    h.update(&raw);
    let digest = h.finalize();
    let sig: Signature = sk.sign(&digest);

    let mut out = Vec::with_capacity(4 + 32 + 64 + 1 + fname.len() + raw.len());
    out.extend_from_slice(MAGIC_SIGNED);
    out.extend_from_slice(&pk_bytes);
    out.extend_from_slice(&sig.to_bytes());
    out.push(fname.len() as u8);
    out.extend_from_slice(fname);
    out.extend_from_slice(&raw);

    let out_path = format!("{}.proof.zo", input_path.display());
    fs::write(&out_path, &out).map_err(|_| "WRITE_ERR")?;
    Ok(out_path)
}

pub fn verify_proof_file(zo_proof_path: &Path) -> Result<ProofReceipt, &'static str> {
    let blob = fs::read(zo_proof_path).map_err(|_| "FILE_READ_ERR")?;
    if blob.len() < 101 || &blob[0..4] != MAGIC_SIGNED {
        return Err("NOT_A_PROOF_ZO");
    }

    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&blob[4..36]);
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "INVALID_PUBKEY")?;

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&blob[36..100]);
    let sig = Signature::from_bytes(&sig_arr);

    let name_len = blob[100] as usize;
    if blob.len() < 101 + name_len {
        return Err("CORRUPT_HEADER");
    }

    let fname_bytes = &blob[101..101 + name_len];
    let payload = &blob[101 + name_len..];

    let mut h = Sha256::new();
    h.update(b"ZO_PROOF_V1:");
    h.update(fname_bytes);
    h.update(payload);
    let digest = h.finalize();

    let valid = vk.verify(&digest, &sig).is_ok();

    let mut addr_h = Sha256::new();
    addr_h.update(&pk_arr);
    let addr_hex = hex::encode(addr_h.finalize());
    let signer_addr = format!("enc1{}", &addr_hex[..38]);

    let mut file_h = Sha256::new();
    file_h.update(payload);

    Ok(ProofReceipt {
        valid,
        signer_addr,
        payload_sha256: hex::encode(file_h.finalize()),
        original_name: String::from_utf8_lossy(fname_bytes).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("de_zeroone_{}_{}_{}", std::process::id(), stamp, name))
    }

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    #[test]
    fn exact_sha256_round_trip() {
        let input = temp_path("input.bin");
        let original = vec![0x00, 0xff, 0x42, 0x19, 0x7a, 0x55, 0x10, 0x88];
        fs::write(&input, &original).unwrap();
        let zo = lock_file_with_pass(&input, "correct horse battery staple").unwrap();
        let unlocked = unlock_file_with_pass(Path::new(&zo), "correct horse battery staple").unwrap();
        let result = fs::read(unlocked).unwrap();
        assert_eq!(sha256_bytes(&result), sha256_bytes(&original));
        assert_eq!(result, original);
        let _ = fs::remove_file(input);
        let _ = fs::remove_file(zo);
    }

    #[test]
    fn wrong_key_and_tamper_fail() {
        let input = temp_path("tamper.bin");
        fs::write(&input, b"authenticated payload").unwrap();
        let zo = lock_file_with_pass(&input, "right-key").unwrap();
        assert!(unlock_file_with_pass(Path::new(&zo), "wrong-key").is_err());
        let mut blob = fs::read(&zo).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        fs::write(&zo, blob).unwrap();
        assert!(unlock_file_with_pass(Path::new(&zo), "right-key").is_err());
        let _ = fs::remove_file(input);
        let _ = fs::remove_file(zo);
    }

    #[test]
    fn recipient_key_mismatch_fails() {
        let (secret_a, pub_a) = generate_recipient_keypair();
        let (secret_b, _) = generate_recipient_keypair();
        let envelope = seal_for_peer(b"recipient payload", &pub_a).unwrap();
        assert_eq!(open_for_peer(&envelope, &secret_a).unwrap(), b"recipient payload");
        assert!(open_for_peer(&envelope, &secret_b).is_err());
    }

    #[test]
    fn recipient_header_and_aad_tamper_fail() {
        let (secret, pubkey) = generate_recipient_keypair();
        let envelope = seal_for_peer(b"header-bound payload", &pubkey).unwrap();
        let mut bad_version = envelope.clone();
        bad_version[4] = 2;
        assert!(open_for_peer(&bad_version, &secret).is_err());
        let mut bad_nonce = envelope;
        bad_nonce[37] ^= 1;
        assert!(open_for_peer(&bad_nonce, &secret).is_err());
    }
}