use std::fs;
use std::path::Path;

use crate::crypto::emhbc::{decrypt, encrypt};

const MAGIC: &[u8; 4] = b"ZO01";
const VERSION: u8 = 1;

pub fn write_vault(
    path: impl AsRef<Path>,
    payload: &[u8],
    secret: &[u8],
    seed: &[u8; 32],
) -> Result<usize, &'static str> {
    let sealed = encrypt(payload, secret, seed)?;

    let mut frame = Vec::with_capacity(5 + sealed.len());
    frame.extend_from_slice(MAGIC);
    frame.push(VERSION);
    frame.extend_from_slice(&sealed);

    fs::write(path, &frame).map_err(|_| "io_write_err")?;
    Ok(frame.len())
}

pub fn read_vault(
    path: impl AsRef<Path>,
    secret: &[u8],
    seed: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let frame = fs::read(path).map_err(|_| "io_read_err")?;
    if frame.len() < 6 || &frame[..4] != MAGIC {
        return Err("invalid_vault_header");
    }
    if frame[4] != VERSION {
        return Err("unsupported_version");
    }

    decrypt(&frame[5..], secret, seed)
}