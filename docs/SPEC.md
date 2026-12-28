# DES-01 Notes

## File format (vault.zo)

All integers are little-endian.

- 0..4: magic bytes ZO01
- 4..5: version byte (0x01)
- 5..21: 16-byte random salt
- 21..33: 12-byte nonce
- 33..: ChaCha20-Poly1305 ciphertext + 16-byte tag

## Key derivation

1. Hash "des01-emhbc-v1", user secret, salt, and the 32-byte PoHE seed with BLAKE3.
2. Run 1024 rounds of state-dependent bit rotation (rotate_left), XOR with round index, and BLAKE3 re-hashing.
3. Zeroize the key buffer right after encrypt/decrypt.

## PoHE seed

Captures Instant::elapsed().as_nanos() across interactive prompts, mixes with keystroke bytes and OsRng, then hashes via BLAKE3. proof_hash is a separate BLAKE3 digest of the seed and sample count for ZeroOneRegistry.sol.
