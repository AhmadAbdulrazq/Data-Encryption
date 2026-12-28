# ZeroOne (DES-01)

Encrypted local vault in Rust using human timing jitter (PoHE), 1024-round BLAKE3 key mixing (EMHBC), and a basic decoy tarpit (Nebula).

## Project layout

- src/crypto/emhbc.rs: key derivation + ChaCha20-Poly1305 encryption
- src/pohe/entropy.rs: collects nanosecond input deltas to seed keys
- src/vault/storage.rs: reads/writes vault.zo binary frames
- src/nebula/tarpit.rs: slows down bad attempts and returns fake bytes
- contracts/ZeroOneRegistry.sol: stores proof hashes on-chain

## Build and run

Needs Rust (cargo).

    cargo run --release

When prompted, enter 4 random inputs to generate the entropy seed and write vault.zo.

## Notes

- Still early (v1.0.0-testnet), file format may change before v1.
- Spec notes are in docs/SPEC.md.