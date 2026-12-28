mod crypto;
mod nebula;
mod pohe;
mod vault;

use nebula::tarpit::NebulaGuard;
use pohe::entropy::collect_interactive;
use vault::storage::{read_vault, write_vault};

fn main() {
    let secret = b"des01-master-key";
    let payload = b"vault_record_01:human_entropy_bound";

    let bundle = collect_interactive(4).unwrap();
    let bytes = write_vault("vault.zo", payload, secret, &bundle.seed).unwrap();
    let verified = read_vault("vault.zo", secret, &bundle.seed).unwrap();
    assert_eq!(payload.to_vec(), verified);

    let mut guard = NebulaGuard::new(50);
    let decoy = guard.engage(b"unauthorized-probe");

    println!(
        "DES-01 | vault={}B | samples={} | proof={:02x}{:02x}{:02x}{:02x} | nebula={} | decoy={}B",
        bytes,
        bundle.samples,
        bundle.proof_hash[0],
        bundle.proof_hash[1],
        bundle.proof_hash[2],
        bundle.proof_hash[3],
        guard.attempt_count(),
        decoy.len()
    );
}