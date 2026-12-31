use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroize;

pub const COIN: u64 = 100_000_000;
pub const MAX_SUPPLY: u64 = 21_000_000 * COIN;
pub const BLOCK_REWARD: u64 = 5_000_000_000;
pub const BURN_FEE: u64 = 10_000;
/// Expected solo work at launch is 2^9 hashes (about 300–600 attempts in practice).
pub const TARGET_BITS: usize = 9;

const SEED_WORDS: [&str; 64] = [
    "void", "cipher", "node", "prime", "vault", "zero", "pulse", "iron",
    "matrix", "ghost", "chain", "block", "anchor", "frost", "orbit", "scalar",
    "vector", "flux", "stone", "shadow", "silent", "apex", "delta", "sigma",
    "omega", "core", "steel", "static", "hash", "proof", "drift", "grid",
    "forge", "echo", "north", "south", "quartz", "carbon", "nexus", "blade",
    "shield", "spark", "signal", "byte", "frame", "lattice", "entropy", "keccak",
    "curve", "point", "field", "ring", "prime", "root", "leaf", "branch",
    "depth", "height", "weight", "lock", "key", "seal", "open", "mint",
];

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Tx {
    pub from: String,
    pub pubkey_hex: String,
    pub to: String,
    pub amount_bits: u64,
    pub burn_bits: u64,
    pub nonce: u64,
    pub htlc_hash: Option<String>,
    pub sig_hex: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct BlockHeader {
    pub index: u64,
    pub prev_hash: String,
    pub merkle_root: String,
    pub timestamp: u64,
    pub nonce: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Tx>,
    pub hash: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct DataBounty {
    pub id: String,
    pub buyer_addr: String,
    pub buyer_x25519_hex: String,
    pub category: String,
    pub reward_bits: u64,
    pub htlc_lock: String,
    pub claimed: bool,
}

pub struct Wallet {
    pub secret: [u8; 32],
    pub address: String,
    pub pubkey_hex: String,
    pub mnemonic: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct WalletPersist {
    secret_hex: String,
    address: String,
    pubkey_hex: String,
    mnemonic: Vec<String>,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Wallet {
    pub fn generate() -> Self {
        let mut words = Vec::with_capacity(24);
        for _ in 0..24 {
            let mut index = [0u8; 1];
            rand::thread_rng().fill_bytes(&mut index);
            words.push(SEED_WORDS[(index[0] as usize) % SEED_WORDS.len()].to_string());
        }
        Self::recover_from_words(&words).expect("generated recovery phrase is valid")
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let vk: VerifyingKey = sk.verifying_key();
        let pub_bytes = vk.to_bytes();
        let addr_hash = sha256_bytes(&pub_bytes);
        let address = format!("enc1{}", &hex_encode(&addr_hash)[..38]);

        let mut words = Vec::with_capacity(12);
        for i in 0..12 {
            let idx = (seed[i] as usize) % SEED_WORDS.len();
            words.push(SEED_WORDS[idx].to_string());
        }

        Self {
            secret: seed,
            address,
            pubkey_hex: hex_encode(&pub_bytes),
            mnemonic: words,
        }
    }

    pub fn recover_from_words(words: &[String]) -> Result<Self, &'static str> {
        if words.len() != 12 && words.len() != 24 {
            return Err("SEED_MUST_BE_12_OR_24_WORDS");
        }
        let normalized: Vec<String> = words.iter().map(|word| word.trim().to_ascii_lowercase()).collect();
        if normalized.iter().any(|word| !SEED_WORDS.contains(&word.as_str())) {
            return Err("SEED_UNKNOWN_WORD");
        }
        let mut h = Sha256::new();
        h.update(b"DE_WALLET_RECOVER_V1:");
        for w in &normalized {
            h.update(w.as_bytes());
            h.update(b":");
        }
        let digest = h.finalize();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&digest);
        let mut w = Self::from_seed(seed);
        w.mnemonic = normalized;
        Ok(w)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, &'static str> {
        let bytes = std::fs::read(path).map_err(|_| "WALLET_READ_ERR")?;
        let saved: WalletPersist =
            serde_json::from_slice(&bytes).map_err(|_| "WALLET_PARSE_ERR")?;
        let secret = hex_decode(&saved.secret_hex).map_err(|_| "WALLET_SECRET_ERR")?;
        if secret.len() != 32 {
            return Err("WALLET_SECRET_ERR");
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&secret);
        let mut wallet = Self::from_seed(seed);
        if wallet.address != saved.address || wallet.pubkey_hex != saved.pubkey_hex {
            return Err("WALLET_MISMATCH");
        }
        wallet.mnemonic = saved.mnemonic;
        Ok(wallet)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), &'static str> {
        let saved = WalletPersist {
            secret_hex: hex_encode(&self.secret),
            address: self.address.clone(),
            pubkey_hex: self.pubkey_hex.clone(),
            mnemonic: self.mnemonic.clone(),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|_| "WALLET_SERIALIZE_ERR")?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        static SAVE_ID: AtomicU64 = AtomicU64::new(0);
        let temp = parent.join(format!(
            "{}.{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("wallet"),
            std::process::id(),
            SAVE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = File::create(&temp).map_err(|_| "WALLET_TEMP_CREATE_ERR")?;
        file.write_all(&bytes).map_err(|_| "WALLET_WRITE_ERR")?;
        file.flush().map_err(|_| "WALLET_FLUSH_ERR")?;
        file.sync_all().map_err(|_| "WALLET_SYNC_ERR")?;
        drop(file);
        if backup_existing(path).is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err("WALLET_BACKUP_ERR");
        }
        atomic_replace(&temp, path).map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            "WALLET_ATOMIC_REPLACE_ERR"
        })
    }

    pub fn sign_tx(&self, to: &str, amount_bits: u64, nonce: u64, htlc_hash: Option<String>) -> Tx {
        let sk = SigningKey::from_bytes(&self.secret);
        let payload = tx_signing_bytes(&self.address, to, amount_bits, BURN_FEE, nonce, &htlc_hash);
        let sig: Signature = sk.sign(&payload);
        Tx {
            from: self.address.clone(),
            pubkey_hex: self.pubkey_hex.clone(),
            to: to.to_string(),
            amount_bits,
            burn_bits: BURN_FEE,
            nonce,
            htlc_hash,
            sig_hex: hex_encode(&sig.to_bytes()),
        }
    }

    pub fn sign_bounty_claim(
        &self,
        bounty_id: &str,
        htlc_lock: &str,
        artifact_hash: &str,
        entropy: f64,
    ) -> String {
        let sk = SigningKey::from_bytes(&self.secret);
        let payload = format!(
            "ENC_BOUNTY_CLAIM_V2|{}|{}|{}|{}|{:.4}",
            bounty_id, self.address, htlc_lock, artifact_hash, entropy
        );
        hex_encode(&sk.sign(payload.as_bytes()).to_bytes())
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Chain {
    pub blocks: Vec<Block>,
    pub mempool: Vec<Tx>,
    pub bounties: Vec<DataBounty>,
    pub minted_bits: u64,
    pub burned_bits: u64,
    #[serde(default = "default_difficulty")]
    pub difficulty_bits: usize,
}

fn default_difficulty() -> usize {
    TARGET_BITS
}

impl Chain {
    pub fn new() -> Self {
        let genesis = Self::create_genesis_block();
        let mut bounties = Vec::new();
        bounties.push(DataBounty {
            id: "BNT-01".into(),
            buyer_addr: "enc1corp00000000000000000000000000000001".into(),
            buyer_x25519_hex: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
            category: "Anonymized Network Telemetry Sample (Zero-PII)".into(),
            reward_bits: 25_000,
            htlc_lock: hex_encode(&sha256_bytes(b"HTLC_OPEN_BOUNTY_01")),
            claimed: false,
        });

        Self {
            blocks: vec![genesis],
            mempool: Vec::new(),
            bounties,
            minted_bits: 0,
            burned_bits: 0,
            difficulty_bits: TARGET_BITS,
        }
    }

    pub fn create_bounty(&mut self, id: String, category: String, reward_bits: u64) {
        self.bounties.push(DataBounty {
            id,
            buyer_addr: "enc1local_bounty_creator".into(),
            buyer_x25519_hex: String::new(),
            category,
            reward_bits,
            htlc_lock: hex_encode(&sha256_bytes(b"DE_LOCAL_BOUNTY")),
            claimed: false,
        });
    }

    pub fn load_from_path(path: &Path, peer_count: usize) -> Result<Self, &'static str> {
            if !path.exists() {
                return Err("LEDGER_NOT_FOUND");
            }
            let bytes = std::fs::read(path).map_err(|_| "LEDGER_READ_ERR")?;
            let mut chain: Chain =
                serde_json::from_slice(&bytes).map_err(|_| "LEDGER_PARSE_ERR")?;
            if !Self::verify_chain_with_peers(&chain.blocks, peer_count) {
                return Err("LEDGER_CHAIN_INVALID");
            }
            for tx in &chain.mempool {
                if !chain.verify_tx(tx) {
                    return Err("LEDGER_MEMPOOL_INVALID");
                }
            }
            let mut minted = 0u64;
            let mut burned = 0u64;
            for block in chain.blocks.iter().skip(1) {
                for tx in &block.txs {
                    if tx.from == "COINBASE" {
                        minted = minted.saturating_add(tx.amount_bits);
                    } else {
                        burned = burned.saturating_add(tx.burn_bits);
                    }
                }
            }
            chain.minted_bits = minted;
            chain.burned_bits = burned;
            chain.difficulty_bits = Self::difficulty_for_height(chain.blocks.len().saturating_sub(1) as u64, &chain.blocks);
            Ok(chain)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), &'static str> {
            let bytes = serde_json::to_vec(self).map_err(|_| "LEDGER_SERIALIZE_ERR")?;
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            static SAVE_ID: AtomicU64 = AtomicU64::new(0);
            let temp = parent.join(format!("enc_ledger.{}.{}.tmp", std::process::id(), SAVE_ID.fetch_add(1, Ordering::Relaxed)));
            let mut file = File::create(&temp).map_err(|_| "LEDGER_TEMP_CREATE_ERR")?;
            file.write_all(&bytes).map_err(|_| "LEDGER_WRITE_ERR")?;
            file.flush().map_err(|_| "LEDGER_FLUSH_ERR")?;
            file.sync_all().map_err(|_| "LEDGER_SYNC_ERR")?;
            drop(file);
        if backup_existing(path).is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err("LEDGER_BACKUP_ERR");
        }
        atomic_replace(&temp, path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            error
        })?;
            Ok(())
    }

    fn create_genesis_block() -> Block {
        let header = BlockHeader {
            index: 0,
            prev_hash: "0".repeat(64),
            merkle_root: hex_encode(&sha256_bytes(b"DE_ENC_GENESIS_2026_FAIR_LAUNCH")),
            timestamp: 1767052800,
            nonce: 0,
        };
        let hash = Self::hash_header(&header);
        Block { header, txs: vec![], hash }
    }

    pub fn hash_header(h: &BlockHeader) -> String {
        let raw = format!(
            "{}:{}:{}:{}:{}",
            h.index, h.prev_hash, h.merkle_root, h.timestamp, h.nonce
        );
        hex_encode(&sha256_bytes(raw.as_bytes()))
    }

    fn matrix_4x4_gate(nonce: u64, prev_hash: &str) -> bool {
        let b = prev_hash.as_bytes();
        let d0 = (nonce ^ (b[0] as u64)) | 1;
        let d1 = (nonce.wrapping_mul(17) ^ (b[1] as u64)) | 1;
        let d2 = (nonce.wrapping_mul(31) ^ (b[2] as u64)) | 1;
        let d3 = (nonce.wrapping_mul(61) ^ (b[3] as u64)) | 1;
        let det = d0.wrapping_mul(d1).wrapping_add(d2.wrapping_mul(d3));
        det % 11 == 0
    }

    pub fn verify_tx(&self, tx: &Tx) -> bool {
        if tx.from == "COINBASE" {
            return true;
        }
        if tx.nonce == 0 || !Self::verify_tx_signature(tx) {
            return false;
        }
        if self.blocks.iter().flat_map(|b| &b.txs).any(|t| {
            t.from == tx.from && t.nonce == tx.nonce
        }) {
            return false;
        }
        self.balance_of(&tx.from) >= tx.amount_bits.saturating_add(tx.burn_bits)
    }

    fn verify_tx_signature(tx: &Tx) -> bool {
        if tx.from == "COINBASE" {
            return true;
        }
        if tx.burn_bits < BURN_FEE || tx.amount_bits == 0 {
            return false;
        }
        let pub_bytes = match hex_decode(&tx.pubkey_hex) {
            Ok(v) if v.len() == 32 => v,
            _ => return false,
        };
        let sig_bytes = match hex_decode(&tx.sig_hex) {
            Ok(v) if v.len() == 64 => v,
            _ => return false,
        };
        let derived_addr = format!("enc1{}", &hex_encode(&sha256_bytes(&pub_bytes))[..38]);
        if derived_addr != tx.from {
            return false;
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pub_bytes);
        let vk = match VerifyingKey::from_bytes(&pk_arr) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);

        let payload = tx_signing_bytes(
            &tx.from,
            &tx.to,
            tx.amount_bits,
            tx.burn_bits,
            tx.nonce,
            &tx.htlc_hash,
        );
        vk.verify(&payload, &sig).is_ok()
    }

    pub fn submit_tx(&mut self, tx: Tx) -> Result<(), &'static str> {
        if !self.verify_tx(&tx) {
            return Err("TX_REJECTED_INVALID_SIG_OR_FUNDS");
        }
        if self.mempool.iter().any(|t| t.from == tx.from && t.nonce == tx.nonce) {
            return Err("TX_REJECTED_REPLAY_NONCE");
        }
        self.mempool.push(tx);
        Ok(())
    }

    pub fn mine_next(&mut self, miner_addr: &str) -> Result<Block, &'static str> {
        let stop = AtomicBool::new(false);
        let counter = AtomicU64::new(0);
        self.mine_next_with_stop(miner_addr, &stop, &counter)
    }

    pub fn mine_next_with_stop(
        &mut self,
        miner_addr: &str,
        stop: &AtomicBool,
        counter: &AtomicU64,
    ) -> Result<Block, &'static str> {
        let nonce_cursor = AtomicU64::new(0);
        self.mine_nonce_range_with_stop(miner_addr, stop, counter, &nonce_cursor, None)
    }

    pub fn mine_next_parallel_with_stop(
        &mut self,
        miner_addr: &str,
        stop: &AtomicBool,
        counter: &AtomicU64,
        worker_count: usize,
    ) -> Result<Block, &'static str> {
        let worker_count = worker_count.clamp(1, 64);
        if worker_count == 1 {
            return self.mine_next_with_stop(miner_addr, stop, counter);
        }
        let cancel_workers = AtomicBool::new(false);
        let winner = AtomicBool::new(false);
        let nonce_cursor = AtomicU64::new(0);
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                let mut local_chain = self.clone();
                let tx = result_tx.clone();
                let cancel = &cancel_workers;
                let winner = &winner;
                let nonce_cursor = &nonce_cursor;
                handles.push(scope.spawn(move || {
                    let result = local_chain.mine_nonce_range_with_stop(
                        miner_addr,
                        cancel,
                        counter,
                        nonce_cursor,
                        None,
                    );
                    match result {
                        Ok(block) if winner.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() => {
                            cancel.store(true, Ordering::Release);
                            let _ = tx.send(Ok(block));
                        }
                        Err(error) if error != "MINER_STOPPED" && winner.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() => {
                            cancel.store(true, Ordering::Release);
                            let _ = tx.send(Err(error));
                        }
                        _ => {}
                    }
                }));
            }
            drop(result_tx);
            let result = loop {
                if stop.load(Ordering::Acquire) {
                    cancel_workers.store(true, Ordering::Release);
                    break Err("MINER_STOPPED");
                }
                match result_rx.recv_timeout(std::time::Duration::from_millis(10)) {
                    Ok(result) => {
                        cancel_workers.store(true, Ordering::Release);
                        break result;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Err("MINER_WORKERS_STOPPED"),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            };
            cancel_workers.store(true, Ordering::Release);
            for handle in handles { let _ = handle.join(); }
            result
        });
        if let Ok(block) = &result {
            self.minted_bits = self.minted_bits.saturating_add(
                block.txs.iter().find(|tx| tx.from == "COINBASE").map(|tx| tx.amount_bits).unwrap_or(0),
            );
            self.burned_bits = self.burned_bits.saturating_add(
                block.txs.iter().filter(|tx| tx.from != "COINBASE").fold(0u64, |sum, tx| sum.saturating_add(tx.burn_bits)),
            );
            self.difficulty_bits = Self::difficulty_for_height(block.header.index, &self.blocks);
            self.blocks.push(block.clone());
            self.mempool.retain(|tx| !block.txs.iter().any(|mined| mined.from == tx.from && mined.nonce == tx.nonce));
        }
        result
    }

    fn mine_nonce_range_with_stop(
        &mut self,
        miner_addr: &str,
        stop: &AtomicBool,
        counter: &AtomicU64,
        nonce_cursor: &AtomicU64,
        difficulty_override: Option<usize>,
    ) -> Result<Block, &'static str> {
        let prev = self.blocks.last().ok_or("NO_GENESIS")?;
        let next_index = prev.header.index + 1;
        let reward = Self::reward_for_height(next_index);
        if self.minted_bits.saturating_add(reward) > MAX_SUPPLY {
            return Err("MAX_SUPPLY_REACHED");
        }
        self.difficulty_bits = difficulty_override.unwrap_or_else(|| Self::difficulty_for_height(next_index, &self.blocks));
        let mut txs = vec![Tx {
            from: "COINBASE".into(),
            pubkey_hex: String::new(),
            to: miner_addr.to_string(),
            amount_bits: reward,
            burn_bits: 0,
            nonce: prev.header.index + 1,
            htlc_hash: None,
            sig_hex: String::new(),
        }];

        let mut burn_acc = 0u64;
        let pending: Vec<Tx> = self.mempool.drain(..).collect();
        let mut spendable = HashMap::<String, u64>::new();
        for block in &self.blocks {
            for tx in &block.txs {
                if tx.from != "COINBASE" {
                    let sender = spendable.entry(tx.from.clone()).or_insert(0);
                    *sender = sender.saturating_sub(tx.amount_bits.saturating_add(tx.burn_bits));
                }
                let recipient = spendable.entry(tx.to.clone()).or_insert(0);
                *recipient = recipient.saturating_add(tx.amount_bits);
            }
        }
        let mut pending_nonces = HashMap::<String, std::collections::HashSet<u64>>::new();
        for tx in &pending {
            let required = tx.amount_bits.saturating_add(tx.burn_bits);
            let nonce_is_new = pending_nonces.entry(tx.from.clone()).or_default().insert(tx.nonce);
            let available = spendable.entry(tx.from.clone()).or_insert(0);
            if tx.from != "COINBASE" && nonce_is_new && self.verify_tx(tx) && *available >= required {
                *available -= required;
                let recipient = spendable.entry(tx.to.clone()).or_insert(0);
                *recipient = recipient.saturating_add(tx.amount_bits);
                burn_acc = burn_acc.saturating_add(tx.burn_bits);
                txs.push(tx.clone());
            }
        }

        let merkle_root = compute_merkle(&txs);
        let difficulty = self.difficulty_bits;
        let ts = now_secs();
        let mut batch_attempts = 0u8;

        loop {
            if stop.load(Ordering::Acquire) {
                self.mempool = pending.into_iter().filter(|tx| self.verify_tx(tx)).collect();
                return Err("MINER_STOPPED");
            }
            if batch_attempts == 0 {
                std::thread::yield_now();
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let nonce = nonce_cursor.fetch_add(1, Ordering::Relaxed);
            if Self::matrix_4x4_gate(nonce, &prev.hash) {
                if stop.load(Ordering::Acquire) {
                    self.mempool = pending.into_iter().filter(|tx| self.verify_tx(tx)).collect();
                    return Err("MINER_STOPPED");
                }
                let header = BlockHeader {
                    index: prev.header.index + 1,
                    prev_hash: prev.hash.clone(),
                    merkle_root: merkle_root.clone(),
                    timestamp: ts,
                    nonce,
                };
                let Some(hash) = Self::memory_hard_hash_inner(&header, &prev.hash, Some(stop)) else {
                    self.mempool = pending.into_iter().filter(|tx| self.verify_tx(tx)).collect();
                    return Err("MINER_STOPPED");
                };
                counter.fetch_add(1, Ordering::Relaxed);
                if Self::hash_meets_difficulty(&hash, difficulty) {
                    self.minted_bits = self.minted_bits.saturating_add(reward);
                    self.burned_bits = self.burned_bits.saturating_add(burn_acc);
                    let blk = Block { header, txs, hash };
                    self.blocks.push(blk.clone());
                    return Ok(blk);
                }

            }
            batch_attempts = (batch_attempts + 1) % 16;
        }
    }

    fn memory_hard_hash(header: &BlockHeader, prev_hash: &str) -> String {
        Self::memory_hard_hash_inner(header, prev_hash, None).expect("uncancelled PoW hash")
    }

    fn memory_hard_hash_inner(
        header: &BlockHeader,
        prev_hash: &str,
        stop: Option<&AtomicBool>,
    ) -> Option<String> {
        const CHECK_BATCH_BYTES: usize = 256 * 1024;
        let stopped = || stop.is_some_and(|flag| flag.load(Ordering::Acquire));
        let raw = Self::hash_header(header);
        let mut seed_hash = Sha256::new();
        seed_hash.update(prev_hash.as_bytes());
        seed_hash.update(raw.as_bytes());
        let seed = seed_hash.finalize();
        // A bounded 1 MiB scratchpad keeps this memory-hard on commodity
        // laptops while making the launch target practical for solo mining.
        let mut scratch = vec![0u8; 1024 * 1024];
        for offset in (0..scratch.len()).step_by(4096) {
            if offset % CHECK_BATCH_BYTES == 0 {
                if stopped() { return None; }
            }
            let mut h = Sha256::new();
            h.update(seed);
            h.update(&(offset as u64).to_le_bytes());
            h.update(raw.as_bytes());
            let out = h.finalize();
            let end = (offset + 4096).min(scratch.len());
            for (index, byte) in scratch[offset..end].iter_mut().enumerate() {
                *byte = out[index % 32] ^ seed[(index + offset) % seed.len()] ^ ((index >> 8) as u8);
            }
        }
        for pass in 0..4u8 {
            for offset in (0..scratch.len()).step_by(4096) {
                if offset % CHECK_BATCH_BYTES == 0 {
                    if stopped() { return None; }
                }
                let end = (offset + 4096).min(scratch.len());
                let neighbor = (offset + 4096) % scratch.len();
                let neighbor_end = (neighbor + 4096).min(scratch.len());
                let mut h = Sha256::new();
                h.update(&scratch[offset..end]);
                h.update(&scratch[neighbor..neighbor_end]);
                h.update(seed);
                h.update([pass]);
                h.update(&(offset as u64).to_le_bytes());
                let out = h.finalize();
                for (index, byte) in scratch[offset..end].iter_mut().enumerate() {
                    *byte ^= out[index % 32];
                }
            }
        }
        let mut final_hash = Sha256::new();
        for chunk in scratch.chunks(CHECK_BATCH_BYTES) {
            if stopped() { return None; }
            final_hash.update(chunk);
        }
        Some(hex_encode(&final_hash.finalize()))
    }

    pub fn verify_chain(blocks: &[Block]) -> bool {
        Self::verify_chain_with_peers(blocks, 0)
    }

    pub fn verify_chain_with_peers(blocks: &[Block], peer_count: usize) -> bool {
        if blocks.is_empty() {
            return false;
        }
        let genesis = Self::create_genesis_block();
        if blocks[0].header.index != 0
            || blocks[0].header.prev_hash != genesis.header.prev_hash
            || blocks[0].hash != genesis.hash
        {
            return false;
        }
        let mut used_nonces: HashMap<String, std::collections::HashSet<u64>> = HashMap::new();
        let mut balances: HashMap<String, u64> = HashMap::new();
        let mut minted = 0u64;
        let mut recent_miners: VecDeque<String> = VecDeque::with_capacity(2);
        for i in 1..blocks.len() {
            let cur = &blocks[i];
            let prev = &blocks[i - 1];
            if cur.header.index != i as u64 || cur.header.prev_hash != prev.hash {
                return false;
            }
            let difficulty = Self::difficulty_for_height(i as u64, blocks);
            let memory_hash = Self::memory_hard_hash(&cur.header, &prev.hash);
            if memory_hash != cur.hash || !Self::hash_meets_difficulty(&cur.hash, difficulty) {
                return false;
            }
            if !Self::matrix_4x4_gate(cur.header.nonce, &prev.hash) {
                return false;
            }
            if cur.header.merkle_root != compute_merkle(&cur.txs) {
                return false;
            }
            let mut coinbase_count = 0usize;
            for tx in &cur.txs {
                if tx.from == "COINBASE" {
                    coinbase_count += 1;
                    if coinbase_count > 1 || tx.amount_bits != Self::reward_for_height(cur.header.index) || tx.burn_bits != 0 {
                        return false;
                    }
                    minted = minted.saturating_add(tx.amount_bits);
                    if minted > MAX_SUPPLY { return false; }
                    let recipient = balances.entry(tx.to.clone()).or_insert(0);
                    *recipient = recipient.saturating_add(tx.amount_bits);
                    if peer_count > 0 && recent_miners.contains(&tx.to) {
                        return false;
                    }
                    recent_miners.push_back(tx.to.clone());
                    if recent_miners.len() > 2 {
                        recent_miners.pop_front();
                    }
                } else {
                    if !Self::verify_tx_signature(tx) || tx.nonce == 0 {
                        return false;
                    }
                    let seen = used_nonces.entry(tx.from.clone()).or_default();
                    if !seen.insert(tx.nonce) {
                        return false;
                    }
                    let sender = balances.entry(tx.from.clone()).or_insert(0);
                    let required = tx.amount_bits.saturating_add(tx.burn_bits);
                    if *sender < required { return false; }
                    *sender -= required;
                    let recipient = balances.entry(tx.to.clone()).or_insert(0);
                    *recipient = recipient.saturating_add(tx.amount_bits);
                }
            }
            if coinbase_count != 1 {
                return false;
            }
        }
        true
    }

    pub fn adopt_longest_chain(&mut self, candidate: Vec<Block>) -> bool {
        self.adopt_valid_heavier_chain_with_peers(candidate, 0)
    }

    pub fn adopt_longest_chain_with_peers(&mut self, candidate: Vec<Block>, peer_count: usize) -> bool {
        self.adopt_valid_heavier_chain_with_peers(candidate, peer_count)
    }

    pub fn adopt_valid_heavier_chain(&mut self, candidate: Vec<Block>) -> bool {
        self.adopt_valid_heavier_chain_with_peers(candidate, 0)
    }

    pub fn adopt_valid_heavier_chain_with_peers(
        &mut self,
        candidate: Vec<Block>,
        peer_count: usize,
    ) -> bool {
        if Self::chain_work(&candidate) > Self::chain_work(&self.blocks)
            && Self::verify_chain_with_peers(&candidate, peer_count)
        {
            let mut minted = 0u64;
            let mut burned = 0u64;
            for b in candidate.iter().skip(1) {
                for tx in &b.txs {
                    if tx.from == "COINBASE" {
                        minted = minted.saturating_add(tx.amount_bits);
                    } else {
                        burned = burned.saturating_add(tx.burn_bits);
                    }
                }
            }
            self.blocks = candidate;
            self.minted_bits = minted;
            self.burned_bits = burned;
            self.difficulty_bits = Self::difficulty_for_height(self.blocks.len().saturating_sub(1) as u64, &self.blocks);
            return true;
        }
        false
    }

    pub fn handle_chain_message(&mut self, candidate: Vec<Block>, peer_count: usize) -> bool {
        self.adopt_valid_heavier_chain_with_peers(candidate, peer_count)
    }

    pub fn chain_work(blocks: &[Block]) -> u128 {
        let mut work = 1u128; // genesis
        let mut difficulty = TARGET_BITS;
        for index in 1..blocks.len() {
            if index % 10 == 0 {
                let start = index.saturating_sub(10);
                let end = index.saturating_sub(1);
                let elapsed = blocks[end].header.timestamp.saturating_sub(blocks[start].header.timestamp);
                if elapsed < 45 {
                    difficulty = difficulty.saturating_add(1).min(240);
                } else if elapsed > 180 {
                    difficulty = difficulty.saturating_sub(1).max(TARGET_BITS);
                }
            }
            work = work.saturating_add(1u128 << difficulty.min(127));
        }
        work
    }

    pub fn difficulty_for_height(height: u64, blocks: &[Block]) -> usize {
        let mut difficulty = TARGET_BITS;
        for adjustment_height in (10..=height).step_by(10) {
            let start = adjustment_height.saturating_sub(10) as usize;
            let end = adjustment_height.saturating_sub(1) as usize;
            if let (Some(start_block), Some(end_block)) = (blocks.get(start), blocks.get(end)) {
                let elapsed = end_block.header.timestamp.saturating_sub(start_block.header.timestamp);
                // Ten-block windows target about 90 seconds. Retarget one bit at
                // a time, with a 2x dead band to avoid oscillation.
                if elapsed < 45 {
                    difficulty = difficulty.saturating_add(1).min(240);
                } else if elapsed > 180 {
                    difficulty = difficulty.saturating_sub(1).max(TARGET_BITS);
                }
            }
        }
        difficulty
    }

    fn hash_meets_difficulty(hash: &str, difficulty: usize) -> bool {
        let Ok(bytes) = hex_decode(hash) else { return false; };
        let whole_bytes = difficulty / 8;
        let remaining_bits = difficulty % 8;
        if whole_bytes > bytes.len() || bytes[..whole_bytes].iter().any(|byte| *byte != 0) {
            return false;
        }
        remaining_bits == 0
            || bytes.get(whole_bytes).is_some_and(|byte| *byte >> (8 - remaining_bits) == 0)
    }

    pub fn reward_for_height(height: u64) -> u64 {
        let halvings = (height / 210_000).min(63) as u32;
        BLOCK_REWARD >> halvings
    }

    pub fn balance_of(&self, addr: &str) -> u64 {
        let mut ledger: HashMap<&str, u64> = HashMap::new();
        for b in &self.blocks {
            for tx in &b.txs {
                if tx.from != "COINBASE" {
                    let e = ledger.entry(tx.from.as_str()).or_insert(0);
                    *e = e.saturating_sub(tx.amount_bits.saturating_add(tx.burn_bits));
                }
                let r = ledger.entry(tx.to.as_str()).or_insert(0);
                *r = r.saturating_add(tx.amount_bits);
            }
        }
        *ledger.get(addr).unwrap_or(&0)
    }

    pub fn claim_bounty(
        &mut self,
        bounty_id: &str,
        user_addr: &str,
        pubkey_hex: &str,
        proof_sig_hex: &str,
        artifact_hash: &str,
        entropy: f64,
    ) -> Result<u64, &'static str> {
        let pub_bytes = hex_decode(pubkey_hex).map_err(|_| "BOUNTY_BAD_PUBKEY")?;
        if pub_bytes.len() != 32 {
            return Err("BOUNTY_BAD_PUBKEY");
        }
        let derived_addr = format!("enc1{}", &hex_encode(&sha256_bytes(&pub_bytes))[..38]);
        if derived_addr != user_addr {
            return Err("BOUNTY_ADDR_MISMATCH");
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pub_bytes);
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "BOUNTY_BAD_PUBKEY")?;
        let sig_bytes = hex_decode(proof_sig_hex).map_err(|_| "BOUNTY_BAD_SIG")?;
        if sig_bytes.len() != 64 {
            return Err("BOUNTY_BAD_SIG");
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);
        if artifact_hash.len() != 64 || entropy < 7.2 {
            return Err("BOUNTY_ARTIFACT_REJECTED");
        }
        let b = self
            .bounties
            .iter_mut()
            .find(|x| x.id == bounty_id && !x.claimed)
            .ok_or("BOUNTY_UNAVAILABLE")?;
        let payload = format!(
            "ENC_BOUNTY_CLAIM_V2|{}|{}|{}|{}|{:.4}",
            bounty_id, user_addr, b.htlc_lock, artifact_hash, entropy
        );
        if vk.verify(payload.as_bytes(), &sig).is_err() {
            return Err("BOUNTY_SIG_REJECTED");
        }
        b.claimed = true;
        let reward = b.reward_bits;
        self.mempool.push(Tx {
            from: "COINBASE".into(),
            pubkey_hex: String::new(),
            to: user_addr.to_string(),
            amount_bits: reward,
            burn_bits: 0,
            nonce: now_secs(),
            htlc_hash: Some(b.htlc_lock.clone()),
            sig_hex: String::new(),
        });
        Ok(reward)
    }
}

fn tx_signing_bytes(
    from: &str,
    to: &str,
    amount_bits: u64,
    burn_bits: u64,
    nonce: u64,
    htlc: &Option<String>,
) -> Vec<u8> {
    format!(
        "ENC_TX_V1|{}|{}|{}|{}|{}|{}",
        from,
        to,
        amount_bits,
        burn_bits,
        nonce,
        htlc.as_deref().unwrap_or("")
    )
    .into_bytes()
}

fn compute_merkle(txs: &[Tx]) -> String {
    let mut acc = Vec::new();
    for tx in txs {
        acc.extend_from_slice(
            format!("{}:{}:{}:{}", tx.from, tx.to, tx.amount_bits, tx.sig_hex).as_bytes(),
        );
    }
    hex_encode(&sha256_bytes(&acc))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    hex::decode(s).map_err(|_| ())
}

#[cfg(target_os = "windows")]
fn atomic_replace(temp: &Path, target: &Path) -> Result<(), &'static str> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let temp_wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    let target_wide: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        MoveFileExW(
            temp_wide.as_ptr(),
            target_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err("LEDGER_ATOMIC_REPLACE_ERR")
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
fn atomic_replace(temp: &Path, target: &Path) -> Result<(), &'static str> {
    std::fs::rename(temp, target).map_err(|_| "LEDGER_ATOMIC_REPLACE_ERR")
}

fn backup_existing(path: &Path) -> Result<(), ()> {
    if !path.exists() { return Ok(()); }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|name| name.to_str()).ok_or(())?;
    let backup = path.with_extension(format!("{}.bak", path.extension().and_then(|ext| ext.to_str()).unwrap_or("json")));
    static BACKUP_ID: AtomicU64 = AtomicU64::new(0);
    let temp = parent.join(format!("{}.{}.{}.bak.tmp", file_name, std::process::id(), BACKUP_ID.fetch_add(1, Ordering::Relaxed)));
    std::fs::copy(path, &temp).map_err(|_| ())?;
    std::fs::OpenOptions::new().read(true).write(true).open(&temp).and_then(|file| file.sync_all()).map_err(|_| ())?;
    if atomic_replace(&temp, &backup).is_err() {
        let _ = std::fs::remove_file(temp);
        return Err(());
    }
    Ok(())
}

#[cfg(test)]
mod mining_tests {
    use super::*;

    #[test]
    fn pre_cancelled_miner_stops_without_hashing_or_mutating_ledger() {
        let mut chain = Chain::new();
        let original_blocks = chain.blocks.len();
        let stop = AtomicBool::new(true);
        let attempts = AtomicU64::new(0);
        let result = chain.mine_next_with_stop("enc1test", &stop, &attempts);
        assert!(matches!(result, Err("MINER_STOPPED")));
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        assert_eq!(chain.blocks.len(), original_blocks);
    }

    #[test]
    fn solo_miner_advances_genesis_and_credits_one_reward() {
        let mut chain = Chain::new();
        let wallet = Wallet::generate();
        let stop = AtomicBool::new(false);
        let attempts = AtomicU64::new(0);
        let nonce_cursor = AtomicU64::new(0);
        let block = chain.mine_nonce_range_with_stop(&wallet.address, &stop, &attempts, &nonce_cursor, Some(1)).unwrap();
        assert_eq!(block.header.index, 1);
        assert_eq!(chain.blocks.len(), 2);
        assert_eq!(chain.balance_of(&wallet.address), Chain::reward_for_height(1));
        assert_eq!(chain.minted_bits, Chain::reward_for_height(1));
        assert!(attempts.load(Ordering::Relaxed) > 0);
        assert_eq!(Chain::difficulty_for_height(0, &[]), TARGET_BITS);
        assert!(Chain::hash_meets_difficulty("007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", TARGET_BITS));
        assert!(!Chain::hash_meets_difficulty("0080000000000000000000000000000000000000000000000000000000000000", TARGET_BITS));
    }
}
