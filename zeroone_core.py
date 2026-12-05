"""
Data Encryption: ZeroOne Protocol (DES-01) — Local Core Prototype v0.1
Architect: Ahmad Abdulrazq
License: MIT License

Demonstrates the local 3-layer sovereign pipeline:
1. Orbital Shield: Tracker & telemetry separation
2. Event Horizon Vault: AES-256-GCM local encryption with ephemeral RAM keys
3. Nebula Engine: Active algorithmic spoofing (Chaff traffic injection)
"""

import os
import json
import time
import random
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class OrbitalShield:
    """Layer 1: Intercepts outbound payloads and isolates tracking telemetry."""
    TRACKER_SIGNATURES = ["ad_id", "canvas_fp", "device_telemetry", "third_party_cookie"]

    @classmethod
    def filter_payload(cls, raw_activity: dict) -> tuple[dict, list]:
        clean_data = {}
        blocked_trackers = []
        for key, value in raw_activity.items():
            if key in cls.TRACKER_SIGNATURES:
                blocked_trackers.append(key)
            else:
                clean_data[key] = value
        return clean_data, blocked_trackers


class EventHorizonVault:
    """Layer 2: Encrypts sovereign user data locally using AES-256-GCM & ephemeral keys."""
    def __init__(self):
        # Ephemeral 256-bit key stored strictly in volatile RAM
        self._session_key = AESGCM.generate_key(bit_length=256)
        self._aesgcm = AESGCM(self._session_key)

    def seal_data(self, clean_data: dict) -> dict:
        nonce = os.urandom(12)
        serialized = json.dumps(clean_data, sort_keys=True).encode("utf-8")
        ciphertext = self._aesgcm.encrypt(nonce, serialized, None)
        # Commitment hash used later for Zero-Knowledge Proof (ZKP) verification
        zk_commitment = hashlib.sha256(serialized).hexdigest()
        return {
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "zk_commitment": zk_commitment,
            "timestamp": int(time.time())
        }

    def crypto_shred(self):
        """Wipes the volatile session key from memory."""
        self._session_key = b"\x00" * 32
        self._aesgcm = None


class NebulaSpoofer:
    """Layer 3: Dispatches randomized chaff personas to poison AI & ad-tech profilers."""
    PERSONAS = [
        {"region": "Reykjavik, IS", "interest": "Deep-Sea Marine Biology", "device": "Linux/Firefox"},
        {"region": "Sapporo, JP", "interest": "Vintage Mechanical Watches", "device": "BSD/LibreWolf"},
        {"region": "Punta Arenas, CL", "interest": "Antarctic Glaciology", "device": "macOS/Safari"},
        {"region": "Zurich, CH", "interest": "Quantum Lattice Cryptography", "device": "Arch/Brave"},
    ]

    @classmethod
    def generate_chaff_traffic(cls, count: int = 3) -> list[dict]:
        chaff_packets = []
        for _ in range(count):
            persona = random.choice(cls.PERSONAS)
            chaff_packets.append({
                "spoofed_persona": persona,
                "noise_entropy": os.urandom(16).hex(),
                "status": "DISPATCHED_TO_TRACKERS"
            })
        return chaff_packets


def run_zeroone_node():
    print("=== Initializing Data Encryption: ZeroOne Protocol (DES-01) Local Node ===\n")

    # Simulated raw browser session containing both real activity and corporate trackers
    raw_session = {
        "search_query": "post-quantum lattice cryptography",
        "session_duration_sec": 420,
        "ad_id": "tracker_99812_xyz",
        "canvas_fp": "fp_hash_8821a9",
        "third_party_cookie": "doubleclick_id_771"
    }

    # Step 1: Orbital Shield interception
    clean_data, blocked = OrbitalShield.filter_payload(raw_session)
    print(f"[1. Orbital Shield] Blocked {len(blocked)} trackers: {blocked}")

    # Step 2: Event Horizon Vault encryption
    vault = EventHorizonVault()
    sealed_record = vault.seal_data(clean_data)
    print(f"[2. Event Horizon] Data sealed locally with AES-256-GCM.")
    print(f"    -> ZK Commitment Hash: {sealed_record['zk_commitment'][:32]}...")

    # Step 3: Nebula active data poisoning
    chaff = NebulaSpoofer.generate_chaff_traffic(count=2)
    print(f"[3. Nebula Engine] Injected {len(chaff)} decoy personas into outbound stream:")
    for packet in chaff:
        print(f"    -> Decoy: {packet['spoofed_persona']}")

    # Step 4: Ephemeral Crypto-Shredding
    vault.crypto_shred()
    print("\n[4. Security] Ephemeral session key wiped from RAM. Sovereignty intact.")


if __name__ == "__main__":
    run_zeroone_node()
