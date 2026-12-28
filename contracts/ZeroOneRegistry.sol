// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ZeroOneRegistry {
    string public constant PROTOCOL = "ZeroOne-DES01";
    address public immutable operator;

    struct ProofRecord {
        bytes32 commitment;
        uint64 samples;
        uint64 timestamp;
        bool active;
    }

    mapping(address => ProofRecord) public proofs;
    uint256 public totalCommitments;

    event ProofAnchored(address indexed node, bytes32 indexed commitment, uint64 samples);
    event ProofRevoked(address indexed node, bytes32 indexed commitment);

    constructor() {
        operator = msg.sender;
    }

    function anchorProof(bytes32 commitment, uint64 samples) external {
        require(commitment != bytes32(0), "empty_commitment");
        require(samples >= 4, "insufficient_samples");

        proofs[msg.sender] = ProofRecord({
            commitment: commitment,
            samples: samples,
            timestamp: uint64(block.timestamp),
            active: true
        });

        unchecked {
            totalCommitments += 1;
        }

        emit ProofAnchored(msg.sender, commitment, samples);
    }

    function revokeProof() external {
        ProofRecord storage rec = proofs[msg.sender];
        require(rec.active, "no_active_proof");
        bytes32 old = rec.commitment;
        rec.active = false;
        emit ProofRevoked(msg.sender, old);
    }

    function verifyNode(address node, bytes32 expected) external view returns (bool) {
        ProofRecord memory rec = proofs[node];
        return rec.active && rec.commitment == expected;
    }
}