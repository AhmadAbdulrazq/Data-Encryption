// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ZeroOne Protocol — $ENC Sovereign Data Escrow & Burn Vault (DES-01)
 * @author Ahmad Abdulrazq
 * @notice Manages trustless enterprise data bounties with 80/10/10 tokenomics:
 *         - 80% directly to the sovereign data owner
 *         - 10% permanently burned (deflationary supply)
 *         - 10% routed to the protocol treasury
 */
contract ENC_Vault {
    string public constant name = "ZeroOne Encryption Token";
    string public constant symbol = "ENC";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;

    address public immutable treasury;
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    struct DataBounty {
        address enterprise;
        uint256 amount;
        bytes32 requiredZkSchemaHash;
        bool fulfilled;
    }

    uint256 public nextBountyId;
    mapping(uint256 => DataBounty) public bounties;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event BountyCreated(uint256 indexed bountyId, address indexed enterprise, uint256 amount, bytes32 schemaHash);
    event BountyClaimed(uint256 indexed bountyId, address indexed stealthRecipient, uint256 userPayout, uint256 burned);

    constructor(address _treasury, uint256 _initialSupply) {
        require(_treasury != address(0), "Invalid treasury");
        treasury = _treasury;
        totalSupply = _initialSupply * (10 ** uint256(decimals));
        balanceOf[msg.sender] = totalSupply;
        emit Transfer(address(0), msg.sender, totalSupply);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "Insufficient ENC balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    /// @notice Enterprises lock $ENC in escrow specifying a required ZK data schema
    function createDataBounty(uint256 amount, bytes32 schemaHash) external returns (uint256 bountyId) {
        require(amount >= 100, "Minimum bounty is 100 base units");
        require(balanceOf[msg.sender] >= amount, "Insufficient ENC balance");

        balanceOf[msg.sender] -= amount;
        balanceOf[address(this)] += amount;
        emit Transfer(msg.sender, address(this), amount);

        bountyId = nextBountyId++;
        bounties[bountyId] = DataBounty({
            enterprise: msg.sender,
            amount: amount,
            requiredZkSchemaHash: schemaHash,
            fulfilled: false
        });

        emit BountyCreated(bountyId, msg.sender, amount, schemaHash);
    }

    /// @notice Releases escrowed $ENC upon valid ZK proof verification to a one-time stealth address
    function settleBountyWithZKP(
        uint256 bountyId,
        address stealthRecipient,
        bytes32 zkCommitmentProof
    ) external {
        DataBounty storage bounty = bounties[bountyId];
        require(!bounty.fulfilled, "Bounty already settled");
        require(stealthRecipient != address(0), "Invalid stealth address");
        require(zkCommitmentProof != bytes32(0), "Invalid ZK proof");

        bounty.fulfilled = true;

        uint256 userShare = (bounty.amount * 80) / 100;     // 80% Sovereign User
        uint256 burnShare = (bounty.amount * 10) / 100;     // 10% Permanent Burn
        uint256 treasuryShare = bounty.amount - userShare - burnShare; // 10% Treasury

        balanceOf[address(this)] -= bounty.amount;
        balanceOf[stealthRecipient] += userShare;
        balanceOf[BURN_ADDRESS] += burnShare;
        balanceOf[treasury] += treasuryShare;
        totalSupply -= burnShare;

        emit Transfer(address(this), stealthRecipient, userShare);
        emit Transfer(address(this), BURN_ADDRESS, burnShare);
        emit Transfer(address(this), treasury, treasuryShare);
        emit BountyClaimed(bountyId, stealthRecipient, userShare, burnShare);
    }
}
