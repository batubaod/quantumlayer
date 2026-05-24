// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title QuantumKeyRegistry
 * @notice On-chain registry for quantum-resistant public keys
 * @dev Allows users to register, update, and query quantum-safe keys
 *
 * Architecture:
 * - Users register quantum-resistant public keys (e.g., CRYSTALS-Dilithium)
 * - Keys are bound to the registrant's address with expiration
 * - Migration from ECDSA to quantum-safe keys is tracked on-chain
 * - Supports multiple key schemes via scheme identifier bytes
 */
contract QuantumKeyRegistry {
    // ─── Types ──────────────────────────────────────────────────────

    enum KeyScheme {
        UNKNOWN,
        ECDSA_SECP256K1,    // Classical Ethereum key
        CRYSTALS_KYBER,     // Lattice-based KEM (NIST PQC)
        CRYSTALS_DILITHIUM, // Lattice-based signature (NIST PQC)
        SPHINCS_PLUS,       // Hash-based signature (NIST PQC)
        FALCON              // Lattice-based signature (NIST PQC)
    }

    struct PublicKey {
        bytes keyData;          // Raw public key bytes
        KeyScheme scheme;       // Cryptographic scheme
        uint256 registeredAt;   // Block timestamp of registration
        uint256 expiresAt;      // Expiration timestamp (0 = never)
        bool isActive;          // Whether key is currently active
        address registrant;     // Address that registered this key
    }

    struct MigrationRecord {
        address user;
        KeyScheme fromScheme;
        KeyScheme toScheme;
        uint256 timestamp;
        bytes32 migrationProof; // ZK proof of key ownership
    }

    // ─── State ──────────────────────────────────────────────────────

    // user address => scheme => PublicKey
    mapping(address => mapping(KeyScheme => PublicKey)) public keys;

    // user address => list of migration records
    mapping(address => MigrationRecord[]) public migrations;

    // Total registered keys
    uint256 public totalKeys;

    // Total completed migrations
    uint256 public totalMigrations;

    // Key expiration duration (default: 365 days)
    uint256 public constant DEFAULT_EXPIRATION = 365 days;

    // Minimum key sizes (bytes) per scheme
    mapping(KeyScheme => uint256) public minKeySizes;

    // ─── Events ─────────────────────────────────────────────────────

    event KeyRegistered(
        address indexed user,
        KeyScheme indexed scheme,
        uint256 expiresAt,
        uint256 keySize
    );

    event KeyUpdated(
        address indexed user,
        KeyScheme indexed scheme,
        uint256 newExpiresAt
    );

    event KeyRevoked(
        address indexed user,
        KeyScheme indexed scheme
    );

    event MigrationCompleted(
        address indexed user,
        KeyScheme indexed fromScheme,
        KeyScheme indexed toScheme,
        bytes32 migrationProof
    );

    // ─── Errors ─────────────────────────────────────────────────────

    error InvalidKeyLength(uint256 provided, uint256 minimum);
    error KeyNotActive(address user, KeyScheme scheme);
    error KeyAlreadyExists(address user, KeyScheme scheme);
    error InvalidScheme();
    error InvalidMigrationProof();

    // ─── Constructor ────────────────────────────────────────────────

    constructor() {
        // Set minimum key sizes (bytes)
        minKeySizes[KeyScheme.ECDSA_SECP256K1] = 33;     // Compressed pubkey
        minKeySizes[KeyScheme.CRYSTALS_KYBER] = 800;     // Kyber-768
        minKeySizes[KeyScheme.CRYSTALS_DILITHIUM] = 1312; // Dilithium3
        minKeySizes[KeyScheme.SPHINCS_PLUS] = 32;        // SPHINCS+ (hash-based)
        minKeySizes[KeyScheme.FALCON] = 897;             // Falcon-512
    }

    // ─── External Functions ─────────────────────────────────────────

    /**
     * @notice Register a new quantum-resistant public key
     * @param scheme The cryptographic scheme of the key
     * @param keyData The raw public key bytes
     */
    function registerKey(
        KeyScheme scheme,
        bytes calldata keyData
    ) external {
        if (scheme == KeyScheme.UNKNOWN) revert InvalidScheme();

        uint256 minSize = minKeySizes[scheme];
        if (keyData.length < minSize) {
            revert InvalidKeyLength(keyData.length, minSize);
        }

        PublicKey storage existing = keys[msg.sender][scheme];
        if (existing.isActive) {
            revert KeyAlreadyExists(msg.sender, scheme);
        }

        uint256 now_ts = block.timestamp;
        keys[msg.sender][scheme] = PublicKey({
            keyData: keyData,
            scheme: scheme,
            registeredAt: now_ts,
            expiresAt: now_ts + DEFAULT_EXPIRATION,
            isActive: true,
            registrant: msg.sender
        });

        totalKeys++;

        emit KeyRegistered(
            msg.sender,
            scheme,
            now_ts + DEFAULT_EXPIRATION,
            keyData.length
        );
    }

    /**
     * @notice Update key expiration
     * @param scheme The key scheme to update
     * @param newExpiration The new expiration timestamp
     */
    function updateKeyExpiration(
        KeyScheme scheme,
        uint256 newExpiration
    ) external {
        PublicKey storage key = keys[msg.sender][scheme];
        if (!key.isActive) revert KeyNotActive(msg.sender, scheme);

        key.expiresAt = newExpiration;
        emit KeyUpdated(msg.sender, scheme, newExpiration);
    }

    /**
     * @notice Revoke a public key
     * @param scheme The key scheme to revoke
     */
    function revokeKey(KeyScheme scheme) external {
        PublicKey storage key = keys[msg.sender][scheme];
        if (!key.isActive) revert KeyNotActive(msg.sender, scheme);

        key.isActive = false;
        totalKeys--;

        emit KeyRevoked(msg.sender, scheme);
    }

    /**
     * @notice Complete a key migration from classical to quantum-resistant
     * @param fromScheme The source scheme (e.g., ECDSA)
     * @param toScheme The target scheme (e.g., Dilithium)
     * @param newKeyData The new quantum-resistant public key
     * @param migrationProof ZK proof of ownership of the old key
     */
    function migrateKey(
        KeyScheme fromScheme,
        KeyScheme toScheme,
        bytes calldata newKeyData,
        bytes32 migrationProof
    ) external {
        if (migrationProof == bytes32(0)) revert InvalidMigrationProof();

        // Revoke old key
        PublicKey storage oldKey = keys[msg.sender][fromScheme];
        if (oldKey.isActive) {
            oldKey.isActive = false;
            totalKeys--;
        }

        // Register new key
        uint256 minSize = minKeySizes[toScheme];
        if (newKeyData.length < minSize) {
            revert InvalidKeyLength(newKeyData.length, minSize);
        }

        uint256 now_ts = block.timestamp;
        keys[msg.sender][toScheme] = PublicKey({
            keyData: newKeyData,
            scheme: toScheme,
            registeredAt: now_ts,
            expiresAt: now_ts + DEFAULT_EXPIRATION,
            isActive: true,
            registrant: msg.sender
        });

        totalKeys++;
        totalMigrations++;

        // Record migration
        migrations[msg.sender].push(MigrationRecord({
            user: msg.sender,
            fromScheme: fromScheme,
            toScheme: toScheme,
            timestamp: now_ts,
            migrationProof: migrationProof
        }));

        emit MigrationCompleted(msg.sender, fromScheme, toScheme, migrationProof);
        emit KeyRegistered(msg.sender, toScheme, now_ts + DEFAULT_EXPIRATION, newKeyData.length);
    }

    // ─── View Functions ─────────────────────────────────────────────

    /**
     * @notice Check if a user has an active key for a scheme
     * @param user The user address
     * @param scheme The key scheme
     * @return True if the key is active and not expired
     */
    function hasActiveKey(address user, KeyScheme scheme) external view returns (bool) {
        PublicKey storage key = keys[user][scheme];
        return key.isActive && (key.expiresAt == 0 || key.expiresAt > block.timestamp);
    }

    /**
     * @notice Get the active public key for a user and scheme
     * @param user The user address
     * @param scheme The key scheme
     * @return keyData The public key bytes
     * @return registeredAt Registration timestamp
     * @return expiresAt Expiration timestamp
     */
    function getPublicKey(
        address user,
        KeyScheme scheme
    ) external view returns (
        bytes memory keyData,
        uint256 registeredAt,
        uint256 expiresAt
    ) {
        PublicKey storage key = keys[user][scheme];
        if (!key.isActive) revert KeyNotActive(user, scheme);
        return (key.keyData, key.registeredAt, key.expiresAt);
    }

    /**
     * @notice Get the number of migrations for a user
     * @param user The user address
     * @return Number of migrations
     */
    function getMigrationCount(address user) external view returns (uint256) {
        return migrations[user].length;
    }
}
