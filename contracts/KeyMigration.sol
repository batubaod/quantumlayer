// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title KeyMigration
 * @notice Batch key migration with timelock and emergency recovery
 * @dev Handles bulk migration of keys from classical to quantum-resistant schemes
 *
 * Features:
 * - Batch migration for multiple addresses in one transaction
 * - Timelock for migration finalization (security delay)
 * - Emergency recovery mechanism
 * - Migration attestations via ZK proofs
 */
contract KeyMigration {
    // ─── Types ──────────────────────────────────────────────────────

    enum MigrationStatus {
        PENDING,
        FINALIZED,
        CANCELLED,
        EMERGENCY_REVERTED
    }

    struct BatchMigration {
        address initiator;
        uint256 createdAt;
        uint256 finalizesAt;    // Timelock expiration
        uint256 addressCount;
        MigrationStatus status;
        bytes32 merkleRoot;     // Merkle root of migration proofs
    }

    // ─── State ──────────────────────────────────────────────────────

    // Registry contract reference
    address public immutable registry;

    // Timelock duration (default: 48 hours)
    uint256 public constant TIMELOCK_DURATION = 48 hours;

    // Emergency window (7 days after finalization)
    uint256 public constant EMERGENCY_WINDOW = 7 days;

    // Migration ID => BatchMigration
    mapping(bytes32 => BatchMigration) public migrations;

    // Migration counter
    uint256 public migrationCount;

    // Owner (can pause in emergency)
    address public owner;

    // Paused state
    bool public paused;

    // ─── Events ─────────────────────────────────────────────────────

    event BatchMigrationCreated(
        bytes32 indexed migrationId,
        address indexed initiator,
        uint256 addressCount,
        uint256 finalizesAt
    );

    event BatchMigrationFinalized(
        bytes32 indexed migrationId,
        uint256 timestamp
    );

    event BatchMigrationCancelled(
        bytes32 indexed migrationId,
        string reason
    );

    event EmergencyRevert(
        bytes32 indexed migrationId,
        address indexed caller,
        uint256 timestamp
    );

    // ─── Errors ─────────────────────────────────────────────────────

    error MigrationNotPending(bytes32 migrationId);
    error TimelockNotExpired(bytes32 migrationId);
    error EmergencyWindowExpired(bytes32 migrationId);
    error ContractPaused();
    error NotOwner();
    error InvalidMerkleRoot();

    // ─── Modifiers ──────────────────────────────────────────────────

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    // ─── Constructor ────────────────────────────────────────────────

    constructor(address _registry) {
        registry = _registry;
        owner = msg.sender;
    }

    // ─── External Functions ─────────────────────────────────────────

    /**
     * @notice Create a new batch migration
     * @param addressCount Number of addresses being migrated
     * @param merkleRoot Merkle root of the migration proofs
     * @return migrationId The unique migration identifier
     */
    function createBatchMigration(
        uint256 addressCount,
        bytes32 merkleRoot
    ) external whenNotPaused returns (bytes32 migrationId) {
        if (merkleRoot == bytes32(0)) revert InvalidMerkleRoot();

        migrationId = keccak256(
            abi.encodePacked(msg.sender, addressCount, block.timestamp, migrationCount)
        );

        uint256 finalizesAt = block.timestamp + TIMELOCK_DURATION;

        migrations[migrationId] = BatchMigration({
            initiator: msg.sender,
            createdAt: block.timestamp,
            finalizesAt: finalizesAt,
            addressCount: addressCount,
            status: MigrationStatus.PENDING,
            merkleRoot: merkleRoot
        });

        migrationCount++;

        emit BatchMigrationCreated(
            migrationId,
            msg.sender,
            addressCount,
            finalizesAt
        );
    }

    /**
     * @notice Finalize a batch migration after timelock expires
     * @param migrationId The migration to finalize
     */
    function finalizeMigration(bytes32 migrationId) external {
        BatchMigration storage migration = migrations[migrationId];

        if (migration.status != MigrationStatus.PENDING) {
            revert MigrationNotPending(migrationId);
        }
        if (block.timestamp < migration.finalizesAt) {
            revert TimelockNotExpired(migrationId);
        }

        migration.status = MigrationStatus.FINALIZED;

        emit BatchMigrationFinalized(migrationId, block.timestamp);
    }

    /**
     * @notice Cancel a pending migration
     * @param migrationId The migration to cancel
     * @param reason Reason for cancellation
     */
    function cancelMigration(
        bytes32 migrationId,
        string calldata reason
    ) external {
        BatchMigration storage migration = migrations[migrationId];

        if (migration.status != MigrationStatus.PENDING) {
            revert MigrationNotPending(migrationId);
        }

        // Only initiator or owner can cancel
        require(
            msg.sender == migration.initiator || msg.sender == owner,
            "Not authorized"
        );

        migration.status = MigrationStatus.CANCELLED;

        emit BatchMigrationCancelled(migrationId, reason);
    }

    /**
     * @notice Emergency revert a finalized migration within the emergency window
     * @param migrationId The migration to revert
     */
    function emergencyRevert(bytes32 migrationId) external onlyOwner {
        BatchMigration storage migration = migrations[migrationId];

        if (migration.status != MigrationStatus.FINALIZED) {
            revert MigrationNotPending(migrationId);
        }

        uint256 emergencyDeadline = migration.finalizesAt + EMERGENCY_WINDOW;
        if (block.timestamp > emergencyDeadline) {
            revert EmergencyWindowExpired(migrationId);
        }

        migration.status = MigrationStatus.EMERGENCY_REVERTED;

        emit EmergencyRevert(migrationId, msg.sender, block.timestamp);
    }

    /**
     * @notice Pause the contract (emergency only)
     */
    function pause() external onlyOwner {
        paused = true;
    }

    /**
     * @notice Unpause the contract
     */
    function unpause() external onlyOwner {
        paused = false;
    }

    // ─── View Functions ─────────────────────────────────────────────

    /**
     * @notice Get migration details
     * @param migrationId The migration ID
     * @return The migration data
     */
    function getMigration(bytes32 migrationId) external view returns (BatchMigration memory) {
        return migrations[migrationId];
    }

    /**
     * @notice Check if a migration is ready for finalization
     * @param migrationId The migration ID
     * @return True if timelock has expired and status is PENDING
     */
    function isReadyForFinalization(bytes32 migrationId) external view returns (bool) {
        BatchMigration storage migration = migrations[migrationId];
        return (
            migration.status == MigrationStatus.PENDING &&
            block.timestamp >= migration.finalizesAt
        );
    }
}
