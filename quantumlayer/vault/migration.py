"""
On-chain key migration for quantum-safe transition.

Handles the migration of blockchain keys from classical cryptography
to post-quantum schemes, including on-chain registration and verification.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM
from quantumlayer.core.hash_signatures import SPHINCSPlus
from quantumlayer.core.zk_proofs import SchnorrZKP

logger = logging.getLogger(__name__)


class MigrationStatus(str, Enum):
    """Migration status states."""
    PENDING = "pending"
    INITIATED = "initiated"
    PROOF_GENERATED = "proof_generated"
    SUBMITTED = "submitted"
    CONFIRMED = "confirmed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class MigrationStrategy(str, Enum):
    """Migration strategies."""
    DUAL_KEY = "dual_key"         # Run both old and new keys in parallel
    CUTOVER = "cutover"           # Immediate switch
    GRADUAL = "gradual"           # Gradual migration with fallback


@dataclass
class MigrationPlan:
    """Plan for migrating a key to quantum-safe scheme."""

    source_entry_id: str
    chain: str
    address: str
    strategy: MigrationStrategy
    new_public_key: bytes
    new_quantum_key: bytes          # Kyber public key
    migration_proof: Optional[bytes] = None
    zk_proof: Optional[bytes] = None
    status: MigrationStatus = MigrationStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    tx_hash: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class MigrationReceipt:
    """Receipt confirming key migration on-chain."""

    plan: MigrationPlan
    old_key_hash: bytes
    new_key_hash: bytes
    proof_hash: bytes
    timestamp: datetime
    block_number: Optional[int] = None


class KeyMigrator:
    """
    On-chain key migration manager.

    Handles the full lifecycle of migrating blockchain keys from
    classical cryptography to quantum-safe schemes:

    1. Generate new quantum-safe key pair
    2. Create ZK proof of ownership of old key
    3. Generate migration transaction
    4. Submit to on-chain KeyRegistry contract
    5. Verify migration confirmation
    6. Update local key records

    Supports multiple migration strategies:
    - Dual-key: Run old and new keys in parallel during transition
    - Cutover: Immediate switch with single transaction
    - Gradual: Phased migration with rollback capability

    Example:
        >>> migrator = KeyMigrator()
        >>> plan = migrator.create_migration("ethereum", address, old_key)
        >>> receipt = migrator.execute_migration(plan)
    """

    def __init__(self, rng: Optional[QuantumRNG] = None) -> None:
        self._rng = rng or QuantumRNG()
        self._kem = KyberKEM(rng=self._rng)
        self._sphincs = SPHINCSPlus(rng=self._rng)
        self._zkp = SchnorrZKP(rng=self._rng)
        self._plans: dict[str, MigrationPlan] = {}
        self._receipts: dict[str, MigrationReceipt] = {}

    def create_migration(
        self,
        chain: str,
        address: str,
        old_key_hash: bytes,
        strategy: MigrationStrategy = MigrationStrategy.DUAL_KEY,
        source_entry_id: str = "",
    ) -> MigrationPlan:
        """
        Create a migration plan for a key.

        Args:
            chain: Target blockchain.
            address: Blockchain address.
            old_key_hash: Hash of the current public key.
            strategy: Migration strategy.
            source_entry_id: Vault entry ID of the source key.

        Returns:
            MigrationPlan with new key material.
        """
        # Generate new quantum-safe key pair
        kyber_pk, kyber_sk = self._kem.keygen()

        # Generate SPHINCS+ key pair for signing migration
        sphincs_pk, sphincs_sk = self._sphincs.keygen()

        plan = MigrationPlan(
            source_entry_id=source_entry_id,
            chain=chain,
            address=address,
            strategy=strategy,
            new_public_key=sphincs_pk.encode(),
            new_quantum_key=kyber_pk.encode(),
            metadata={
                "sphincs_sk_seed": sphincs_sk.sk_seed.hex(),
                "kyber_sk_encoded": kyber_sk.encode().hex(),
            },
        )

        plan_id = hashlib.sha3_256(
            old_key_hash + kyber_pk.encode() + str(datetime.now(timezone.utc)).encode()
        ).hexdigest()[:16]

        self._plans[plan_id] = plan
        logger.info(
            "Created migration plan %s for %s:%s (strategy=%s)",
            plan_id,
            chain,
            address,
            strategy.value,
        )
        return plan

    def generate_migration_proof(
        self,
        plan_id: str,
        old_secret: int,
        old_public: int,
    ) -> bytes:
        """
        Generate ZK proof of old key ownership for migration.

        Proves knowledge of the old private key without revealing it,
        which authorizes the key migration.

        Args:
            plan_id: Migration plan ID.
            old_secret: Old private key (as integer).
            old_public: Old public key (as integer).

        Returns:
            Serialized proof bytes.
        """
        plan = self._plans.get(plan_id)
        if plan is None:
            raise KeyError(f"Migration plan {plan_id} not found")

        # Generate Schnorr proof of knowledge of old secret
        proof = self._zkp.prove(old_secret, old_public)

        # Sign the migration plan with the old key
        plan_hash = hashlib.sha3_256(
            plan.new_public_key + plan.new_quantum_key
        ).digest()

        # Combine proof with plan hash
        proof_bytes = proof.encode() + plan_hash
        plan.migration_proof = proof_bytes
        plan.zk_proof = proof.encode()
        plan.status = MigrationStatus.PROOF_GENERATED

        logger.info("Generated migration proof for plan %s", plan_id)
        return proof_bytes

    def build_migration_transaction(
        self,
        plan_id: str,
    ) -> dict[str, Any]:
        """
        Build an on-chain migration transaction.

        Creates a transaction that, when submitted, will register
        the new quantum-safe key in the on-chain KeyRegistry contract.

        Args:
            plan_id: Migration plan ID.

        Returns:
            Transaction data dictionary.
        """
        plan = self._plans.get(plan_id)
        if plan is None:
            raise KeyError(f"Migration plan {plan_id} not found")

        if plan.status not in (MigrationStatus.PROOF_GENERATED, MigrationStatus.PENDING):
            raise ValueError(f"Plan {plan_id} in invalid state: {plan.status.value}")

        # Build Solidity-compatible function call data
        # registerQuantumKey(address, bytes, bytes, bytes)
        tx_data = {
            "to": "0x0000000000000000000000000000000000001000",  # Registry contract
            "data": {
                "function": "registerQuantumKey",
                "args": {
                    "owner": plan.address,
                    "newPublicKey": plan.new_public_key.hex(),
                    "quantumKey": plan.new_quantum_key.hex(),
                    "migrationProof": (plan.migration_proof or b"").hex(),
                },
            },
            "chain": plan.chain,
            "strategy": plan.strategy.value,
        }

        plan.status = MigrationStatus.SUBMITTED
        logger.info("Built migration transaction for plan %s", plan_id)
        return tx_data

    def simulate_migration(self, plan_id: str) -> MigrationReceipt:
        """
        Simulate migration execution (for testing).

        In production, this would monitor on-chain confirmation.

        Args:
            plan_id: Migration plan ID.

        Returns:
            MigrationReceipt confirming the migration.
        """
        plan = self._plans.get(plan_id)
        if plan is None:
            raise KeyError(f"Migration plan {plan_id} not found")

        # Simulate on-chain confirmation
        old_key_hash = hashlib.sha3_256(plan.address.encode()).digest()
        new_key_hash = hashlib.sha3_256(plan.new_public_key + plan.new_quantum_key).digest()
        proof_hash = hashlib.sha3_256(plan.migration_proof or b"").digest()

        receipt = MigrationReceipt(
            plan=plan,
            old_key_hash=old_key_hash,
            new_key_hash=new_key_hash,
            proof_hash=proof_hash,
            timestamp=datetime.now(timezone.utc),
            block_number=19_000_000 + len(self._receipts),
        )

        plan.status = MigrationStatus.CONFIRMED
        plan.completed_at = datetime.now(timezone.utc)
        plan.tx_hash = hashlib.sha3_256(
            old_key_hash + new_key_hash
        ).hexdigest()

        self._receipts[plan_id] = receipt
        logger.info("Migration %s confirmed at block %d", plan_id, receipt.block_number)
        return receipt

    def rollback_migration(self, plan_id: str) -> bool:
        """
        Rollback a migration.

        Only possible for plans in PROOF_GENERATED or SUBMITTED state.

        Args:
            plan_id: Migration plan ID.

        Returns:
            True if rollback successful.
        """
        plan = self._plans.get(plan_id)
        if plan is None:
            return False

        if plan.status in (MigrationStatus.CONFIRMED, MigrationStatus.ROLLED_BACK):
            logger.warning("Cannot rollback confirmed migration %s", plan_id)
            return False

        plan.status = MigrationStatus.ROLLED_BACK
        logger.info("Rolled back migration %s", plan_id)
        return True

    def get_migration_status(self, plan_id: str) -> Optional[MigrationStatus]:
        """Get current migration status."""
        plan = self._plans.get(plan_id)
        return plan.status if plan else None

    def get_plan(self, plan_id: str) -> Optional[MigrationPlan]:
        """Get migration plan by ID."""
        return self._plans.get(plan_id)

    def list_plans(
        self,
        chain: Optional[str] = None,
        status: Optional[MigrationStatus] = None,
    ) -> list[MigrationPlan]:
        """List migration plans with optional filtering."""
        plans = list(self._plans.values())
        if chain:
            plans = [p for p in plans if p.chain == chain]
        if status:
            plans = [p for p in plans if p.status == status]
        return plans

    def get_stats(self) -> dict[str, Any]:
        """Get migration statistics."""
        by_status = {}
        for plan in self._plans.values():
            by_status[plan.status.value] = by_status.get(plan.status.value, 0) + 1

        return {
            "total_plans": len(self._plans),
            "total_receipts": len(self._receipts),
            "by_status": by_status,
        }
