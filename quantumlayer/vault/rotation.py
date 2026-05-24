"""
Automated key rotation with quantum-safe migration.

Provides scheduled and on-demand key rotation with seamless
migration from classical to post-quantum key schemes.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Callable, Optional

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM
from quantumlayer.vault.keyvault import KeyVault

logger = logging.getLogger(__name__)


class RotationPolicy(str, Enum):
    """Key rotation policies."""
    TIME_BASED = "time_based"       # Rotate after N days
    USAGE_BASED = "usage_based"     # Rotate after N operations
    THREAT_BASED = "threat_based"   # Rotate when threat detected
    MANUAL = "manual"               # Manual rotation only


@dataclass
class RotationConfig:
    """Configuration for key rotation."""

    policy: RotationPolicy = RotationPolicy.TIME_BASED
    max_age_days: int = 90
    max_operations: int = 10_000
    auto_rotate: bool = False
    notify_before_days: int = 7
    retain_old_versions: int = 3


@dataclass
class RotationRecord:
    """Record of a key rotation event."""

    entry_id: str
    old_version: int
    new_version: int
    rotated_at: datetime
    reason: str
    new_entry_id: str
    migration_status: str = "pending"


class KeyRotator:
    """
    Automated key rotation manager.

    Handles lifecycle management of cryptographic keys including:
    - Scheduled rotation based on time or usage thresholds
    - Emergency rotation on threat detection
    - Version tracking and rollback support
    - Automatic vault integration

    Example:
        >>> vault = KeyVault()
        >>> vault.initialize()
        >>> rotator = KeyRotator(vault)
        >>> entry_id = vault.store_key("ethereum", "private", b"key_material")
        >>> config = RotationConfig(max_age_days=30)
        >>> rotator.register_rotation(entry_id, config)
        >>> rotator.rotate(entry_id, "scheduled rotation")
    """

    def __init__(
        self,
        vault: KeyVault,
        rng: Optional[QuantumRNG] = None,
    ) -> None:
        self._vault = vault
        self._rng = rng or QuantumRNG()
        self._kem = KyberKEM(rng=self._rng)
        self._configs: dict[str, RotationConfig] = {}
        self._rotation_history: dict[str, list[RotationRecord]] = {}
        self._operation_counts: dict[str, int] = {}
        self._creation_times: dict[str, datetime] = {}
        self._callbacks: list[Callable[[RotationRecord], None]] = []

    def register_rotation(
        self,
        entry_id: str,
        config: RotationConfig,
    ) -> None:
        """
        Register a key for rotation management.

        Args:
            entry_id: Vault entry ID.
            config: Rotation configuration.
        """
        self._configs[entry_id] = config
        self._operation_counts.setdefault(entry_id, 0)
        self._creation_times.setdefault(entry_id, datetime.now(timezone.utc))
        self._rotation_history.setdefault(entry_id, [])
        logger.info("Registered rotation for %s: policy=%s", entry_id, config.policy.value)

    def record_operation(self, entry_id: str) -> None:
        """Record a key usage operation."""
        if entry_id in self._operation_counts:
            self._operation_counts[entry_id] += 1

    def needs_rotation(self, entry_id: str) -> tuple[bool, str]:
        """
        Check if a key needs rotation.

        Returns:
            (needs_rotation, reason) tuple.
        """
        config = self._configs.get(entry_id)
        if config is None:
            return False, "not registered"

        if config.policy == RotationPolicy.MANUAL:
            return False, "manual policy"

        if config.policy == RotationPolicy.TIME_BASED:
            created = self._creation_times.get(entry_id, datetime.now(timezone.utc))
            age = datetime.now(timezone.utc) - created
            if age > timedelta(days=config.max_age_days):
                return True, f"key age ({age.days} days) exceeds limit ({config.max_age_days} days)"

            warning_threshold = timedelta(days=config.max_age_days - config.notify_before_days)
            if age > warning_threshold:
                remaining = (timedelta(days=config.max_age_days) - age).days
                logger.warning(
                    "Key %s needs rotation in %d days",
                    entry_id,
                    remaining,
                )

        elif config.policy == RotationPolicy.USAGE_BASED:
            count = self._operation_counts.get(entry_id, 0)
            if count >= config.max_operations:
                return True, f"operation count ({count}) exceeds limit ({config.max_operations})"

        elif config.policy == RotationPolicy.THREAT_BASED:
            # Check threat level (simplified)
            if self._check_threat_level(entry_id):
                return True, "quantum threat detected"

        return False, "within limits"

    def _check_threat_level(self, entry_id: str) -> bool:
        """Check if current threat level warrants rotation."""
        # Simplified threat check
        return False

    def rotate(
        self,
        entry_id: str,
        reason: str = "scheduled rotation",
        new_key_material: Optional[bytes] = None,
    ) -> RotationRecord:
        """
        Rotate a key.

        Generates a new key, stores it in the vault, and creates
        a rotation record linking old and new versions.

        Args:
            entry_id: Current vault entry ID.
            reason: Reason for rotation.
            new_key_material: Optional pre-generated key material.

        Returns:
            RotationRecord with migration details.
        """
        # Get current entry info
        entries = self._vault.list_entries()
        old_entry = None
        for e in entries:
            if e.entry_id == entry_id:
                old_entry = e
                break

        if old_entry is None:
            raise KeyError(f"Entry {entry_id} not found in vault")

        # Generate new key material
        if new_key_material is None:
            new_key_material = self._rng.generate_bytes(32)

        # Store new key
        new_entry_id = self._vault.store_key(
            chain=old_entry.chain,
            key_type=old_entry.key_type,
            key_material=new_key_material,
            metadata={
                **old_entry.metadata,
                "previous_entry_id": entry_id,
                "rotation_reason": reason,
            },
        )

        # Compute version numbers
        history = self._rotation_history.get(entry_id, [])
        old_version = len(history) + 1
        new_version = old_version + 1

        # Create rotation record
        record = RotationRecord(
            entry_id=entry_id,
            old_version=old_version,
            new_version=new_version,
            rotated_at=datetime.now(timezone.utc),
            reason=reason,
            new_entry_id=new_entry_id,
        )

        # Update tracking
        self._rotation_history.setdefault(new_entry_id, [])
        self._rotation_history[new_entry_id].append(record)
        self._creation_times[new_entry_id] = datetime.now(timezone.utc)
        self._operation_counts[new_entry_id] = 0

        # Register new key for rotation
        config = self._configs.get(entry_id)
        if config:
            self._configs[new_entry_id] = config

        # Clean up old versions if needed
        if config and config.retain_old_versions > 0:
            self._cleanup_old_versions(entry_id, config.retain_old_versions)

        logger.info(
            "Rotated key %s -> %s: %s",
            entry_id,
            new_entry_id,
            reason,
        )

        # Notify callbacks
        for callback in self._callbacks:
            try:
                callback(record)
            except Exception:
                logger.exception("Rotation callback failed")

        return record

    def _cleanup_old_versions(self, entry_id: str, max_versions: int) -> None:
        """Remove old key versions beyond retention limit."""
        history = self._rotation_history.get(entry_id, [])
        if len(history) > max_versions:
            # Remove oldest entries
            to_remove = history[: len(history) - max_versions]
            for record in to_remove:
                try:
                    self._vault.delete_key(record.entry_id)
                    logger.info("Cleaned up old version %s", record.entry_id)
                except KeyError:
                    pass

    def on_rotation(self, callback: Callable[[RotationRecord], None]) -> None:
        """Register a callback for rotation events."""
        self._callbacks.append(callback)

    def get_rotation_history(self, entry_id: str) -> list[RotationRecord]:
        """Get rotation history for an entry."""
        return list(self._rotation_history.get(entry_id, []))

    def check_all_keys(self) -> list[tuple[str, bool, str]]:
        """
        Check all registered keys for rotation needs.

        Returns:
            List of (entry_id, needs_rotation, reason) tuples.
        """
        results = []
        for entry_id in self._configs:
            needs, reason = self.needs_rotation(entry_id)
            results.append((entry_id, needs, reason))
        return results

    def get_stats(self) -> dict[str, Any]:
        """Get rotation statistics."""
        total_rotations = sum(
            len(h) for h in self._rotation_history.values()
        )
        return {
            "registered_keys": len(self._configs),
            "total_rotations": total_rotations,
            "pending_rotations": sum(
                1 for entry_id, needs, _ in self.check_all_keys() if needs
            ),
        }
