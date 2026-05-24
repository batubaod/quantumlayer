"""
Multi-chain registry for unified key management.

Provides a central registry to manage keys across Ethereum, Solana,
and Cosmos chains with consistent quantum-safe protection.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from quantumlayer.chains.ethereum import EthereumKeyBundle, EthereumKeyManager
from quantumlayer.chains.solana import SolanaKeyBundle, SolanaKeyManager
from quantumlayer.chains.cosmos import CosmosKeyBundle, CosmosKeyManager
from quantumlayer.core.entropy import QuantumRNG

logger = logging.getLogger(__name__)


class ChainType(str, Enum):
    """Supported blockchain networks."""
    ETHEREUM = "ethereum"
    SOLANA = "solana"
    COSMOS = "cosmos"


@dataclass
class KeyRecord:
    """Record of a managed key in the registry."""

    key_id: str                     # Unique identifier
    chain: ChainType
    address: str                    # Chain-specific address
    public_key: bytes
    has_quantum_protection: bool
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)
    rotation_count: int = 0
    is_active: bool = True


class ChainRegistry:
    """
    Multi-chain key registry with quantum-safe management.

    Centralizes key generation, storage references, and lifecycle
    management across Ethereum, Solana, and Cosmos chains.

    Example:
        >>> registry = ChainRegistry()
        >>> eth_key = registry.generate_key(ChainType.ETHEREUM)
        >>> sol_key = registry.generate_key(ChainType.SOLANA)
        >>> registry.list_keys()
    """

    def __init__(self, rng: Optional[QuantumRNG] = None) -> None:
        self._rng = rng or QuantumRNG()
        self._eth_manager = EthereumKeyManager(rng=self._rng)
        self._sol_manager = SolanaKeyManager(rng=self._rng)
        self._cosmos_manager = CosmosKeyManager(rng=self._rng)
        self._keys: dict[str, KeyRecord] = {}
        self._key_bundles: dict[str, Any] = {}  # Stores actual key material
        self._counter = 0

    def _generate_id(self) -> str:
        """Generate unique key ID."""
        self._counter += 1
        return f"ql-{self._counter:08x}"

    def generate_key(
        self,
        chain: ChainType,
        **kwargs: Any,
    ) -> KeyRecord:
        """
        Generate a new key pair for the specified chain.

        Args:
            chain: Target blockchain.
            **kwargs: Chain-specific options (e.g., chain_id for Ethereum).

        Returns:
            KeyRecord with key metadata.
        """
        key_id = self._generate_id()

        if chain == ChainType.ETHEREUM:
            bundle = self._eth_manager.generate_key(
                chain_id=kwargs.get("chain_id", 1),
            )
            record = KeyRecord(
                key_id=key_id,
                chain=chain,
                address=bundle.address.address,
                public_key=bundle.address.public_key,
                has_quantum_protection=True,
                metadata={"chain_id": kwargs.get("chain_id", 1)},
            )
            self._key_bundles[key_id] = bundle

        elif chain == ChainType.SOLANA:
            bundle = self._sol_manager.generate_key()
            record = KeyRecord(
                key_id=key_id,
                chain=chain,
                address=bundle.address.address,
                public_key=bundle.address.public_key,
                has_quantum_protection=True,
            )
            self._key_bundles[key_id] = bundle

        elif chain == ChainType.COSMOS:
            bundle = self._cosmos_manager.generate_key(
                prefix=kwargs.get("prefix", "cosmos"),
            )
            record = KeyRecord(
                key_id=key_id,
                chain=chain,
                address=bundle.address.address,
                public_key=bundle.address.public_key,
                has_quantum_protection=True,
                metadata={"prefix": kwargs.get("prefix", "cosmos")},
            )
            self._key_bundles[key_id] = bundle

        else:
            raise ValueError(f"Unsupported chain: {chain}")

        self._keys[key_id] = record
        logger.info(
            "Generated %s key %s: %s",
            chain.value,
            key_id,
            record.address,
        )
        return record

    def get_key(self, key_id: str) -> Optional[KeyRecord]:
        """Get key record by ID."""
        return self._keys.get(key_id)

    def get_bundle(self, key_id: str) -> Any:
        """Get key bundle (includes private key material)."""
        return self._key_bundles.get(key_id)

    def list_keys(
        self,
        chain: Optional[ChainType] = None,
        active_only: bool = True,
    ) -> list[KeyRecord]:
        """
        List all registered keys.

        Args:
            chain: Optional filter by chain type.
            active_only: Only return active keys.

        Returns:
            List of KeyRecord objects.
        """
        records = list(self._keys.values())
        if chain:
            records = [r for r in records if r.chain == chain]
        if active_only:
            records = [r for r in records if r.is_active]
        return records

    def deactivate_key(self, key_id: str) -> bool:
        """Deactivate a key (soft delete)."""
        record = self._keys.get(key_id)
        if record:
            record.is_active = False
            logger.info("Deactivated key %s", key_id)
            return True
        return False

    def get_stats(self) -> dict[str, Any]:
        """Get registry statistics."""
        total = len(self._keys)
        active = sum(1 for r in self._keys.values() if r.is_active)
        by_chain = {}
        for r in self._keys.values():
            by_chain[r.chain.value] = by_chain.get(r.chain.value, 0) + 1

        return {
            "total_keys": total,
            "active_keys": active,
            "by_chain": by_chain,
            "all_quantum_protected": all(
                r.has_quantum_protection for r in self._keys.values()
            ),
        }
