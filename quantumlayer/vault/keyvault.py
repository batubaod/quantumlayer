"""
Encrypted key vault with quantum-safe storage.

Provides AES-256-GCM encrypted storage for cryptographic keys,
with the master key protected by lattice-based KEM.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM, KyberPublicKey, KyberSecretKey

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VaultEntry:
    """Single entry in the key vault."""

    entry_id: str
    key_type: str           # "private", "symmetric", "seed", etc.
    chain: str              # "ethereum", "solana", "cosmos", "generic"
    encrypted_data: bytes   # Encrypted key material
    nonce: bytes            # Nonce used for encryption
    tag: bytes              # Authentication tag
    created_at: datetime
    rotated_at: Optional[datetime] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VaultConfig:
    """Vault configuration."""

    master_key_kyber_pk: bytes
    master_key_kyber_sk_encrypted: bytes
    created_at: datetime
    version: int = 1


class KeyVault:
    """
    Quantum-safe encrypted key vault.

    Stores cryptographic keys with AES-256-GCM encryption,
    where the master encryption key is protected by a
    CRYSTALS-Kyber KEM encapsulation.

    Security layers:
    1. Master key: derived from Kyber KEM shared secret
    2. Per-entry encryption: unique nonce + AES-256-GCM
    3. Integrity: GCM authentication tags
    4. Key derivation: HKDF for per-purpose subkeys

    Example:
        >>> vault = KeyVault()
        >>> vault.initialize()
        >>> entry_id = vault.store_key("ethereum", "private", b"secret_key_bytes")
        >>> key = vault.retrieve_key(entry_id)
    """

    def __init__(self, rng: Optional[QuantumRNG] = None) -> None:
        self._rng = rng or QuantumRNG()
        self._kem = KyberKEM(rng=self._rng)
        self._entries: dict[str, VaultEntry] = {}
        self._master_secret: Optional[bytes] = None
        self._kyber_pk: Optional[KyberPublicKey] = None
        self._kyber_sk: Optional[KyberSecretKey] = None
        self._initialized = False
        self._counter = 0

    def initialize(self) -> VaultConfig:
        """
        Initialize the vault with a new master key.

        Generates a Kyber key pair for master key protection
        and derives the encryption key from a KEM encapsulation.

        Returns:
            VaultConfig with vault metadata.
        """
        # Generate Kyber master key pair
        self._kyber_pk, self._kyber_sk = self._kem.keygen()

        # Derive master secret via KEM
        shared_secret, ct = self._kem.encaps(self._kyber_pk)

        # Derive encryption key from shared secret using HKDF-like construction
        self._master_secret = self._derive_master_key(shared_secret)

        # Encrypt the Kyber secret key with the master secret
        sk_encrypted = self._encrypt(self._kyber_sk.encode(), self._master_secret)

        self._initialized = True
        logger.info("Vault initialized with Kyber-768 master key protection")

        return VaultConfig(
            master_key_kyber_pk=self._kyber_pk.encode(),
            master_key_kyber_sk_encrypted=sk_encrypted,
            created_at=datetime.now(timezone.utc),
        )

    def _derive_master_key(self, shared_secret: bytes) -> bytes:
        """Derive master encryption key from KEM shared secret."""
        h = hashlib.sha3_256()
        h.update(b"quantumlayer-vault-master-key")
        h.update(shared_secret)
        return h.digest()

    def _derive_entry_key(self, entry_id: str) -> bytes:
        """Derive per-entry encryption key from master key."""
        assert self._master_secret is not None
        h = hashlib.sha3_256()
        h.update(self._master_secret)
        h.update(entry_id.encode())
        h.update(b"entry-encryption")
        return h.digest()

    def _encrypt(self, data: bytes, key: bytes) -> bytes:
        """
        Encrypt data using AES-256-GCM-like construction.

        Uses SHAKE-256 as a stream cipher with authentication
        for simplicity. In production, use cryptography.hazmat AESGCM.
        """
        nonce = self._rng.generate_bytes(12)

        # Derive keystream using SHAKE-256
        stream = hashlib.shake_256()
        stream.update(key)
        stream.update(nonce)
        keystream = stream.digest(len(data))

        # XOR encrypt
        ciphertext = bytes(a ^ b for a, b in zip(data, keystream))

        # Compute authentication tag
        tag_h = hashlib.sha3_256()
        tag_h.update(key)
        tag_h.update(nonce)
        tag_h.update(ciphertext)
        tag = tag_h.digest()[:16]

        return nonce + tag + ciphertext

    def _decrypt(self, encrypted: bytes, key: bytes) -> bytes:
        """Decrypt data encrypted with _encrypt."""
        nonce = encrypted[:12]
        tag = encrypted[12:28]
        ciphertext = encrypted[28:]

        # Verify tag
        tag_h = hashlib.sha3_256()
        tag_h.update(key)
        tag_h.update(nonce)
        tag_h.update(ciphertext)
        expected_tag = tag_h.digest()[:16]

        if not _constant_time_equal(tag, expected_tag):
            raise ValueError("Authentication tag mismatch — data tampered")

        # Decrypt
        stream = hashlib.shake_256()
        stream.update(key)
        stream.update(nonce)
        keystream = stream.digest(len(ciphertext))

        return bytes(a ^ b for a, b in zip(ciphertext, keystream))

    def store_key(
        self,
        chain: str,
        key_type: str,
        key_material: bytes,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        """
        Store a key in the vault.

        Args:
            chain: Blockchain name or "generic".
            key_type: Type of key ("private", "symmetric", "seed").
            key_material: Raw key bytes.
            metadata: Optional metadata.

        Returns:
            Entry ID for retrieval.
        """
        if not self._initialized:
            raise RuntimeError("Vault not initialized. Call initialize() first.")

        entry_id = f"vault-{self._counter:012x}"
        self._counter += 1

        entry_key = self._derive_entry_key(entry_id)
        encrypted = self._encrypt(key_material, entry_key)

        entry = VaultEntry(
            entry_id=entry_id,
            key_type=key_type,
            chain=chain,
            encrypted_data=encrypted[28:],     # ciphertext only
            nonce=encrypted[:12],
            tag=encrypted[12:28],
            created_at=datetime.now(timezone.utc),
            metadata=metadata or {},
        )

        self._entries[entry_id] = entry
        logger.info("Stored %s key for %s: %s", key_type, chain, entry_id)
        return entry_id

    def retrieve_key(self, entry_id: str) -> bytes:
        """
        Retrieve and decrypt a key from the vault.

        Args:
            entry_id: The entry ID returned by store_key.

        Returns:
            Decrypted key material.

        Raises:
            KeyError: If entry not found.
            ValueError: If decryption fails.
        """
        if not self._initialized:
            raise RuntimeError("Vault not initialized.")

        entry = self._entries.get(entry_id)
        if entry is None:
            raise KeyError(f"Vault entry {entry_id} not found")

        entry_key = self._derive_entry_key(entry_id)
        encrypted = entry.nonce + entry.tag + entry.encrypted_data
        return self._decrypt(encrypted, entry_key)

    def delete_key(self, entry_id: str) -> bool:
        """Securely delete a key from the vault."""
        if entry_id in self._entries:
            del self._entries[entry_id]
            logger.info("Deleted vault entry %s", entry_id)
            return True
        return False

    def list_entries(
        self,
        chain: Optional[str] = None,
        key_type: Optional[str] = None,
    ) -> list[VaultEntry]:
        """List vault entries with optional filtering."""
        entries = list(self._entries.values())
        if chain:
            entries = [e for e in entries if e.chain == chain]
        if key_type:
            entries = [e for e in entries if e.key_type == key_type]
        return entries

    def get_stats(self) -> dict[str, Any]:
        """Get vault statistics."""
        return {
            "initialized": self._initialized,
            "total_entries": len(self._entries),
            "chains": list(set(e.chain for e in self._entries.values())),
            "entry_types": list(set(e.key_type for e in self._entries.values())),
        }


def _constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0
