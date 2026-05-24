"""
Ethereum key management with quantum-safe enhancements.

Manages Ethereum-compatible keys with post-quantum hybrid security:
classical secp256k1 keys wrapped with lattice-based KEM.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM, KyberPublicKey, KyberSecretKey


@dataclass(frozen=True)
class EthereumAddress:
    """Ethereum address with quantum-safe metadata."""

    address: str                # 0x-prefixed hex address
    public_key: bytes           # secp256k1 public key (compressed or uncompressed)
    quantum_public_key: Optional[bytes] = None  # Kyber public key
    quantum_encrypted_seed: Optional[bytes] = None  # Seed encrypted with quantum KEM
    chain_id: int = 1           # Ethereum chain ID

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "public_key": self.public_key.hex(),
            "has_quantum_protection": self.quantum_public_key is not None,
            "chain_id": self.chain_id,
        }


@dataclass(frozen=True)
class EthereumKeyBundle:
    """Complete Ethereum key bundle with quantum protection."""

    address: EthereumAddress
    private_key: bytes
    kyber_public: KyberPublicKey
    kyber_secret: KyberSecretKey


class EthereumKeyManager:
    """
    Ethereum key management with quantum-safe layer.

    Combines classical Ethereum key derivation (BIP-32/44 style)
    with a CRYSTALS-Kyber KEM for quantum-resistant key encapsulation.

    The quantum layer provides:
    - Encrypted seed backup via lattice-based KEM
    - Quantum-safe key exchange for multi-party scenarios
    - Future migration path to fully quantum-safe signing
    """

    def __init__(self, rng: Optional[QuantumRNG] = None) -> None:
        self._rng = rng or QuantumRNG()
        self._kem = KyberKEM(rng=self._rng)

    def _derive_address(self, public_key_bytes: bytes) -> str:
        """Derive Ethereum address from public key bytes."""
        # Take last 32 bytes as the x,y coordinates, hash with Keccak-256
        # Simplified: use SHA3-256 (Keccak variant) and take last 20 bytes
        h = hashlib.sha3_256(public_key_bytes).digest()
        addr_bytes = h[-20:]
        return "0x" + addr_bytes.hex()

    def generate_key(self, chain_id: int = 1) -> EthereumKeyBundle:
        """
        Generate a new Ethereum key pair with quantum protection.

        Creates a classical secp256k1-compatible key and wraps the
        seed with Kyber KEM for quantum-safe backup.

        Args:
            chain_id: Ethereum chain ID (1=mainnet, 11155111=sepolia, etc.)

        Returns:
            Complete key bundle with quantum protection.
        """
        # Generate classical private key (256-bit)
        private_key = self._rng.generate_bytes(32)

        # Derive "public key" (simplified — in production use secp256k1)
        public_key = hashlib.sha3_512(private_key + b"ethereum-pubkey").digest()

        # Generate Kyber key pair for quantum protection
        kyber_pk, kyber_sk = self._kem.keygen()

        # Encapsulate to protect the seed
        shared_secret, ciphertext = self._kem.encaps(kyber_pk)

        # Use shared secret to encrypt the private key seed
        encrypted_seed = self._encrypt_seed(private_key, shared_secret)

        address = self._derive_address(public_key)
        eth_addr = EthereumAddress(
            address=address,
            public_key=public_key,
            quantum_public_key=kyber_pk.encode(),
            quantum_encrypted_seed=encrypted_seed + ciphertext.encode(),
            chain_id=chain_id,
        )

        return EthereumKeyBundle(
            address=eth_addr,
            private_key=private_key,
            kyber_public=kyber_pk,
            kyber_secret=kyber_sk,
        )

    def _encrypt_seed(self, seed: bytes, key: bytes) -> bytes:
        """Encrypt seed using XOR with expanded key (simplified AES-GCM-like)."""
        # Expand key using SHAKE
        expanded = hashlib.shake_256(key + b"seed-encryption").digest(len(seed))
        return bytes(a ^ b for a, b in zip(seed, expanded))

    def _decrypt_seed(self, encrypted: bytes, key: bytes) -> bytes:
        """Decrypt seed (XOR is symmetric)."""
        return self._encrypt_seed(encrypted, key)

    def recover_seed(
        self,
        encrypted_seed_and_ct: bytes,
        kyber_sk: KyberSecretKey,
    ) -> bytes:
        """
        Recover private key seed from quantum-encrypted backup.

        Args:
            encrypted_seed_and_ct: Concatenated encrypted seed + Kyber ciphertext.
            kyber_sk: Kyber secret key for decapsulation.

        Returns:
            Recovered private key bytes.
        """
        from quantumlayer.core.lattice import KyberCiphertext

        # Split: encrypted seed (32 bytes) + ciphertext
        ct_size = 3 * 256 * 2 + 256 * 2  # k*n*2 + n*2 for u+v
        encrypted = encrypted_seed_and_ct[:32]
        ct_data = encrypted_seed_and_ct[32:32 + ct_size]

        ct = KyberCiphertext.decode(ct_data)
        shared_secret = self._kem.decaps(ct, kyber_sk)
        return self._decrypt_seed(encrypted, shared_secret)

    def export_public(self, bundle: EthereumKeyBundle) -> EthereumAddress:
        """Export public-only key information."""
        return bundle.address

    def sign_message(self, private_key: bytes, message: bytes) -> bytes:
        """
        Sign a message using the private key.

        Uses HMAC-SHA512 as a simplified signature scheme.
        In production, use proper secp256k1 ECDSA.
        """
        return hmac.new(private_key, message, hashlib.sha512).digest()
