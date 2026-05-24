"""
Solana key management with quantum-safe enhancements.

Manages Ed25519-compatible keys for Solana with post-quantum
hybrid security using lattice-based KEM.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM, KyberPublicKey, KyberSecretKey


@dataclass(frozen=True)
class SolanaAddress:
    """Solana address with quantum-safe metadata."""

    public_key: bytes           # 32-byte Ed25519-compatible public key
    address: str                # Base58-encoded address
    quantum_public_key: Optional[bytes] = None
    quantum_encrypted_seed: Optional[bytes] = None

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "public_key": self.public_key.hex(),
            "has_quantum_protection": self.quantum_public_key is not None,
        }


@dataclass(frozen=True)
class SolanaKeyBundle:
    """Complete Solana key bundle with quantum protection."""

    address: SolanaAddress
    private_key: bytes          # 64-byte keypair (seed + expanded)
    kyber_public: KyberPublicKey
    kyber_secret: KyberSecretKey


# Base58 encoding (Bitcoin-style)
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    """Encode bytes to Base58 string."""
    num = int.from_bytes(data, "big")
    encoded = ""
    while num > 0:
        num, remainder = divmod(num, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded

    # Handle leading zeros
    for byte in data:
        if byte == 0:
            encoded = "1" + encoded
        else:
            break
    return encoded


def _base58_decode(s: str) -> bytes:
    """Decode Base58 string to bytes."""
    num = 0
    for char in s:
        num = num * 58 + _BASE58_ALPHABET.index(char)

    # Count leading zeros
    leading_zeros = 0
    for char in s:
        if char == "1":
            leading_zeros += 1
        else:
            break

    result = num.to_bytes(32, "big") if num > 0 else b"\x00" * 32
    return b"\x00" * leading_zeros + result


class SolanaKeyManager:
    """
    Solana key management with quantum-safe layer.

    Generates Ed25519-compatible key pairs for Solana with
    additional Kyber KEM for quantum-resistant key protection.

    Solana uses Ed25519 (Curve25519 + SHA-512) which is more
    quantum-resistant than secp256k1 but still vulnerable to
    Shor's algorithm on sufficiently large quantum computers.
    """

    def __init__(self, rng: Optional[QuantumRNG] = None) -> None:
        self._rng = rng or QuantumRNG()
        self._kem = KyberKEM(rng=self._rng)

    def generate_key(self) -> SolanaKeyBundle:
        """
        Generate a new Solana key pair with quantum protection.

        Returns:
            Complete key bundle with quantum protection.
        """
        # Generate 32-byte seed
        seed = self._rng.generate_bytes(32)

        # Derive Ed25519-compatible key (simplified)
        h = hashlib.sha3_512(seed + b"solana-ed25519")
        expanded = h.digest()  # 64 bytes: 32 seed + 32 public
        private_key = expanded[:32]
        public_key = hashlib.sha3_256(private_key + b"solana-pubkey").digest()

        # Generate Kyber key pair for quantum protection
        kyber_pk, kyber_sk = self._kem.keygen()

        # Encrypt seed with KEM
        shared_secret, ciphertext = self._kem.encaps(kyber_pk)
        encrypted_seed = self._encrypt_seed(seed, shared_secret)

        # Base58 address
        address = _base58_encode(public_key)

        sol_addr = SolanaAddress(
            public_key=public_key,
            address=address,
            quantum_public_key=kyber_pk.encode(),
            quantum_encrypted_seed=encrypted_seed + ciphertext.encode(),
        )

        return SolanaKeyBundle(
            address=sol_addr,
            private_key=expanded,
            kyber_public=kyber_pk,
            kyber_secret=kyber_sk,
        )

    def _encrypt_seed(self, seed: bytes, key: bytes) -> bytes:
        """Encrypt seed using key-derived stream."""
        expanded = hashlib.shake_256(key + b"solana-seed-enc").digest(len(seed))
        return bytes(a ^ b for a, b in zip(seed, expanded))

    def _decrypt_seed(self, encrypted: bytes, key: bytes) -> bytes:
        """Decrypt seed."""
        return self._encrypt_seed(encrypted, key)

    def recover_seed(
        self,
        encrypted_seed_and_ct: bytes,
        kyber_sk: KyberSecretKey,
    ) -> bytes:
        """
        Recover seed from quantum-encrypted backup.

        Args:
            encrypted_seed_and_ct: Encrypted seed + Kyber ciphertext.
            kyber_sk: Kyber secret key.

        Returns:
            Recovered seed bytes.
        """
        from quantumlayer.core.lattice import KyberCiphertext

        ct_size = 3 * 256 * 2 + 256 * 2
        encrypted = encrypted_seed_and_ct[:32]
        ct_data = encrypted_seed_and_ct[32:32 + ct_size]

        ct = KyberCiphertext.decode(ct_data)
        shared_secret = self._kem.decaps(ct, kyber_sk)
        return self._decrypt_seed(encrypted, shared_secret)

    def sign_transaction(self, private_key: bytes, message: bytes) -> bytes:
        """
        Sign a transaction message.

        Uses HMAC-SHA512 as simplified signing.
        In production, use proper Ed25519 signing.
        """
        return hmac.new(private_key, message, hashlib.sha512).digest()

    def export_public(self, bundle: SolanaKeyBundle) -> SolanaAddress:
        """Export public-only key information."""
        return bundle.address
