"""
Quantum-safe entropy source using multiple CSPRNG backends.

Provides cryptographically secure random number generation suitable
for post-quantum cryptographic key material.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

import numpy as np


@dataclass(frozen=True)
class EntropyPool:
    """State of the entropy mixing pool."""

    pool_a: bytes = field(default_factory=lambda: os.urandom(64))
    pool_b: bytes = field(default_factory=lambda: os.urandom(64))
    counter: int = 0


class QuantumRNG:
    """
    Quantum-safe random number generator.

    Combines multiple entropy sources using HKDF-style mixing to produce
    output indistinguishable from uniform random. Uses SHA3-512 as the
    mixing function and os.urandom as the hardware entropy source.
    """

    def __init__(self, seed: Optional[bytes] = None) -> None:
        """Initialize the RNG with optional seed material."""
        self._pool = EntropyPool()
        self._reseed_counter: int = 0
        self._reseed_interval: int = 1024
        if seed:
            self._mix(seed)

    def _mix(self, data: bytes) -> None:
        """Mix additional entropy into the pool."""
        h = hashlib.sha3_512()
        h.update(self._pool.pool_a)
        h.update(data)
        h.update(struct.pack("<Q", self._pool.counter))
        new_a = h.digest()

        h2 = hashlib.sha3_512()
        h2.update(self._pool.pool_b)
        h2.update(new_a)
        new_b = h2.digest()

        object.__setattr__(self._pool, "pool_a", new_a)
        object.__setattr__(self._pool, "pool_b", new_b)
        object.__setattr__(self._pool, "counter", self._pool.counter + 1)

    def _reseed(self) -> None:
        """Reseed from OS entropy."""
        self._mix(os.urandom(64))
        self._mix(struct.pack("<d", time.monotonic()))
        self._reseed_counter = 0

    def generate_bytes(self, n: int) -> bytes:
        """
        Generate n cryptographically secure random bytes.

        Args:
            n: Number of bytes to generate.

        Returns:
            Cryptographically secure random bytes.
        """
        if self._reseed_counter >= self._reseed_interval:
            self._reseed()

        # Mix in OS entropy each call
        self._mix(os.urandom(32))

        # Generate output using SHAKE-256 (XOF)
        out = hashlib.shake_256()
        out.update(self._pool.pool_a)
        out.update(self._pool.pool_b)
        out.update(struct.pack("<Q", self._pool.counter))
        result = out.digest(n)

        self._reseed_counter += 1
        return result

    def generate_int(self, low: int, high: int) -> int:
        """
        Generate a random integer in [low, high].

        Uses rejection sampling to avoid modular bias.

        Args:
            low: Lower bound (inclusive).
            high: Upper bound (inclusive).

        Returns:
            Uniformly distributed random integer.
        """
        if low > high:
            raise ValueError(f"low ({low}) must be <= high ({high})")
        if low == high:
            return low

        range_size = high - low + 1
        byte_len = (range_size.bit_length() + 7) // 8
        mask = (1 << (byte_len * 8)) - 1

        while True:
            buf = self.generate_bytes(byte_len)
            val = int.from_bytes(buf, "big") & mask
            if val < range_size:
                return low + val

    def generate_polynomial(self, degree: int, modulus: int) -> np.ndarray:
        """
        Generate a random polynomial of given degree with coefficients in [0, modulus).

        Args:
            degree: Polynomial degree (number of coefficients - 1).
            modulus: Coefficient modulus.

        Returns:
            numpy array of polynomial coefficients.
        """
        coefficients = np.array(
            [self.generate_int(0, modulus - 1) for _ in range(degree + 1)],
            dtype=np.int64,
        )
        return coefficients

    def generate_noise(self, degree: int, eta: int) -> np.ndarray:
        """
        Generate a centered binomial noise polynomial.

        Samples from a centered binomial distribution with parameter eta,
        suitable for lattice-based cryptography.

        Args:
            degree: Polynomial degree.
            eta: Binomial parameter (small positive integer).

        Returns:
            Noise polynomial coefficients centered around 0.
        """
        coeffs = np.zeros(degree, dtype=np.int64)
        for i in range(degree):
            # Centered binomial distribution: sum of eta uniform bits minus sum of eta uniform bits
            a = sum(self.generate_int(0, 1) for _ in range(eta))
            b = sum(self.generate_int(0, 1) for _ in range(eta))
            coeffs[i] = a - b
        return coeffs

    def generate_salt(self, length: int = 32) -> bytes:
        """Generate a random salt value."""
        return self.generate_bytes(length)

    def generate_nonce(self, length: int = 12) -> bytes:
        """Generate a random nonce."""
        return self.generate_bytes(length)

    @staticmethod
    def from_password(password: str, salt: Optional[bytes] = None) -> QuantumRNG:
        """
        Create an RNG seeded from a password using PBKDF2.

        Args:
            password: User password.
            salt: Optional salt (random if not provided).

        Returns:
            Seeded QuantumRNG instance.
        """
        if salt is None:
            salt = os.urandom(32)
        key = hashlib.pbkdf2_hmac("sha3_512", password.encode(), salt, iterations=100_000)
        return QuantumRNG(seed=key + salt)
