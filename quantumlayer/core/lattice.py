"""
CRYSTALS-Kyber-inspired lattice-based Key Encapsulation Mechanism (KEM).

Implements polynomial arithmetic over the ring Z_q[X]/(X^n + 1) with
Number Theoretic Transform (NTT) multiplication, IND-CPA secure encryption,
and Fujisaki-Okamoto transform for IND-CCA2 security.

This is a pedagogical implementation parameterized for Kyber-768 security level.
NOT audited for production use — use liboqs/CRYSTALS-Kyber reference for real deployments.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

import numpy as np

from quantumlayer.core.entropy import QuantumRNG


# --- Kyber Parameters (Kyber-768) ---
KYBER_N = 256          # Polynomial ring dimension
KYBER_K = 3            # Module rank
KYBER_Q = 3329         # Modulus
KYBER_ETA1 = 2         # Noise parameter for secret/error
KYBER_ETA2 = 2         # Noise parameter for encryption
KYBER_DU = 10          # Compression bits for u
KYBER_DV = 4           # Compression bits for v


@dataclass(frozen=True)
class KyberPublicKey:
    """Kyber public key: (A*t + e, t) encoded."""

    rho: bytes          # 32-byte seed for matrix A
    t_hat: np.ndarray   # Compressed public vector (k, n) in NTT domain
    k: int
    n: int
    q: int

    def encode(self) -> bytes:
        """Serialize the public key to bytes."""
        parts = [self.rho, self.t_hat.astype(np.uint16).tobytes()]
        return b"".join(parts)

    @staticmethod
    def decode(data: bytes, k: int = KYBER_K, n: int = KYBER_N) -> KyberPublicKey:
        """Deserialize a public key from bytes."""
        rho = data[:32]
        t_bytes = data[32:]
        t_hat = np.frombuffer(t_bytes, dtype=np.uint16).reshape(k, n).astype(np.int64)
        return KyberPublicKey(rho=rho, t_hat=t_hat, k=k, n=n, q=KYBER_Q)


@dataclass(frozen=True)
class KyberSecretKey:
    """Kyber secret key: small polynomial vector s."""

    s_hat: np.ndarray   # Secret vector in NTT domain (k, n)
    pk_encoded: bytes   # Encoded public key (for FO transform)
    k: int
    n: int

    def encode(self) -> bytes:
        """Serialize the secret key."""
        return self.s_hat.astype(np.int16).tobytes() + self.pk_encoded

    @staticmethod
    def decode(data: bytes, k: int = KYBER_K, n: int = KYBER_N) -> KyberSecretKey:
        """Deserialize a secret key."""
        s_size = k * n * 2  # int16
        s_hat = np.frombuffer(data[:s_size], dtype=np.int16).astype(np.int64).reshape(k, n)
        pk_encoded = data[s_size:]
        return KyberSecretKey(s_hat=s_hat, pk_encoded=pk_encoded, k=k, n=n)


@dataclass(frozen=True)
class KyberCiphertext:
    """Kyber ciphertext: (compressed u, compressed v)."""

    u: np.ndarray       # Encrypted polynomial vector (k, n)
    v: np.ndarray       # Encrypted polynomial (n,)
    k: int
    n: int

    def encode(self) -> bytes:
        """Serialize ciphertext."""
        return (
            self.u.astype(np.uint16).tobytes()
            + self.v.astype(np.uint16).tobytes()
        )

    @staticmethod
    def decode(data: bytes, k: int = KYBER_K, n: int = KYBER_N) -> KyberCiphertext:
        """Deserialize ciphertext."""
        u_size = k * n * 2
        u = np.frombuffer(data[:u_size], dtype=np.uint16).astype(np.int64).reshape(k, n)
        v = np.frombuffer(data[u_size:], dtype=np.uint16).astype(np.int64).reshape(n)
        return KyberCiphertext(u=u, v=v, k=k, n=n)


class _NTTHelper:
    """Number Theoretic Transform helper for polynomial multiplication."""

    # Precomputed zeta values for NTT (primitive 512-th root of unity mod 3329)
    _ZETA = 17
    _N = KYBER_N
    _Q = KYBER_Q

    @classmethod
    def _bit_reverse(cls, n: int, bits: int) -> int:
        result = 0
        for _ in range(bits):
            result = (result << 1) | (n & 1)
            n >>= 1
        return result

    @classmethod
    def ntt(cls, f: np.ndarray) -> np.ndarray:
        """
        Forward Number Theoretic Transform.

        Maps polynomial from coefficient to NTT representation
        for efficient multiplication mod (X^256 + 1).
        """
        n = cls._N
        q = cls._Q
        f_hat = f.copy().astype(np.int64) % q
        bits = 8  # log2(256)

        # Bit-reversal permutation
        for i in range(n):
            j = cls._bit_reverse(i, bits)
            if i < j:
                f_hat[i], f_hat[j] = f_hat[j], f_hat[i]

        # Cooley-Tukey butterfly
        length = 2
        m = n // 2
        while length <= n:
            half = length // 2
            for start in range(0, n, length):
                zeta_exp = m + start // length
                w = pow(cls._ZETA, zeta_exp, q)
                for j in range(start, start + half):
                    t = (w * f_hat[j + half]) % q
                    f_hat[j + half] = (f_hat[j] - t) % q
                    f_hat[j] = (f_hat[j] + t) % q
            length *= 2
            m //= 2

        return f_hat

    @classmethod
    def inv_ntt(cls, f_hat: np.ndarray) -> np.ndarray:
        """
        Inverse Number Theoretic Transform.

        Maps polynomial from NTT representation back to coefficient form.
        """
        n = cls._N
        q = cls._Q
        f = f_hat.copy().astype(np.int64) % q

        # Gentleman-Sande butterfly (inverse)
        length = n
        m = 1
        while length >= 2:
            half = length // 2
            for start in range(0, n, length):
                zeta_exp = m + start // length
                w = pow(cls._ZETA, zeta_exp, q)
                for j in range(start, start + half):
                    t = f[j]
                    f[j] = (t + f[j + half]) % q
                    f[j + half] = (w * (f[j + half] - t)) % q
            length //= 2
            m *= 2

        # Multiply by n^{-1}
        n_inv = pow(n, q - 2, q)  # Fermat's little theorem
        f = (f * n_inv) % q

        # Bit-reverse
        bits = 8
        result = np.zeros(n, dtype=np.int64)
        for i in range(n):
            j = cls._bit_reverse(i, bits)
            result[j] = f[i]

        return result

    @classmethod
    def poly_mul_ntt(cls, a_hat: np.ndarray, b_hat: np.ndarray) -> np.ndarray:
        """Pointwise multiplication in NTT domain."""
        return (a_hat * b_hat) % cls._Q

    @classmethod
    def poly_add(cls, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Polynomial addition mod q."""
        return (a + b) % cls._Q

    @classmethod
    def poly_sub(cls, a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Polynomial subtraction mod q."""
        return (a - b) % cls._Q


class KyberKEM:
    """
    CRYSTALS-Kyber-inspired Key Encapsulation Mechanism.

    Implements IND-CCA2 secure public-key encryption based on the
    Module Learning With Errors (MLWE) problem. The FO transform
    converts IND-CPA encryption to IND-CCA2 security.

    Parameters default to Kyber-768:
        - n=256, k=3, q=3329
        - ETA1=ETA2=2 (noise distribution)
        - 256-bit shared secret

    Example:
        >>> kem = KyberKEM()
        >>> pk, sk = kem.keygen()
        >>> ss1, ct = kem.encaps(pk)
        >>> ss2 = kem.decaps(ct, sk)
        >>> assert ss1 == ss2
    """

    def __init__(
        self,
        n: int = KYBER_N,
        k: int = KYBER_K,
        q: int = KYBER_Q,
        eta1: int = KYBER_ETA1,
        eta2: int = KYBER_ETA2,
        rng: Optional[QuantumRNG] = None,
    ) -> None:
        self._n = n
        self._k = k
        self._q = q
        self._eta1 = eta1
        self._eta2 = eta2
        self._rng = rng or QuantumRNG()
        self._ntt = _NTTHelper()

    def _sample_noise(self, eta: int, count: int) -> np.ndarray:
        """Sample centered binomial noise vector."""
        polys = []
        for _ in range(count):
            coeffs = self._rng.generate_noise(self._n, eta)
            polys.append(coeffs)
        return np.array(polys, dtype=np.int64)  # shape (count, n)

    def _generate_matrix(self, rho: bytes, k: int, transpose: bool = False) -> list[np.ndarray]:
        """
        Generate pseudorandom matrix A from seed using SHAKE-128.

        Each entry is a polynomial in Z_q[X]/(X^n + 1).
        """
        A = []
        for i in range(k):
            row = []
            for j in range(k):
                ii, jj = (j, i) if transpose else (i, j)
                h = hashlib.shake_128()
                h.update(rho + struct.pack("<BB", ii, jj))
                # Generate n uniform coefficients mod q
                raw = h.digest(self._n * 2)
                coeffs = np.frombuffer(raw, dtype=np.uint16).astype(np.int64) % self._q
                row.append(coeffs)
            A.append(row)
        return A

    def _ntt_vector(self, v: np.ndarray) -> np.ndarray:
        """Apply NTT to each polynomial in a vector."""
        result = np.zeros_like(v)
        for i in range(len(v)):
            result[i] = self._ntt.ntt(v[i])
        return result

    def _inv_ntt_vector(self, v: np.ndarray) -> np.ndarray:
        """Apply inverse NTT to each polynomial in a vector."""
        result = np.zeros_like(v)
        for i in range(len(v)):
            result[i] = self._ntt.inv_ntt(v[i])
        return result

    def keygen(self) -> Tuple[KyberPublicKey, KyberSecretKey]:
        """
        Generate a Kyber key pair.

        Returns:
            (public_key, secret_key) tuple.
        """
        # Generate random seed
        rho = self._rng.generate_bytes(32)
        sigma = self._rng.generate_bytes(32)

        # Derive matrix A from seed
        A_hat = self._generate_matrix(rho, self._k)

        # Sample secret and error vectors from centered binomial distribution
        sigma_rng = QuantumRNG(seed=sigma)
        s = np.array(
            [sigma_rng.generate_noise(self._n, self._eta1) for _ in range(self._k)],
            dtype=np.int64,
        )
        e = np.array(
            [sigma_rng.generate_noise(self._n, self._eta1) for _ in range(self._k)],
            dtype=np.int64,
        )

        # NTT transform
        s_hat = self._ntt_vector(s)
        e_hat = self._ntt_vector(e)

        # t = A*s + e (in NTT domain)
        t_hat = np.zeros((self._k, self._n), dtype=np.int64)
        for i in range(self._k):
            for j in range(self._k):
                t_hat[i] = self._ntt.poly_add(
                    t_hat[i],
                    self._ntt.poly_mul_ntt(A_hat[i][j], s_hat[j]),
                )
            t_hat[i] = self._ntt.poly_add(t_hat[i], e_hat[i])

        pk = KyberPublicKey(rho=rho, t_hat=t_hat, k=self._k, n=self._n, q=self._q)
        pk_bytes = pk.encode()
        sk = KyberSecretKey(s_hat=s_hat, pk_encoded=pk_bytes, k=self._k, n=self._n)
        return pk, sk

    def _encode_message(self, msg: bytes) -> np.ndarray:
        """Encode 32-byte message to polynomial (coefficients in {0,1})."""
        if len(msg) < 32:
            msg = msg.ljust(32, b"\x00")
        bits = []
        for byte in msg[:32]:
            for bit_idx in range(8):
                bits.append((byte >> bit_idx) & 1)
        # Pad to n=256
        coeffs = np.array(bits[:self._n] + [0] * max(0, self._n - len(bits)), dtype=np.int64)
        # Scale: bit * (q//2)
        return (coeffs * (self._q // 2)) % self._q

    def _decode_message(self, poly: np.ndarray) -> bytes:
        """Decode polynomial back to 32-byte message."""
        # Threshold: if coeff closer to q//2 => 1, else => 0
        half_q = self._q / 2
        quarter_q = self._q / 4
        bits = []
        for i in range(min(256, self._n)):
            val = poly[i] % self._q
            if abs(val - half_q) < quarter_q:
                bits.append(1)
            else:
                bits.append(0)

        msg = bytearray(32)
        for byte_idx in range(32):
            for bit_idx in range(8):
                idx = byte_idx * 8 + bit_idx
                if idx < len(bits) and bits[idx]:
                    msg[byte_idx] |= 1 << bit_idx
        return bytes(msg)

    def encaps(self, pk: KyberPublicKey) -> Tuple[bytes, KyberCiphertext]:
        """
        Encapsulate a shared secret using a public key.

        Implements the FO transform for IND-CCA2 security.

        Args:
            pk: Recipient's public key.

        Returns:
            (shared_secret, ciphertext) tuple. shared_secret is 32 bytes.
        """
        # Generate random message
        m = self._rng.generate_bytes(32)

        # Hash for randomness
        h = hashlib.sha3_256()
        h.update(m)
        coins = h.digest()

        # Re-derive matrix A
        A_hat = self._generate_matrix(pk.rho, self._k)

        # Sample encryption randomness
        coins_rng = QuantumRNG(seed=coins)
        r = np.array(
            [coins_rng.generate_noise(self._n, self._eta1) for _ in range(self._k)],
            dtype=np.int64,
        )
        e1 = np.array(
            [coins_rng.generate_noise(self._n, self._eta2) for _ in range(self._k)],
            dtype=np.int64,
        )
        e2 = coins_rng.generate_noise(self._n, self._eta2)

        # NTT transform secret/error
        r_hat = self._ntt_vector(r)

        # Compute u = A^T * r + e1
        u = np.zeros((self._k, self._n), dtype=np.int64)
        for i in range(self._k):
            for j in range(self._k):
                # A^T means we swap indices
                u[i] = self._ntt.poly_add(
                    u[i],
                    self._ntt.poly_mul_ntt(A_hat[j][i], r_hat[j]),
                )
            u[i] = self._ntt.inv_ntt(u[i])
            u[i] = self._ntt.poly_add(u[i], e1[i])

        # Compute v = t^T * r + e2 + Encode(m)
        v = np.zeros(self._n, dtype=np.int64)
        for j in range(self._k):
            v = self._ntt.poly_add(
                v,
                self._ntt.poly_mul_ntt(pk.t_hat[j], r_hat[j]),
            )
        v = self._ntt.inv_ntt(v)
        v = self._ntt.poly_add(v, e2)
        encoded_m = self._encode_message(m)
        v = self._ntt.poly_add(v, encoded_m)

        ct = KyberCiphertext(u=u, v=v, k=self._k, n=self._n)

        # FO transform: shared_secret = H(m || H(ct))
        ct_hash = hashlib.sha3_256(ct.encode()).digest()
        ss_input = m + ct_hash
        shared_secret = hashlib.sha3_256(ss_input).digest()

        return shared_secret, ct

    def decaps(self, ct: KyberCiphertext, sk: KyberSecretKey) -> bytes:
        """
        Decapsulate to recover the shared secret.

        Uses the secret key to decrypt and apply the FO transform
        to verify ciphertext integrity.

        Args:
            ct: The ciphertext.
            sk: The secret key.

        Returns:
            The 32-byte shared secret.
        """
        # Decrypt: m' = v - s^T * u
        product = np.zeros(self._n, dtype=np.int64)
        for j in range(self._k):
            u_ntt = self._ntt.ntt(ct.u[j])
            product = self._ntt.poly_add(
                product,
                self._ntt.poly_mul_ntt(sk.s_hat[j], u_ntt),
            )
        product = self._ntt.inv_ntt(product)
        m_poly = self._ntt.poly_sub(ct.v, product)
        m_prime = self._decode_message(m_poly)

        # Re-encrypt to verify (FO transform)
        h = hashlib.sha3_256()
        h.update(m_prime)
        coins = h.digest()

        # We need the public key to re-encrypt
        pk = KyberPublicKey.decode(sk.pk_encoded, self._k, self._n)
        A_hat = self._generate_matrix(pk.rho, self._k)

        coins_rng = QuantumRNG(seed=coins)
        r = np.array(
            [coins_rng.generate_noise(self._n, self._eta1) for _ in range(self._k)],
            dtype=np.int64,
        )
        e1 = np.array(
            [coins_rng.generate_noise(self._n, self._eta2) for _ in range(self._k)],
            dtype=np.int64,
        )
        e2 = coins_rng.generate_noise(self._n, self._eta2)

        r_hat = self._ntt_vector(r)

        # Re-compute u
        u_prime = np.zeros((self._k, self._n), dtype=np.int64)
        for i in range(self._k):
            for j in range(self._k):
                u_prime[i] = self._ntt.poly_add(
                    u_prime[i],
                    self._ntt.poly_mul_ntt(A_hat[j][i], r_hat[j]),
                )
            u_prime[i] = self._ntt.inv_ntt(u_prime[i])
            u_prime[i] = self._ntt.poly_add(u_prime[i], e1[i])

        # Re-compute v
        v_prime = np.zeros(self._n, dtype=np.int64)
        for j in range(self._k):
            v_prime = self._ntt.poly_add(
                v_prime,
                self._ntt.poly_mul_ntt(pk.t_hat[j], r_hat[j]),
            )
        v_prime = self._ntt.inv_ntt(v_prime)
        v_prime = self._ntt.poly_add(v_prime, e2)
        encoded_m = self._encode_message(m_prime)
        v_prime = self._ntt.poly_add(v_prime, encoded_m)

        ct_prime = KyberCiphertext(u=u_prime, v=v_prime, k=self._k, n=self._n)

        # FO transform with verification
        ct_hash = hashlib.sha3_256(ct.encode()).digest()
        ss_input = m_prime + ct_hash
        shared_secret = hashlib.sha3_256(ss_input).digest()

        # Implicit rejection: if re-encryption doesn't match, use random secret
        ct_prime_hash = hashlib.sha3_256(ct_prime.encode()).digest()
        if ct_prime_hash != ct_hash:
            # Implicit rejection — return deterministic but unlinkable value
            h = hashlib.sha3_256()
            h.update(sk.pk_encoded[:32])
            h.update(ct.encode())
            shared_secret = h.digest()

        return shared_secret
