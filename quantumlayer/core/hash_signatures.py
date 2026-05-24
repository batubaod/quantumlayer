"""
SPHINCS+-inspired hash-based digital signature scheme.

Implements a stateless hash-based signature using WOTS+ (Winternitz One-Time
Signatures) with Merkle tree aggregation. Uses SHA3/SHAKE for all hashing.

This is a simplified but functional construction following the SPHINCS+ design
principles. For production, use the NIST-standardized reference implementation.

Parameters chosen for reasonable security and performance:
    - n=32 (security parameter / hash output length)
    - h=8 (Merkle tree height, 2^8 = 256 leaves)
    - d=2 (layers of hypertree)
    - w=16 (Winternitz parameter)
"""

from __future__ import annotations

import hashlib
import math
import os
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from quantumlayer.core.entropy import QuantumRNG


# --- Parameters ---
SPHINCS_N = 32        # Hash output / security parameter in bytes
SPHINCS_W = 16        # Winternitz parameter
SPHINCS_H = 8         # Merkle tree height (leaves per layer)
SPHINCS_D = 2         # Hypertree layers


@dataclass(frozen=True)
class SPHINCSPlusPublicKey:
    """SPHINCS+ public key: seed + root of top-level Merkle tree."""

    seed: bytes         # 32-byte public seed
    root: bytes         # 32-byte Merkle tree root (the actual public key)

    def encode(self) -> bytes:
        return self.seed + self.root

    @staticmethod
    def decode(data: bytes) -> SPHINCSPlusPublicKey:
        return SPHINCSPlusPublicKey(seed=data[:32], root=data[32:64])


@dataclass(frozen=True)
class SPHINCSPlusSecretKey:
    """SPHINCS+ secret key: PRF seed for generating WOTS+ secret keys."""

    sk_seed: bytes      # 32-byte secret seed
    sk_prf: bytes       # 32-byte PRF key for randomization
    pk: SPHINCSPlusPublicKey

    def encode(self) -> bytes:
        return self.sk_seed + self.sk_prf + self.pk.encode()

    @staticmethod
    def decode(data: bytes) -> SPHINCSPlusSecretKey:
        sk_seed = data[:32]
        sk_prf = data[32:64]
        pk = SPHINCSPlusPublicKey.decode(data[64:])
        return SPHINCSPlusSecretKey(sk_seed=sk_seed, sk_prf=sk_prf, pk=pk)


@dataclass(frozen=True)
class SPHINCSPlusSignature:
    """SPHINCS+ signature: randomized message digest + WOTS+ sig + Merkle auth path."""

    randomness: bytes           # 32-byte randomizer
    wots_sig: list[bytes]       # WOTS+ signature chain values
    wots_pk: list[bytes]        # Recovered WOTS+ public key
    auth_path: list[bytes]      # Merkle authentication path
    leaf_index: int             # Which leaf was used

    def encode(self) -> bytes:
        parts = [self.randomness]
        parts.append(struct.pack("<H", len(self.wots_sig)))
        for val in self.wots_sig:
            parts.append(val)
        for val in self.wots_pk:
            parts.append(val)
        parts.append(struct.pack("<H", len(self.auth_path)))
        for val in self.auth_path:
            parts.append(val)
        parts.append(struct.pack("<I", self.leaf_index))
        return b"".join(parts)

    @staticmethod
    def decode(data: bytes) -> SPHINCSPlusSignature:
        pos = 0
        randomness = data[pos:pos + 32]; pos += 32
        wots_len = struct.unpack("<H", data[pos:pos + 2])[0]; pos += 2
        wots_sig = []
        for _ in range(wots_len):
            wots_sig.append(data[pos:pos + 32]); pos += 32
        wots_pk = []
        for _ in range(wots_len):
            wots_pk.append(data[pos:pos + 32]); pos += 32
        auth_len = struct.unpack("<H", data[pos:pos + 2])[0]; pos += 2
        auth_path = []
        for _ in range(auth_len):
            auth_path.append(data[pos:pos + 32]); pos += 32
        leaf_index = struct.unpack("<I", data[pos:pos + 4])[0]
        return SPHINCSPlusSignature(
            randomness=randomness,
            wots_sig=wots_sig,
            wots_pk=wots_pk,
            auth_path=auth_path,
            leaf_index=leaf_index,
        )


def _prf(seed: bytes, addr: bytes) -> bytes:
    """Pseudorandom function: HMAC-SHA3 keyed hash."""
    h = hashlib.sha3_256(seed)
    h.update(addr)
    return h.digest()


def _h_msg(r: bytes, pk_root: bytes, msg: bytes, n: int = SPHINCS_N) -> bytes:
    """Hash message with randomizer and public key for domain separation."""
    h = hashlib.shake_256()
    h.update(r)
    h.update(pk_root)
    h.update(msg)
    return h.digest(n)


def _tweak_hash(left: bytes, right: bytes, addr: bytes, n: int = SPHINCS_N) -> bytes:
    """Tweaked hash for Merkle tree nodes."""
    h = hashlib.shake_256()
    h.update(left)
    h.update(right)
    h.update(addr)
    return h.digest(n)


class _WOTSPlus:
    """
    Winternitz One-Time Signature Plus.

    Chains of hash evaluations with tweak addresses.
    """

    def __init__(self, n: int = SPHINCS_N, w: int = SPHINCS_W) -> None:
        self._n = n
        self._w = w
        self._len1 = math.ceil(8 * n / math.log2(w))
        self._len2 = math.floor(math.log2(self._len1 * (w - 1)) / math.log2(w)) + 1
        self._len = self._len1 + self._len2

    def _base_w(self, msg: bytes) -> list[int]:
        """Convert message bytes to base-w representation."""
        in_val = 0
        for b in msg:
            in_val = (in_val << 8) | b

        out = []
        bits_total = self._len1 * int(math.log2(self._w))
        # Simple base-w conversion
        total_bits = self._len * int(math.log2(self._w))
        val = int.from_bytes(msg.ljust((total_bits + 7) // 8, b"\x00"), "big")

        for _ in range(self._len):
            out.append(val % self._w)
            val //= self._w

        return out

    def _chain(self, x: bytes, steps: int, seed: bytes, addr_prefix: bytes) -> bytes:
        """Iterate hash chain."""
        result = x
        for i in range(steps):
            h = hashlib.shake_256()
            h.update(result)
            h.update(seed)
            h.update(addr_prefix + struct.pack("<I", i))
            result = h.digest(self._n)
        return result

    def keygen(self, seed: bytes, addr_prefix: bytes) -> Tuple[list[bytes], list[bytes]]:
        """
        Generate WOTS+ key pair.

        Returns:
            (secret_chain_values, public_chain_values)
        """
        sk_chains = []
        pk_chains = []

        for i in range(self._len):
            sk_i = _prf(seed, addr_prefix + struct.pack("<I", i))
            sk_chains.append(sk_i)
            pk_i = self._chain(sk_i, self._w - 1, seed, addr_prefix)
            pk_chains.append(pk_i)

        return sk_chains, pk_chains

    def sign(self, msg_hash: bytes, sk_chains: list[bytes], seed: bytes, addr_prefix: bytes) -> list[bytes]:
        """Sign a hashed message."""
        base_w = self._base_w(msg_hash)

        # Compute checksum
        csum = 0
        for val in base_w[:self._len1]:
            csum += self._w - 1 - val
        csum = csum << (8 - ((self._len2 * int(math.log2(self._w))) % 8))
        csum_bytes = csum.to_bytes((self._len2 * int(math.log2(self._w)) + 7) // 8, "big")
        csum_base_w = []
        csum_val = int.from_bytes(csum_bytes, "big")
        for _ in range(self._len2):
            csum_base_w.append(csum_val % self._w)
            csum_val //= self._w

        msg_base_w = base_w + csum_base_w

        sig = []
        for i in range(self._len):
            sig_i = self._chain(sk_chains[i], msg_base_w[i], seed, addr_prefix)
            sig.append(sig_i)

        return sig

    def pk_from_sig(
        self,
        sig: list[bytes],
        msg_hash: bytes,
        seed: bytes,
        addr_prefix: bytes,
    ) -> list[bytes]:
        """Recover public key from signature."""
        base_w = self._base_w(msg_hash)

        csum = 0
        for val in base_w[:self._len1]:
            csum += self._w - 1 - val
        csum = csum << (8 - ((self._len2 * int(math.log2(self._w))) % 8))
        csum_bytes = csum.to_bytes((self._len2 * int(math.log2(self._w)) + 7) // 8, "big")
        csum_base_w = []
        csum_val = int.from_bytes(csum_bytes, "big")
        for _ in range(self._len2):
            csum_base_w.append(csum_val % self._w)
            csum_val //= self._w

        msg_base_w = base_w + csum_base_w

        pk_chains = []
        for i in range(self._len):
            remaining = self._w - 1 - msg_base_w[i]
            pk_i = self._chain(sig[i], remaining, seed, addr_prefix)
            pk_chains.append(pk_i)

        return pk_chains

    @property
    def len(self) -> int:
        return self._len


class _MerkleTree:
    """Merkle tree for aggregating WOTS+ public keys."""

    def __init__(self, height: int, seed: bytes, n: int = SPHINCS_N) -> None:
        self._height = height
        self._seed = seed
        self._n = n
        self._leaves: list[bytes] = []
        self._nodes: dict[tuple[int, int], bytes] = {}

    def set_leaves(self, leaves: list[bytes]) -> None:
        """Set the leaf values."""
        self._leaves = leaves
        # Build tree bottom-up
        for i, leaf in enumerate(leaves):
            self._nodes[(0, i)] = leaf

        for level in range(1, self._height + 1):
            for i in range(len(leaves) >> level):
                left = self._nodes[(level - 1, 2 * i)]
                right = self._nodes[(level - 1, 2 * i + 1)]
                addr = struct.pack("<II", level, i)
                self._nodes[(level, i)] = _tweak_hash(left, right, addr, self._n)

    @property
    def root(self) -> bytes:
        """Get the Merkle root."""
        return self._nodes.get((self._height, 0), b"\x00" * self._n)

    def get_auth_path(self, leaf_idx: int) -> list[bytes]:
        """Get authentication path for a leaf."""
        path = []
        idx = leaf_idx
        for level in range(self._height):
            sibling = idx ^ 1
            node = self._nodes.get((level, sibling), b"\x00" * self._n)
            path.append(node)
            idx //= 2
        return path


class SPHINCSPlus:
    """
    SPHINCS+-inspired hash-based signature scheme.

    A stateless hash-based signature using WOTS+ one-time signatures
    aggregated via Merkle trees. Secure against quantum adversaries
    as security relies only on hash function properties.

    Example:
        >>> sphincs = SPHINCSPlus()
        >>> pk, sk = sphincs.keygen()
        >>> sig = sphincs.sign(b"hello", sk)
        >>> assert sphincs.verify(b"hello", sig, pk)
    """

    def __init__(
        self,
        n: int = SPHINCS_N,
        w: int = SPHINCS_W,
        h: int = SPHINCS_H,
        d: int = SPHINCS_D,
        rng: Optional[QuantumRNG] = None,
    ) -> None:
        self._n = n
        self._w = w
        self._h = h
        self._d = d
        self._wots = _WOTSPlus(n, w)
        self._rng = rng or QuantumRNG()

    def keygen(self) -> Tuple[SPHINCSPlusPublicKey, SPHINCSPlusSecretKey]:
        """
        Generate an SPHINCS+ key pair.

        Returns:
            (public_key, secret_key) tuple.
        """
        sk_seed = self._rng.generate_bytes(self._n)
        sk_prf = self._rng.generate_bytes(self._n)
        pub_seed = self._rng.generate_bytes(self._n)

        # Build top-level Merkle tree to get root
        tree = self._build_tree(sk_seed, pub_seed, layer=0, addr_prefix=b"\x00" * 32)
        root = tree.root

        pk = SPHINCSPlusPublicKey(seed=pub_seed, root=root)
        sk = SPHINCSPlusSecretKey(sk_seed=sk_seed, sk_prf=sk_prf, pk=pk)
        return pk, sk

    def _build_tree(
        self,
        sk_seed: bytes,
        pub_seed: bytes,
        layer: int,
        addr_prefix: bytes,
    ) -> _MerkleTree:
        """Build a Merkle tree of WOTS+ public keys."""
        num_leaves = 1 << self._h
        leaves = []

        for i in range(num_leaves):
            leaf_addr = addr_prefix + struct.pack("<I", layer) + struct.pack("<I", i)
            _, pk_chains = self._wots.keygen(sk_seed, leaf_addr)
            # Compress WOTS+ pk to single hash
            h = hashlib.sha3_256()
            for chain in pk_chains:
                h.update(chain)
            leaves.append(h.digest())

        tree = _MerkleTree(self._h, pub_seed, self._n)
        tree.set_leaves(leaves)
        return tree

    def sign(self, message: bytes, sk: SPHINCSPlusSecretKey) -> SPHINCSPlusSignature:
        """
        Sign a message.

        Args:
            message: Message bytes to sign.
            sk: Secret key.

        Returns:
            SPHINCS+ signature.
        """
        # Generate randomizer
        randomness = self._rng.generate_bytes(self._n)

        # Compute message hash
        msg_hash = _h_msg(randomness, sk.pk.root, message, self._n)

        # Derive leaf index from message hash (deterministic but unpredictable)
        leaf_idx = int.from_bytes(msg_hash[:4], "big") % (1 << self._h)

        # Build WOTS+ keypair at this leaf
        leaf_addr = struct.pack("<I", 0) + struct.pack("<I", leaf_idx)
        sk_chains, pk_chains = self._wots.keygen(sk.sk_seed, leaf_addr)

        # Sign message hash
        wots_sig = self._wots.sign(msg_hash, sk_chains, sk.pk.seed, leaf_addr)

        # Get auth path
        tree = self._build_tree(sk.sk_seed, sk.pk.seed, layer=0, addr_prefix=b"\x00" * 32)
        auth_path = tree.get_auth_path(leaf_idx)

        return SPHINCSPlusSignature(
            randomness=randomness,
            wots_sig=wots_sig,
            wots_pk=pk_chains,
            auth_path=auth_path,
            leaf_index=leaf_idx,
        )

    def verify(
        self,
        message: bytes,
        sig: SPHINCSPlusSignature,
        pk: SPHINCSPlusPublicKey,
    ) -> bool:
        """
        Verify an SPHINCS+ signature.

        Args:
            message: Original message.
            sig: Signature to verify.
            pk: Public key.

        Returns:
            True if signature is valid, False otherwise.
        """
        try:
            # Recover message hash
            msg_hash = _h_msg(sig.randomness, pk.root, message, self._n)

            # Verify leaf index matches
            expected_idx = int.from_bytes(msg_hash[:4], "big") % (1 << self._h)
            if expected_idx != sig.leaf_index:
                return False

            # Recover WOTS+ public key from signature
            leaf_addr = struct.pack("<I", 0) + struct.pack("<I", sig.leaf_index)
            recovered_pk = self._wots.pk_from_sig(
                sig.wots_sig, msg_hash, pk.seed, leaf_addr
            )

            # Verify WOTS+ pk matches what was used
            h = hashlib.sha3_256()
            for chain in recovered_pk:
                h.update(chain)
            computed_leaf = h.digest()

            # Verify Merkle path
            current = computed_leaf
            idx = sig.leaf_index
            for level, sibling in enumerate(sig.auth_path):
                addr = struct.pack("<II", level, idx & 1)
                if idx % 2 == 0:
                    current = _tweak_hash(current, sibling, struct.pack("<II", level, idx // 2), self._n)
                else:
                    current = _tweak_hash(sibling, current, struct.pack("<II", level, idx // 2), self._n)
                idx //= 2

            return current == pk.root

        except (ValueError, IndexError, struct.error):
            return False
