"""Tests for lattice-based cryptography (CRYSTALS-Kyber)."""

import pytest
from quantumlayer.core.lattice import LatticeKeyPair, LatticePublicKey, LatticePrivateKey


class TestLatticeCrypto:
    """Test suite for lattice-based key encapsulation."""

    def test_key_generation(self):
        """Test key pair generation at different security levels."""
        for level in [1, 3, 5]:
            keypair = LatticeKeyPair.generate(security_level=level)
            assert keypair.public_key is not None
            assert keypair.private_key is not None

    def test_encapsulation_decapsulation(self):
        """Test that encapsulated shared secret can be recovered."""
        keypair = LatticeKeyPair.generate(security_level=3)
        ciphertext, shared_secret = keypair.public_key.encapsulate()
        recovered = keypair.private_key.decapsulate(ciphertext)
        assert recovered == shared_secret

    def test_different_keys_different_secrets(self):
        """Test that different key pairs produce different shared secrets."""
        kp1 = LatticeKeyPair.generate()
        kp2 = LatticeKeyPair.generate()
        _, ss1 = kp1.public_key.encapsulate()
        _, ss2 = kp2.public_key.encapsulate()
        assert ss1 != ss2

    def test_public_key_serialization(self):
        """Test public key to_bytes/from_bytes roundtrip."""
        keypair = LatticeKeyPair.generate()
        pub_bytes = keypair.public_key.to_bytes()
        restored = LatticePublicKey.from_bytes(pub_bytes)
        assert restored.to_bytes() == pub_bytes

    def test_private_key_serialization(self):
        """Test private key to_bytes/from_bytes roundtrip."""
        keypair = LatticeKeyPair.generate()
        priv_bytes = keypair.private_key.to_bytes()
        restored = LatticePrivateKey.from_bytes(priv_bytes)
        assert restored.to_bytes() == priv_bytes

    def test_invalid_security_level(self):
        """Test that invalid security level raises error."""
        with pytest.raises(ValueError):
            LatticeKeyPair.generate(security_level=0)
        with pytest.raises(ValueError):
            LatticeKeyPair.generate(security_level=6)

    def test_shared_secret_length(self):
        """Test that shared secret has correct length."""
        keypair = LatticeKeyPair.generate(security_level=3)
        _, shared_secret = keypair.public_key.encapsulate()
        assert len(shared_secret) == 32  # 256 bits

    def test_ciphertext_different_each_time(self):
        """Test that encapsulation produces different ciphertexts each time."""
        keypair = LatticeKeyPair.generate()
        ct1, _ = keypair.public_key.encapsulate()
        ct2, _ = keypair.public_key.encapsulate()
        assert ct1 != ct2  # Randomized encryption
