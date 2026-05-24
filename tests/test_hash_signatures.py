"""Tests for SPHINCS+ hash-based signatures."""

import pytest
from quantumlayer.core.hash_signatures import SPHINCSKeyPair, SPHINCSignature


class TestSPHINCSPlus:
    """Test suite for SPHINCS+ hash-based signatures."""

    def test_key_generation(self):
        """Test SPHINCS+ key pair generation."""
        keypair = SPHINCSKeyPair.generate()
        assert keypair.public_key is not None
        assert keypair.private_key is not None

    def test_sign_and_verify(self):
        """Test signing and verification."""
        keypair = SPHINCSKeyPair.generate()
        message = b"Hello, quantum world!"
        signature = keypair.private_key.sign(message)
        assert keypair.public_key.verify(message, signature)

    def test_verify_wrong_message(self):
        """Test that verification fails with wrong message."""
        keypair = SPHINCSKeyPair.generate()
        message = b"Original message"
        wrong_message = b"Tampered message"
        signature = keypair.private_key.sign(message)
        assert not keypair.public_key.verify(wrong_message, signature)

    def test_verify_wrong_key(self):
        """Test that verification fails with wrong public key."""
        kp1 = SPHINCSKeyPair.generate()
        kp2 = SPHINCSKeyPair.generate()
        message = b"Test message"
        signature = kp1.private_key.sign(message)
        assert not kp2.public_key.verify(message, signature)

    def test_multiple_signatures(self):
        """Test signing multiple messages."""
        keypair = SPHINCSKeyPair.generate()
        messages = [b"msg1", b"msg2", b"msg3"]
        for msg in messages:
            sig = keypair.private_key.sign(msg)
            assert keypair.public_key.verify(msg, sig)

    def test_signature_serialization(self):
        """Test signature serialization roundtrip."""
        keypair = SPHINCSKeyPair.generate()
        message = b"Serialization test"
        sig = keypair.private_key.sign(message)
        sig_bytes = sig.to_bytes()
        restored = SPHINCSignature.from_bytes(sig_bytes)
        assert keypair.public_key.verify(message, restored)

    def test_public_key_serialization(self):
        """Test public key serialization roundtrip."""
        keypair = SPHINCSKeyPair.generate()
        pub_bytes = keypair.public_key.to_bytes()
        from quantumlayer.core.hash_signatures import SPHINCSPublicKey
        restored = SPHINCSPublicKey.from_bytes(pub_bytes)
        assert restored.to_bytes() == pub_bytes

    def test_empty_message(self):
        """Test signing empty message."""
        keypair = SPHINCSKeyPair.generate()
        sig = keypair.private_key.sign(b"")
        assert keypair.public_key.verify(b"", sig)

    def test_large_message(self):
        """Test signing large message."""
        keypair = SPHINCSKeyPair.generate()
        large_msg = b"x" * 1_000_000
        sig = keypair.private_key.sign(large_msg)
        assert keypair.public_key.verify(large_msg, sig)
