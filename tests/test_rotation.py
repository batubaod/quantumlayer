"""Tests for key rotation system."""

import time
import pytest
from quantumlayer.vault.rotation import KeyRotator, RotationPolicy


class TestKeyRotation:
    """Test suite for automated key rotation."""

    def setup_method(self):
        self.rotator = KeyRotator()

    def test_create_rotation_policy(self):
        """Test creating a rotation policy."""
        policy = RotationPolicy(
            interval_hours=24,
            max_key_age_hours=168,
            auto_rotate=True,
        )
        assert policy.interval_hours == 24
        assert policy.max_key_age_hours == 168

    def test_should_rotate(self):
        """Test rotation trigger detection."""
        policy = RotationPolicy(interval_hours=1, auto_rotate=True)
        # Key created now shouldn't need rotation
        assert not self.rotator.should_rotate(created_at=time.time(), policy=policy)
        # Key created 2 hours ago should need rotation
        assert self.rotator.should_rotate(created_at=time.time() - 7200, policy=policy)

    def test_rotate_key(self):
        """Test key rotation."""
        old_key = b"old-key-data"
        new_key = self.rotator.rotate(old_key, scheme="kyber")
        assert new_key != old_key
        assert len(new_key) > 0

    def test_rotation_history(self):
        """Test that rotations are recorded."""
        self.rotator.rotate(b"key1", scheme="kyber")
        self.rotator.rotate(b"key2", scheme="kyber")
        history = self.rotator.get_history()
        assert len(history) == 2
