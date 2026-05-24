"""Tests for quantum-safe key vault."""

import pytest
from quantumlayer.vault.keyvault import QuantumKeyVault, VaultEntry


class TestKeyVault:
    """Test suite for QuantumKeyVault."""

    def setup_method(self):
        self.vault = QuantumKeyVault()

    def test_store_and_retrieve(self):
        """Test storing and retrieving a key."""
        entry_id = self.vault.store(
            label="test-key",
            key_data=b"secret-key-data",
            scheme="kyber",
            chain="ethereum",
        )
        entry = self.vault.retrieve(entry_id)
        assert entry is not None
        assert entry.label == "test-key"
        assert entry.key_data == b"secret-key-data"

    def test_list_keys(self):
        """Test listing stored keys."""
        self.vault.store("key1", b"data1", "kyber", "ethereum")
        self.vault.store("key2", b"data2", "sphincs", "solana")
        keys = self.vault.list_keys()
        assert len(keys) == 2

    def test_delete_key(self):
        """Test deleting a stored key."""
        entry_id = self.vault.store("key1", b"data1", "kyber", "ethereum")
        assert self.vault.delete(entry_id)
        assert self.vault.retrieve(entry_id) is None

    def test_filter_by_chain(self):
        """Test filtering keys by chain."""
        self.vault.store("key1", b"data1", "kyber", "ethereum")
        self.vault.store("key2", b"data2", "kyber", "solana")
        eth_keys = self.vault.list_keys(chain="ethereum")
        assert len(eth_keys) == 1
        assert eth_keys[0].chain == "ethereum"

    def test_export_import(self):
        """Test vault export and import."""
        self.vault.store("key1", b"data1", "kyber", "ethereum")
        exported = self.vault.export_vault()
        new_vault = QuantumKeyVault()
        new_vault.import_vault(exported)
        assert len(new_vault.list_keys()) == 1
