"""Tests for key migration system."""

import pytest
from quantumlayer.vault.migration import KeyMigrator


class TestKeyMigration:
    """Test suite for key migration."""

    def setup_method(self):
        self.migrator = KeyMigrator()

    def test_create_migration_plan(self):
        """Test migration plan creation."""
        plan = self.migrator.create_migration_plan(
            address="0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
            chain="ethereum",
            target_scheme="dilithium",
        )
        assert plan.source_scheme == "secp256k1"
        assert plan.target_scheme == "dilithium"
        assert len(plan.steps) > 0
        assert plan.estimated_gas > 0

    def test_migration_plan_different_chains(self):
        """Test migration plans for different chains."""
        eth_plan = self.migrator.create_migration_plan(
            "0x1234", "ethereum", "dilithium"
        )
        sol_plan = self.migrator.create_migration_plan(
            "5FHwkrdxntdK24hgQU8qgBjn35Y1zwhz1GZwCNA9yoCr", "solana", "dilithium"
        )
        assert eth_plan.source_scheme != sol_plan.source_scheme

    def test_validate_migration(self):
        """Test migration validation."""
        plan = self.migrator.create_migration_plan(
            "0x1234", "ethereum", "dilithium"
        )
        assert self.migrator.validate_plan(plan)
