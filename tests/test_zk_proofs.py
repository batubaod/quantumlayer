"""Tests for ZK proof system."""

import pytest
from quantumlayer.core.zk_proofs import ZKProver, ZKVerifier, SchnorrProof


class TestZKProofs:
    """Test suite for zero-knowledge proofs."""

    def test_prove_and_verify(self):
        """Test proof generation and verification."""
        prover = ZKProver()
        verifier = ZKVerifier()

        proof = prover.generate_proof(secret=42)
        assert verifier.verify(proof)

    def test_invalid_proof_fails(self):
        """Test that invalid proof fails verification."""
        verifier = ZKVerifier()
        fake_proof = SchnorrProof(commitment=0, response=0, challenge=0)
        assert not verifier.verify(fake_proof)

    def test_proof_uniqueness(self):
        """Test that proofs are unique (non-deterministic)."""
        prover = ZKProver()
        proof1 = prover.generate_proof(secret=42)
        proof2 = prover.generate_proof(secret=42)
        # Proofs should differ due to random commitment
        assert proof1.commitment != proof2.commitment or proof1.response != proof2.response

    def test_different_secrets(self):
        """Test proofs for different secrets."""
        prover = ZKProver()
        verifier = ZKVerifier()

        proof1 = prover.generate_proof(secret=1)
        proof2 = prover.generate_proof(secret=2)

        assert verifier.verify(proof1)
        assert verifier.verify(proof2)

    def test_proof_serialization(self):
        """Test proof serialization roundtrip."""
        prover = ZKProver()
        proof = prover.generate_proof(secret=99)
        proof_bytes = proof.to_bytes()
        restored = SchnorrProof.from_bytes(proof_bytes)
        assert restored.commitment == proof.commitment
        assert restored.response == proof.response

    def test_batch_prove(self):
        """Test batch proof generation."""
        prover = ZKProver()
        secrets = [1, 2, 3, 4, 5]
        proofs = prover.batch_prove(secrets)
        assert len(proofs) == 5
        verifier = ZKVerifier()
        for proof in proofs:
            assert verifier.verify(proof)
