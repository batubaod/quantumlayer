"""Tests for API endpoints."""

import pytest
from fastapi.testclient import TestClient
from quantumlayer.api.server import create_app


@pytest.fixture
def client():
    app = create_app(debug=True)
    return TestClient(app)


class TestAPI:
    """Test suite for QuantumLayer REST API."""

    def test_health(self, client):
        """Test health endpoint."""
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"

    def test_analyze_address(self, client):
        """Test address analysis endpoint."""
        resp = client.post("/api/v1/analyze", json={
            "address": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
            "chain": "ethereum",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "threat_level" in data
        assert "quantum_safe_score" in data

    def test_generate_key_kyber(self, client):
        """Test Kyber key generation endpoint."""
        resp = client.post("/api/v1/keys/generate", json={
            "scheme": "kyber",
            "security_level": 3,
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "public_key_hex" in data
        assert data["scheme"] == "kyber"

    def test_generate_key_sphincs(self, client):
        """Test SPHINCS+ key generation endpoint."""
        resp = client.post("/api/v1/keys/generate", json={
            "scheme": "sphincs",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["scheme"] == "sphincs"

    def test_scan_wallets(self, client):
        """Test wallet scanning endpoint."""
        resp = client.post("/api/v1/scan", json={
            "addresses": [
                "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
                "0x1111111111111111111111111111111111111111",
            ],
            "chain": "ethereum",
            "scan_type": "standard",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 2

    def test_quantum_timeline(self, client):
        """Test quantum timeline endpoint."""
        resp = client.get("/api/v1/timeline")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) > 0
        assert "year" in data[0]

    def test_migrate_key(self, client):
        """Test key migration endpoint."""
        resp = client.post("/api/v1/migrate", json={
            "address": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
            "chain": "ethereum",
            "target_scheme": "dilithium",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "steps" in data
        assert data["status"] == "plan_created"

    def test_batch_analyze(self, client):
        """Test batch analysis endpoint."""
        resp = client.post("/api/v1/analyze/batch", json=[
            {"address": "0x1111111111111111111111111111111111111111", "chain": "ethereum"},
            {"address": "0x2222222222222222222222222222222222222222", "chain": "ethereum"},
        ])
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == 2
