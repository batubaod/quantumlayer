"""Tests for quantum threat analyzer."""

import pytest
from quantumlayer.threat.analyzer import (
    QuantumThreatAnalyzer,
    ThreatLevel,
    ThreatReport,
    VulnerabilityType,
)


class TestQuantumThreatAnalyzer:
    """Test suite for QuantumThreatAnalyzer."""

    def setup_method(self):
        self.analyzer = QuantumThreatAnalyzer()

    def test_analyze_basic_address(self):
        """Test basic address analysis."""
        report = self.analyzer.analyze_address(
            "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
            chain="ethereum",
        )
        assert isinstance(report, ThreatReport)
        assert report.target == "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18"
        assert report.chain == "ethereum"
        assert report.threat_level in ThreatLevel
        assert 0 <= report.quantum_safe_score <= 100

    def test_analyze_with_exposed_public_key(self):
        """Test that exposed public key increases threat level."""
        report_normal = self.analyzer.analyze_address(
            "0x1234567890abcdef1234567890abcdef12345678",
            has_public_key=False,
        )
        report_exposed = self.analyzer.analyze_address(
            "0x1234567890abcdef1234567890abcdef12345678",
            has_public_key=True,
        )
        # Exposed key should have lower score
        assert report_exposed.quantum_safe_score <= report_normal.quantum_safe_score

    def test_analyze_solana_address(self):
        """Test Solana address analysis (ed25519)."""
        report = self.analyzer.analyze_address(
            "7PsJgXLqjMbUmPTUpcsG6LdCiCFsfimtAevRrkMqBTDg",
            chain="solana",
            key_type="ed25519",
        )
        assert report.chain == "solana"
        assert VulnerabilityType.ECDSA_EXPOSED in report.vulnerabilities

    def test_analyze_contract(self):
        """Test contract address analysis."""
        report = self.analyzer.analyze_address(
            "0xD865C50466bEE01D5F18B693F83Ec0127d73948f",
            is_contract=True,
        )
        assert isinstance(report, ThreatReport)

    def test_analyze_batch(self):
        """Test batch analysis."""
        addresses = [
            {"address": "0x1111111111111111111111111111111111111111", "chain": "ethereum"},
            {"address": "0x2222222222222222222222222222222222222222", "chain": "ethereum"},
            {"address": "0x3333333333333333333333333333333333333333", "chain": "polygon"},
        ]
        reports = self.analyzer.analyze_batch(addresses)
        assert len(reports) == 3
        assert all(isinstance(r, ThreatReport) for r in reports)

    def test_quantum_timeline(self):
        """Test quantum timeline generation."""
        timeline = self.analyzer.get_quantum_timeline()
        assert len(timeline) > 0
        assert "year" in timeline[0]
        assert "logical_qubits" in timeline[0]

    def test_caching(self):
        """Test that results are cached."""
        addr = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"
        report1 = self.analyzer.analyze_address(addr)
        report2 = self.analyzer.analyze_address(addr)
        assert report1 is report2  # Same object from cache

    def test_threat_report_to_dict(self):
        """Test ThreatReport serialization."""
        report = self.analyzer.analyze_address(
            "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18"
        )
        d = report.to_dict()
        assert "target" in d
        assert "threat_level" in d
        assert "quantum_safe_score" in d
