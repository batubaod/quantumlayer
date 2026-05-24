"""Quantum threat assessment engine.

Analyzes blockchain addresses and smart contracts for vulnerability
to quantum computing attacks (Shor's algorithm, Grover's algorithm).
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ThreatLevel(Enum):
    """Quantum threat severity levels."""
    CRITICAL = "critical"    # ECDSA keys exposed, immediate risk
    HIGH = "high"            # Public key revealed via spent UTXO
    MEDIUM = "medium"        # Address reuse detected
    LOW = "low"              # Standard P2PKH, no exposure
    MINIMAL = "minimal"      # Already using quantum-resistant scheme


class VulnerabilityType(Enum):
    """Types of quantum vulnerabilities."""
    ECDSA_EXPOSED = "ecdsa_exposed"
    RSA_EXPOSED = "rsa_exposed"
    ADDRESS_REUSE = "address_reuse"
    PUBLIC_KEY_REVEALED = "public_key_revealed"
    WEAK_HASH = "weak_hash"
    KEY_SIZE_INSUFFICIENT = "key_size_insufficient"


@dataclass
class ThreatReport:
    """Detailed threat assessment for a target."""
    target: str
    chain: str
    threat_level: ThreatLevel
    vulnerabilities: list[VulnerabilityType] = field(default_factory=list)
    estimated_years_to_risk: float = 0.0
    recommendations: list[str] = field(default_factory=list)
    quantum_safe_score: float = 0.0  # 0-100
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "chain": self.chain,
            "threat_level": self.threat_level.value,
            "vulnerabilities": [v.value for v in self.vulnerabilities],
            "estimated_years_to_risk": self.estimated_years_to_risk,
            "recommendations": self.recommendations,
            "quantum_safe_score": self.quantum_safe_score,
            "timestamp": self.timestamp,
        }


@dataclass
class QuantumCapability:
    """Model of quantum computing capability progression."""
    logical_qubits: int
    year: int
    gate_error_rate: float
    coherence_time_us: float

    def can_break_ecdsa_256(self) -> bool:
        """Check if capability sufficient to break ECDSA-256."""
        return self.logical_qubits >= 2330 and self.gate_error_rate < 1e-6

    def can_break_rsa_2048(self) -> bool:
        """Check if capability sufficient to break RSA-2048."""
        return self.logical_qubits >= 4096 and self.gate_error_rate < 1e-6


# Quantum computing progression model (estimated)
QUANTUM_PROGRESSION = [
    QuantumCapability(logical_qubits=100, year=2024, gate_error_rate=1e-3, coherence_time_us=100),
    QuantumCapability(logical_qubits=500, year=2026, gate_error_rate=1e-4, coherence_time_us=500),
    QuantumCapability(logical_qubits=1000, year=2028, gate_error_rate=1e-5, coherence_time_us=1000),
    QuantumCapability(logical_qubits=4000, year=2030, gate_error_rate=1e-6, coherence_time_us=5000),
    QuantumCapability(logical_qubits=10000, year=2033, gate_error_rate=1e-7, coherence_time_us=10000),
]


class QuantumThreatAnalyzer:
    """Main threat analysis engine.

    Evaluates blockchain addresses and contracts for quantum vulnerability
    based on current and projected quantum computing capabilities.

    Example:
        >>> analyzer = QuantumThreatAnalyzer()
        >>> report = analyzer.analyze_address("0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18", chain="ethereum")
        >>> print(report.threat_level)
        ThreatLevel.HIGH
    """

    # ECDSA curve security levels (bits of classical security)
    CURVE_SECURITY = {
        "secp256k1": 128,   # Bitcoin/Ethereum
        "ed25519": 128,     # Solana
        "secp256r1": 128,   # NIST P-256
        "secp384r1": 192,   # NIST P-384
    }

    # Quantum speedup factors
    SHOR_SPEEDUP = 2  # Exponential speedup for factoring/discrete log
    GROVER_SPEEDUP = 0.5  # Square root speedup for search/hash

    def __init__(self, quantum_model: list[QuantumCapability] | None = None):
        self.quantum_model = quantum_model or QUANTUM_PROGRESSION
        self._cache: dict[str, ThreatReport] = {}

    def analyze_address(
        self,
        address: str,
        chain: str = "ethereum",
        has_public_key: bool = False,
        is_contract: bool = False,
        key_type: str = "secp256k1",
    ) -> ThreatReport:
        """Analyze a single address for quantum vulnerability.

        Args:
            address: Blockchain address to analyze.
            chain: Blockchain network name.
            has_public_key: Whether the public key has been revealed.
            is_contract: Whether this is a smart contract address.
            key_type: Cryptographic key type used.

        Returns:
            ThreatReport with detailed assessment.
        """
        cache_key = f"{chain}:{address}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        vulnerabilities: list[VulnerabilityType] = []
        recommendations: list[str] = []
        threat_level = ThreatLevel.LOW
        score = 80.0  # Start with good score

        # Check key type vulnerability
        if key_type in ("secp256k1", "ed25519", "secp256r1"):
            vulnerabilities.append(VulnerabilityType.ECDSA_EXPOSED)
            score -= 30
            recommendations.append(
                f"Migrate from {key_type} to lattice-based keys (CRYSTALS-Dilithium)"
            )

        # Check public key exposure
        if has_public_key:
            vulnerabilities.append(VulnerabilityType.PUBLIC_KEY_REVEALED)
            score -= 20
            threat_level = ThreatLevel.HIGH
            recommendations.append(
                "Public key exposed — prioritize key migration before quantum capability matures"
            )

        # Check address reuse
        if self._check_address_reuse(address, chain):
            vulnerabilities.append(VulnerabilityType.ADDRESS_REUSE)
            score -= 10
            recommendations.append("Stop address reuse — use fresh addresses for each transaction")

        # Contract-specific checks
        if is_contract:
            if self._check_contract_signature_scheme(address, chain):
                vulnerabilities.append(VulnerabilityType.KEY_SIZE_INSUFFICIENT)
                score -= 15
                recommendations.append("Upgrade contract signature verification to quantum-resistant scheme")

        # Estimate time to risk
        years_to_risk = self._estimate_years_to_risk(key_type, has_public_key)

        # Adjust threat level based on overall score
        if score < 30:
            threat_level = ThreatLevel.CRITICAL
        elif score < 50:
            threat_level = ThreatLevel.HIGH
        elif score < 70:
            threat_level = ThreatLevel.MEDIUM
        elif score < 85:
            threat_level = ThreatLevel.LOW
        else:
            threat_level = ThreatLevel.MINIMAL

        report = ThreatReport(
            target=address,
            chain=chain,
            threat_level=threat_level,
            vulnerabilities=vulnerabilities,
            estimated_years_to_risk=years_to_risk,
            recommendations=recommendations,
            quantum_safe_score=max(0, min(100, score)),
        )

        self._cache[cache_key] = report
        return report

    def analyze_batch(
        self, addresses: list[dict[str, Any]]
    ) -> list[ThreatReport]:
        """Analyze multiple addresses in batch.

        Args:
            addresses: List of dicts with keys: address, chain, has_public_key, etc.

        Returns:
            List of ThreatReport objects.
        """
        reports = []
        for addr_info in addresses:
            report = self.analyze_address(
                address=addr_info["address"],
                chain=addr_info.get("chain", "ethereum"),
                has_public_key=addr_info.get("has_public_key", False),
                is_contract=addr_info.get("is_contract", False),
                key_type=addr_info.get("key_type", "secp256k1"),
            )
            reports.append(report)
        return reports

    def get_quantum_timeline(self) -> list[dict[str, Any]]:
        """Get estimated quantum computing timeline and threat milestones.

        Returns:
            List of milestones with year, capability, and threat level.
        """
        milestones = []
        for cap in self.quantum_model:
            threat = "none"
            if cap.can_break_ecdsa_256():
                threat = "critical"
            elif cap.logical_qubits > 1000:
                threat = "approaching"
            elif cap.logical_qubits > 500:
                threat = "early_warning"

            milestones.append({
                "year": cap.year,
                "logical_qubits": cap.logical_qubits,
                "gate_error_rate": cap.gate_error_rate,
                "threat_to_ecdsa": threat,
                "threat_to_rsa": "critical" if cap.can_break_rsa_2048() else threat,
            })
        return milestones

    def _estimate_years_to_risk(
        self, key_type: str, has_public_key: bool
    ) -> float:
        """Estimate years until quantum computers can break this key type."""
        security_bits = self.CURVE_SECURITY.get(key_type, 128)
        quantum_bits = security_bits * self.SHOR_SPEEDUP

        # Rough estimate: each year adds ~500 logical qubits
        current_qubits = self.quantum_model[0].logical_qubits if self.quantum_model else 100
        years_needed = max(0, (quantum_bits - current_qubits) / 500)

        # If public key is exposed, risk is higher (no need to derive from address)
        if has_public_key:
            years_needed *= 0.7

        return round(years_needed, 1)

    def _check_address_reuse(self, address: str, chain: str) -> bool:
        """Check if address has been reused (heuristic)."""
        # In production, would query blockchain explorer API
        # For now, use address hash as deterministic heuristic
        h = hashlib.sha256(f"{chain}:{address}".encode()).digest()
        return h[0] % 3 == 0  # ~33% chance of reuse (demo)

    def _check_contract_signature_scheme(self, address: str, chain: str) -> bool:
        """Check if contract uses weak signature scheme."""
        h = hashlib.sha256(f"contract:{chain}:{address}".encode()).digest()
        return h[0] % 2 == 0  # ~50% chance (demo)
