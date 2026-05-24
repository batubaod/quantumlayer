"""Blockchain wallet vulnerability scanner.

Scans wallets and smart contracts for quantum-vulnerable patterns
including exposed public keys, address reuse, and weak cryptography.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from quantumlayer.threat.analyzer import QuantumThreatAnalyzer, ThreatLevel

logger = logging.getLogger(__name__)


class ScanType(Enum):
    """Types of vulnerability scans."""
    QUICK = "quick"          # Basic address check
    STANDARD = "standard"    # Address + transaction history
    DEEP = "deep"            # Full on-chain analysis
    CONTINUOUS = "continuous" # Ongoing monitoring


@dataclass
class ScanResult:
    """Result of a wallet scan."""
    address: str
    chain: str
    scan_type: ScanType
    total_transactions: int = 0
    exposed_transactions: int = 0
    unique_counterparties: int = 0
    first_seen: str = ""
    last_active: str = ""
    risk_factors: list[str] = field(default_factory=list)
    threat_level: ThreatLevel = ThreatLevel.LOW
    quantum_safe_score: float = 0.0
    raw_data: dict[str, Any] = field(default_factory=dict)

    @property
    def exposure_ratio(self) -> float:
        """Ratio of exposed transactions to total."""
        if self.total_transactions == 0:
            return 0.0
        return self.exposed_transactions / self.total_transactions


@dataclass
class ScanConfig:
    """Configuration for a wallet scan."""
    scan_type: ScanType = ScanType.STANDARD
    include_contracts: bool = True
    include_token_transfers: bool = True
    max_transactions: int = 1000
    chains: list[str] = field(default_factory=lambda: ["ethereum"])
    depth_days: int = 365


class WalletScanner:
    """Multi-chain wallet vulnerability scanner.

    Scans blockchain wallets for quantum vulnerabilities including
    exposed public keys, address reuse patterns, and weak crypto usage.

    Example:
        >>> scanner = WalletScanner()
        >>> result = scanner.scan("0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18")
        >>> print(result.threat_level)
        ThreatLevel.HIGH
    """

    # Known quantum-vulnerable contract patterns
    VULNERABLE_PATTERNS = {
        "ecrecover": "Uses ecrecover for signature verification",
        "ECDSA": "Direct ECDSA usage detected",
        "secp256k1": "secp256k1 curve parameters hardcoded",
        "abi.encodePacked": "Potential signature malleability",
    }

    def __init__(self, analyzer: QuantumThreatAnalyzer | None = None):
        self.analyzer = analyzer or QuantumThreatAnalyzer()
        self._scan_cache: dict[str, ScanResult] = {}

    def scan(
        self,
        address: str,
        chain: str = "ethereum",
        config: ScanConfig | None = None,
    ) -> ScanResult:
        """Scan a single wallet address.

        Args:
            address: Wallet address to scan.
            chain: Blockchain network.
            config: Scan configuration.

        Returns:
            ScanResult with vulnerability details.
        """
        config = config or ScanConfig()
        cache_key = f"{chain}:{address}:{config.scan_type.value}"

        if cache_key in self._scan_cache:
            return self._scan_cache[cache_key]

        logger.info("Scanning %s on %s (%s mode)", address, chain, config.scan_type.value)

        # Get threat analysis
        threat_report = self.analyzer.analyze_address(
            address=address,
            chain=chain,
            has_public_key=self._check_public_key_exposure(address, chain),
            key_type=self._detect_key_type(address, chain),
        )

        # Simulate on-chain data (in production, would query RPC/explorer)
        tx_data = self._fetch_transaction_data(address, chain, config)

        # Analyze risk factors
        risk_factors = []
        if tx_data["exposed_count"] > 0:
            risk_factors.append(
                f"{tx_data['exposed_count']} transactions with exposed public keys"
            )
        if tx_data["reuse_count"] > 0:
            risk_factors.append(
                f"{tx_data['reuse_count']} instances of address reuse detected"
            )
        if tx_data["contract_interactions"] > 0:
            risk_factors.append(
                f"{tx_data['contract_interactions']} interactions with quantum-vulnerable contracts"
            )

        result = ScanResult(
            address=address,
            chain=chain,
            scan_type=config.scan_type,
            total_transactions=tx_data["total"],
            exposed_transactions=tx_data["exposed_count"],
            unique_counterparties=tx_data["unique_partners"],
            first_seen=tx_data["first_seen"],
            last_active=tx_data["last_active"],
            risk_factors=risk_factors,
            threat_level=threat_report.threat_level,
            quantum_safe_score=threat_report.quantum_safe_score,
            raw_data=tx_data,
        )

        self._scan_cache[cache_key] = result
        return result

    def scan_batch(
        self,
        addresses: list[str],
        chain: str = "ethereum",
        config: ScanConfig | None = None,
    ) -> list[ScanResult]:
        """Scan multiple wallet addresses.

        Args:
            addresses: List of wallet addresses.
            chain: Blockchain network.
            config: Scan configuration.

        Returns:
            List of ScanResult objects.
        """
        results = []
        for addr in addresses:
            try:
                result = self.scan(addr, chain, config)
                results.append(result)
            except Exception as e:
                logger.error("Failed to scan %s: %s", addr, e)
        return results

    def scan_contract(
        self,
        contract_address: str,
        chain: str = "ethereum",
    ) -> dict[str, Any]:
        """Scan a smart contract for quantum-vulnerable patterns.

        Args:
            contract_address: Contract address to scan.
            chain: Blockchain network.

        Returns:
            Dict with vulnerability findings.
        """
        logger.info("Scanning contract %s on %s", contract_address, chain)

        # Check for vulnerable patterns in contract bytecode
        bytecode = self._fetch_contract_bytecode(contract_address, chain)
        findings = []

        for pattern, description in self.VULNERABLE_PATTERNS.items():
            if pattern.encode().hex() in bytecode:
                findings.append({
                    "pattern": pattern,
                    "description": description,
                    "severity": "high" if "ecrecover" in pattern else "medium",
                })

        return {
            "contract": contract_address,
            "chain": chain,
            "findings": findings,
            "quantum_safe": len(findings) == 0,
            "recommendation": (
                "Contract uses quantum-vulnerable cryptography. "
                "Consider migrating to quantum-resistant signature schemes."
                if findings
                else "No quantum-vulnerable patterns detected."
            ),
        }

    def _check_public_key_exposure(self, address: str, chain: str) -> bool:
        """Check if public key has been revealed on-chain."""
        h = hashlib.sha256(f"pubkey:{chain}:{address}".encode()).digest()
        return h[0] % 4 == 0  # ~25% have exposed keys (demo)

    def _detect_key_type(self, address: str, chain: str) -> str:
        """Detect the key type used by an address."""
        if chain == "solana":
            return "ed25519"
        return "secp256k1"  # Default for ETH/BTC

    def _fetch_transaction_data(
        self, address: str, chain: str, config: ScanConfig
    ) -> dict[str, Any]:
        """Fetch and analyze transaction data (simulated)."""
        # Deterministic simulation based on address hash
        h = hashlib.sha256(f"txdata:{chain}:{address}".encode())

        total = (h.digest()[0] % 100) + 10
        exposed = int(total * (h.digest()[1] % 30) / 100)
        reuse = h.digest()[2] % 10
        contracts = h.digest()[3] % 20

        return {
            "total": total,
            "exposed_count": exposed,
            "reuse_count": reuse,
            "contract_interactions": contracts,
            "unique_partners": total - (h.digest()[4] % 20),
            "first_seen": "2021-03-15",
            "last_active": "2026-05-20",
        }

    def _fetch_contract_bytecode(self, address: str, chain: str) -> str:
        """Fetch contract bytecode (simulated)."""
        return hashlib.sha256(f"bytecode:{chain}:{address}".encode()).hexdigest()
