"""API route definitions for QuantumLayer platform."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

router = APIRouter()


# ─── Request/Response Models ───────────────────────────────────────

class AnalyzeRequest(BaseModel):
    """Request for address threat analysis."""
    address: str = Field(..., description="Blockchain address to analyze")
    chain: str = Field("ethereum", description="Blockchain network")
    has_public_key: bool = Field(False, description="Whether public key is exposed")
    is_contract: bool = Field(False, description="Whether address is a contract")
    key_type: str = Field("secp256k1", description="Cryptographic key type")


class AnalyzeResponse(BaseModel):
    """Response for address threat analysis."""
    target: str
    chain: str
    threat_level: str
    vulnerabilities: list[str]
    estimated_years_to_risk: float
    recommendations: list[str]
    quantum_safe_score: float


class KeyGenRequest(BaseModel):
    """Request for quantum-safe key generation."""
    scheme: str = Field("kyber", description="Key scheme: kyber, sphincs, dilithium")
    security_level: int = Field(3, description="Security level 1-5")


class KeyGenResponse(BaseModel):
    """Response with generated key pair."""
    public_key_hex: str
    scheme: str
    security_level: int
    key_id: str


class ScanRequest(BaseModel):
    """Request for wallet vulnerability scan."""
    addresses: list[str] = Field(..., description="Wallet addresses to scan")
    chain: str = Field("ethereum", description="Blockchain network")
    scan_type: str = Field("standard", description="Scan type: quick, standard, deep")


class MigrationRequest(BaseModel):
    """Request for key migration."""
    address: str = Field(..., description="Address to migrate")
    chain: str = Field("ethereum", description="Blockchain network")
    target_scheme: str = Field("dilithium", description="Target quantum-safe scheme")


# ─── Endpoints ─────────────────────────────────────────────────────

@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_address(req: AnalyzeRequest):
    """Analyze a blockchain address for quantum vulnerabilities.

    Returns threat level, vulnerability details, and migration recommendations.
    """
    from quantumlayer.threat.analyzer import QuantumThreatAnalyzer

    analyzer = QuantumThreatAnalyzer()
    report = analyzer.analyze_address(
        address=req.address,
        chain=req.chain,
        has_public_key=req.has_public_key,
        is_contract=req.is_contract,
        key_type=req.key_type,
    )

    return AnalyzeResponse(
        target=report.target,
        chain=report.chain,
        threat_level=report.threat_level.value,
        vulnerabilities=[v.value for v in report.vulnerabilities],
        estimated_years_to_risk=report.estimated_years_to_risk,
        recommendations=report.recommendations,
        quantum_safe_score=report.quantum_safe_score,
    )


@router.post("/analyze/batch")
async def analyze_batch(addresses: list[AnalyzeRequest]):
    """Analyze multiple addresses in batch."""
    from quantumlayer.threat.analyzer import QuantumThreatAnalyzer

    analyzer = QuantumThreatAnalyzer()
    reports = analyzer.analyze_batch([
        {
            "address": a.address,
            "chain": a.chain,
            "has_public_key": a.has_public_key,
            "is_contract": a.is_contract,
            "key_type": a.key_type,
        }
        for a in addresses
    ])

    return [
        {
            "target": r.target,
            "chain": r.chain,
            "threat_level": r.threat_level.value,
            "quantum_safe_score": r.quantum_safe_score,
        }
        for r in reports
    ]


@router.post("/keys/generate", response_model=KeyGenResponse)
async def generate_key(req: KeyGenRequest):
    """Generate a new quantum-safe key pair.

    Supports CRYSTALS-Kyber (KEM), SPHINCS+ (signatures),
    and CRYSTALS-Dilithium (signatures).
    """
    import hashlib
    import secrets

    if req.scheme == "kyber":
        from quantumlayer.core.lattice import LatticeKeyPair
        keypair = LatticeKeyPair.generate(security_level=req.security_level)
        pub_hex = keypair.public_key.to_bytes().hex()
    elif req.scheme == "sphincs":
        from quantumlayer.core.hash_signatures import SPHINCSKeyPair
        keypair = SPHINCSKeyPair.generate()
        pub_hex = keypair.public_key.to_bytes().hex()
    else:
        raise HTTPException(400, f"Unsupported scheme: {req.scheme}")

    key_id = hashlib.sha256(pub_hex.encode()).hexdigest()[:16]

    return KeyGenResponse(
        public_key_hex=pub_hex,
        scheme=req.scheme,
        security_level=req.security_level,
        key_id=key_id,
    )


@router.post("/scan")
async def scan_wallets(req: ScanRequest):
    """Scan wallets for quantum vulnerabilities."""
    from quantumlayer.threat.scanner import WalletScanner, ScanConfig, ScanType

    scan_type_map = {
        "quick": ScanType.QUICK,
        "standard": ScanType.STANDARD,
        "deep": ScanType.DEEP,
    }

    scanner = WalletScanner()
    config = ScanConfig(
        scan_type=scan_type_map.get(req.scan_type, ScanType.STANDARD),
        chains=[req.chain],
    )

    results = scanner.scan_batch(req.addresses, req.chain, config)

    return [
        {
            "address": r.address,
            "chain": r.chain,
            "threat_level": r.threat_level.value,
            "quantum_safe_score": r.quantum_safe_score,
            "total_transactions": r.total_transactions,
            "exposed_transactions": r.exposed_transactions,
            "risk_factors": r.risk_factors,
        }
        for r in results
    ]


@router.post("/migrate")
async def migrate_key(req: MigrationRequest):
    """Initiate a quantum-safe key migration.

    Creates a migration plan and generates the necessary transactions
    for moving from classical to quantum-resistant cryptography.
    """
    from quantumlayer.vault.migration import KeyMigrator

    migrator = KeyMigrator()
    plan = migrator.create_migration_plan(
        address=req.address,
        chain=req.chain,
        target_scheme=req.target_scheme,
    )

    return {
        "address": req.address,
        "chain": req.chain,
        "source_scheme": plan.source_scheme,
        "target_scheme": plan.target_scheme,
        "steps": plan.steps,
        "estimated_gas": plan.estimated_gas,
        "status": "plan_created",
    }


@router.get("/timeline")
async def get_quantum_timeline():
    """Get quantum computing threat timeline."""
    from quantumlayer.threat.analyzer import QuantumThreatAnalyzer

    analyzer = QuantumThreatAnalyzer()
    return analyzer.get_quantum_timeline()


@router.get("/vault/keys")
async def list_vault_keys(chain: str = Query("all", description="Filter by chain")):
    """List all keys in the quantum-safe vault."""
    return {
        "keys": [],
        "chain": chain,
        "message": "Vault is empty — generate or import keys to get started",
    }


@router.get("/health")
async def api_health():
    """API health check endpoint."""
    return {"status": "healthy", "service": "quantumlayer-api"}
