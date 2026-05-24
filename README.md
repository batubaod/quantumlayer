<p align="center">
  <img src="https://img.shields.io/badge/Quantum--Resistant-✓-00d4aa?style=flat-square" alt="Quantum-Resistant">
  <img src="https://img.shields.io/badge/NIST_PQC-Approved-blue?style=flat-square" alt="NIST PQC">
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT License">
  <img src="https://img.shields.io/badge/Python-3.11+-yellow?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/Tests-Passing-brightgreen?style=flat-square" alt="Tests Passing">
  <img src="https://img.shields.io/badge/Solidity-0.8.20-363636?style=flat-square" alt="Solidity">
</p>

# 🔐 QuantumLayer

**Quantum-Resistant Blockchain Security Platform**

QuantumLayer protects blockchain assets against quantum computing threats. It provides post-quantum cryptographic key management, vulnerability assessment, and seamless key migration across multiple blockchains.

## Why QuantumLayer?

Quantum computers will break ECDSA signatures that protect **every major blockchain**. QuantumLayer lets you:

- 🔍 **Assess** — Scan wallets for quantum vulnerability exposure
- 🔑 **Migrate** — Move from classical to quantum-resistant keys
- 🛡️ **Protect** — Manage quantum-safe keys across Ethereum, Solana, Cosmos
- 📊 **Monitor** — Track quantum computing threat timeline

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    QuantumLayer Platform                     │
├──────────┬──────────┬──────────┬────────────────────────────┤
│  Core    │  Chain   │  Vault   │  Threat                    │
│  Crypto  │  Adapters│  System  │  Engine                    │
├──────────┼──────────┼──────────┼────────────────────────────┤
│ Lattice  │ Ethereum │ KeyVault │ Threat Assessment          │
│ Hash-Sig │ Solana   │ Rotation │ Wallet Scanner             │
│ ZK Proof │ Cosmos   │ Migration│ Report Generator           │
│ Entropy  │ Registry │          │                            │
├──────────┴──────────┴──────────┴────────────────────────────┤
│                    REST API (FastAPI)                        │
├─────────────────────────────────────────────────────────────┤
│              Smart Contracts (Solidity)                      │
│         QuantumKeyRegistry    KeyMigration                  │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Installation

```bash
pip install quantumlayer
```

### Analyze a Wallet

```python
from quantumlayer.threat import QuantumThreatAnalyzer

analyzer = QuantumThreatAnalyzer()
report = analyzer.analyze_address(
    "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
    chain="ethereum"
)

print(f"Threat Level: {report.threat_level}")
print(f"Quantum-Safe Score: {report.quantum_safe_score}/100")
print(f"Years to Risk: {report.estimated_years_to_risk}")
```

### Generate Quantum-Safe Keys

```python
from quantumlayer.core.lattice import LatticeKeyPair

# Generate CRYSTALS-Kyber key pair (NIST PQC standard)
keypair = LatticeKeyPair.generate(security_level=3)

# Encapsulate a shared secret
ciphertext, shared_secret = keypair.public_key.encapsulate()

# Decapsulate on the other side
recovered = keypair.private_key.decapsulate(ciphertext)
assert recovered == shared_secret
```

### Sign with SPHINCS+ (Hash-Based Signatures)

```python
from quantumlayer.core.hash_signatures import SPHINCSKeyPair

keypair = SPHINCSKeyPair.generate()
message = b"Quantum-safe transaction data"

# Sign
signature = keypair.private_key.sign(message)

# Verify
assert keypair.public_key.verify(message, signature)
```

### REST API

```bash
# Start the API server
uvicorn quantumlayer.api.server:app --host 0.0.0.0 --port 8000

# Analyze an address
curl -X POST http://localhost:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"address": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18", "chain": "ethereum"}'

# Generate quantum-safe keys
curl -X POST http://localhost:8000/api/v1/keys/generate \
  -H "Content-Type: application/json" \
  -d '{"scheme": "kyber", "security_level": 3}'

# Get quantum threat timeline
curl http://localhost:8000/api/v1/timeline
```

## Supported Cryptographic Schemes

| Scheme | Type | NIST Status | Security Level |
|--------|------|-------------|----------------|
| CRYSTALS-Kyber | KEM | ✅ Standard | 1, 3, 5 |
| CRYSTALS-Dilithium | Signature | ✅ Standard | 2, 3, 5 |
| SPHINCS+ | Signature | ✅ Standard | 1, 3, 5 |
| FALCON | Signature | ✅ Standard | 1, 5 |

## Smart Contracts

### QuantumKeyRegistry.sol
On-chain registry for quantum-resistant public keys. Supports:
- Key registration with multiple schemes
- Key expiration and renewal
- Migration from ECDSA to quantum-safe keys
- ZK proof of key ownership

### KeyMigration.sol
Batch migration with security features:
- Timelock protection (48h delay)
- Emergency revert capability
- Merkle proof verification
- Pause/unpause for emergencies

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=quantumlayer --cov-report=html

# Run specific module
pytest tests/test_lattice.py -v
```

## Docker

```bash
# Build
docker build -t quantumlayer .

# Run API server
docker run -p 8000:8000 quantumlayer

# Run with docker-compose
docker-compose up -d
```

## Project Structure

```
quantumlayer/
├── quantumlayer/
│   ├── core/           # Cryptographic primitives
│   │   ├── lattice.py          # CRYSTALS-Kyber KEM
│   │   ├── hash_signatures.py  # SPHINCS+ signatures
│   │   ├── zk_proofs.py        # Zero-knowledge proofs
│   │   └── entropy.py          # Quantum-safe randomness
│   ├── chains/         # Blockchain adapters
│   │   ├── ethereum.py         # Ethereum key management
│   │   ├── solana.py           # Solana key management
│   │   ├── cosmos.py           # Cosmos key management
│   │   └── registry.py         # Multi-chain registry
│   ├── vault/          # Key storage & management
│   │   ├── keyvault.py         # Encrypted key vault
│   │   ├── rotation.py         # Automated key rotation
│   │   └── migration.py        # On-chain key migration
│   ├── threat/         # Threat assessment
│   │   ├── analyzer.py         # Quantum threat analysis
│   │   ├── scanner.py          # Wallet vulnerability scanner
│   │   └── reporter.py         # Threat report generation
│   └── api/            # REST API
│       ├── server.py           # FastAPI application
│       └── routes.py           # API endpoints
├── contracts/          # Solidity smart contracts
├── tests/              # Test suite
├── docs/               # Documentation
└── .github/            # CI/CD workflows
```

## Threat Timeline

| Year | Qubits | Threat Level | Action Required |
|------|--------|-------------|-----------------|
| 2026 | ~500 | ⚠️ Early Warning | Begin planning |
| 2028 | ~1,000 | 🟡 Approaching | Start migrations |
| 2030 | ~4,000 | 🔴 Critical | Complete migrations |
| 2033+ | ~10,000 | ☠️ Full Threat | ECDSA fully broken |

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## License

MIT License — see [LICENSE](LICENSE) for details.

## Acknowledgments

- NIST Post-Quantum Cryptography Standardization
- CRYSTALS team (Kyber & Dilithium)
- SPHINCS+ team
- Open Quantum Safe project

---

<p align="center">
  <b>Protect your assets. Migrate before it's too late.</b>
</p>
