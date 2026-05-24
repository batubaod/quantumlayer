# QuantumLayer — Architecture

## System Overview

QuantumLayer is a modular quantum-resistant blockchain security platform consisting of four core subsystems:

```
┌─────────────────────────────────────────────────────────────┐
│                    QuantumLayer Platform                     │
├──────────┬──────────┬──────────┬────────────────────────────┤
│  Core    │  Chain   │  Vault   │  Threat                    │
│  Crypto  │  Adapters│  System  │  Engine                    │
├──────────┼──────────┼──────────┼────────────────────────────┤
│ Lattice  │ Ethereum │ KeyVault │ Analyzer                   │
│ Hash-Sig │ Solana   │ Rotation │ Scanner                    │
│ ZK Proof │ Cosmos   │ Migration│ Reporter                   │
│ Entropy  │ Registry │          │                            │
├──────────┴──────────┴──────────┴────────────────────────────┤
│                    REST API (FastAPI)                        │
├─────────────────────────────────────────────────────────────┤
│              Smart Contracts (Solidity)                      │
│         QuantumKeyRegistry    KeyMigration                  │
└─────────────────────────────────────────────────────────────┘
```

## Core Cryptography

### Lattice-Based (CRYSTALS-Kyber)
- Key Encapsulation Mechanism (KEM)
- Polynomial arithmetic over Module-LWE rings
- IND-CCA2 secure
- Security levels: 1 (Kyber-512), 3 (Kyber-768), 5 (Kyber-1024)

### Hash-Based (SPHINCS+)
- Stateless hash-based signatures
- Based on SPHINCS-256 with improvements
- Minimal security assumptions (only hash function security)
- NIST PQC Round 3 winner

### Zero-Knowledge Proofs
- Schnorr protocol for discrete log knowledge
- Interactive and non-interactive (Fiat-Shamir) modes
- Used for migration proof of key ownership

## Multi-Chain Architecture

Each chain adapter implements the `ChainAdapter` interface:

```python
class ChainAdapter(ABC):
    async def get_public_key(self, address: str) -> bytes
    async def register_key(self, key: QuantumKey, tx_params: dict) -> str
    async def migrate_key(self, migration: Migration) -> str
    async def verify_signature(self, msg: bytes, sig: bytes, addr: str) -> bool
```

## Threat Model

### Quantum Attack Vectors
1. **Shor's Algorithm** — Breaks ECDSA/RSA in polynomial time
2. **Grover's Algorithm** — Halves hash security (SHA-256 → 128-bit)
3. **Quantum Period Finding** — Attacks to blockchain consensus

### Risk Timeline
- 2026-2028: Early warning (100-500 logical qubits)
- 2028-2030: Approaching threat (1000+ logical qubits)
- 2030+: Critical risk for ECDSA-protected assets

## Security Properties

- **Forward Secrecy**: Compromised quantum key doesn't reveal past messages
- **Post-Quantum Security**: All cryptographic primitives resist quantum attacks
- **Zero-Knowledge**: Migration proofs don't reveal old private keys
- **Timelock Protection**: Batch migrations have 48h security delay
