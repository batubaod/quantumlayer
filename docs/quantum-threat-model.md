# Quantum Threat Model

## Executive Summary

Quantum computing poses an existential threat to current blockchain cryptography. This document outlines the specific attack vectors, affected systems, and mitigation strategies provided by QuantumLayer.

## Affected Cryptographic Primitives

### 1. Elliptic Curve Digital Signature Algorithm (ECDSA)
- **Used by**: Ethereum, Bitcoin, Cosmos
- **Vulnerability**: Shor's algorithm solves ECDLP in polynomial time
- **Impact**: Private key derivation from public key
- **Timeline**: Critical by 2030+

### 2. EdDSA (Ed25519)
- **Used by**: Solana, Polkadot, Near
- **Vulnerability**: Same as ECDSA (discrete log problem)
- **Impact**: Private key recovery from signatures
- **Timeline**: Critical by 2030+

### 3. RSA
- **Used by**: Some bridge validators, legacy systems
- **Vulnerability**: Shor's algorithm factors large integers
- **Impact**: Complete break of RSA-2048 and below
- **Timeline**: Critical by 2030+

### 4. SHA-256 / Keccak-256
- **Used by**: Address derivation, Merkle trees, PoW
- **Vulnerability**: Grover's algorithm (square root speedup)
- **Impact**: Reduced collision resistance (256 → 128 bit)
- **Timeline**: Medium-term concern, not immediate break

## Attack Scenarios

### Scenario 1: Public Key Exposure
**Risk Level**: CRITICAL

When a user sends a transaction, their public key is revealed on-chain. A quantum computer could:
1. Extract the public key from any spent transaction
2. Derive the private key using Shor's algorithm
3. Drain all funds from the address

**Mitigation**: Migrate to quantum-resistant keys before quantum computers reach sufficient qubits.

### Scenario 2: Harvest Now, Decrypt Later
**Risk Level**: HIGH

Attackers can:
1. Record all blockchain transactions today
2. Wait for quantum computers to mature
3. Batch-derive private keys from exposed public keys
4. Drain vulnerable addresses

**Mitigation**: Proactive key migration, even for currently dormant addresses.

### Scenario 3: Smart Contract Signature Bypass
**Risk Level**: HIGH

Contracts using `ecrecover()` for authorization:
1. Quantum attacker derives validator private keys
2. Forges signatures for unauthorized operations
3. Bypasses access control mechanisms

**Mitigation**: Upgrade contracts to use quantum-resistant signature verification.

## QuantumLayer Defense Strategy

### Layer 1: Assessment
- Scan wallets for quantum vulnerability
- Assess exposure level and timeline
- Prioritize high-value targets

### Layer 2: Key Migration
- Generate quantum-resistant key pairs
- On-chain migration with ZK proof of ownership
- Timelock protection for batch migrations

### Layer 3: Ongoing Protection
- Continuous monitoring of quantum computing progress
- Automated key rotation before threat materializes
- Emergency migration capabilities
