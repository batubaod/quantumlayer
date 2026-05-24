# Migration Guide

## Overview

This guide walks through migrating blockchain keys from classical cryptography (ECDSA) to quantum-resistant schemes using QuantumLayer.

## Prerequisites

- QuantumLayer CLI installed
- Wallet with funds for gas
- Backup of current private key (securely stored)

## Step-by-Step Migration

### 1. Assess Vulnerability

```bash
quantumlayer analyze 0xYourAddress --chain ethereum
```

Review the threat report and determine urgency.

### 2. Generate Quantum-Safe Keys

```bash
quantumlayer keygen --scheme dilithium --security-level 3
```

This generates a new CRYSTALS-Dilithium key pair.

### 3. Create Migration Plan

```bash
quantumlayer migrate plan \
  --address 0xYourAddress \
  --target-scheme dilithium \
  --chain ethereum
```

Review the migration plan, estimated gas, and timeline.

### 4. Execute Migration

```bash
quantumlayer migrate execute \
  --plan migration-plan.json \
  --sign-with current-key
```

This will:
1. Sign a migration transaction with your current key
2. Register the new quantum-safe key on-chain
3. Generate a ZK proof of key ownership
4. Submit the migration to the QuantumKeyRegistry contract

### 5. Verify Migration

```bash
quantumlayer migrate verify \
  --address 0xYourAddress \
  --chain ethereum
```

Confirm the new key is registered and active.

### 6. Update Services

Update any services, dApps, or bots that use your address to recognize the new quantum-safe key.

### 7. Revoke Old Key (After Grace Period)

```bash
quantumlayer key revoke \
  --address 0xYourAddress \
  --scheme ecdsa \
  --chain ethereum
```

**⚠️ Only do this after confirming all services work with the new key.**

## Batch Migration

For organizations with many addresses:

```bash
quantumlayer migrate batch \
  --input addresses.csv \
  --target-scheme dilithium \
  --chain ethereum \
  --batch-size 50
```

## Timeline Recommendations

| Threat Level | Recommended Action | Deadline |
|-------------|-------------------|----------|
| CRITICAL | Migrate immediately | Now |
| HIGH | Migrate within 6 months | 2026-Q4 |
| MEDIUM | Migrate within 1 year | 2027-Q2 |
| LOW | Plan migration | 2027-Q4 |
| MINIMAL | Monitor | Ongoing |
