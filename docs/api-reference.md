# API Reference

## Base URL
```
https://api.quantumlayer.io/v1
```

## Authentication
```
Authorization: Bearer <api_key>
```

## Endpoints

### POST /analyze
Analyze a blockchain address for quantum vulnerabilities.

**Request**:
```json
{
  "address": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
  "chain": "ethereum",
  "has_public_key": false,
  "is_contract": false,
  "key_type": "secp256k1"
}
```

**Response**:
```json
{
  "target": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18",
  "chain": "ethereum",
  "threat_level": "medium",
  "vulnerabilities": ["ecdsa_exposed"],
  "estimated_years_to_risk": 4.2,
  "recommendations": [
    "Migrate from secp256k1 to lattice-based keys (CRYSTALS-Dilithium)"
  ],
  "quantum_safe_score": 50.0
}
```

### POST /analyze/batch
Analyze multiple addresses in a single request.

### POST /keys/generate
Generate a quantum-safe key pair.

**Request**:
```json
{
  "scheme": "kyber",
  "security_level": 3
}
```

**Response**:
```json
{
  "public_key_hex": "a1b2c3...",
  "scheme": "kyber",
  "security_level": 3,
  "key_id": "f8a1b2c3d4e5f6a7"
}
```

### POST /scan
Scan wallets for quantum vulnerabilities.

### POST /migrate
Initiate a key migration plan.

### GET /timeline
Get quantum computing threat timeline.

### GET /vault/keys
List keys in the quantum-safe vault.

## Rate Limits
- Free tier: 100 requests/hour
- Pro tier: 10,000 requests/hour
- Enterprise: Unlimited

## Error Codes
- `400`: Invalid request parameters
- `401`: Unauthorized (invalid API key)
- `429`: Rate limit exceeded
- `500`: Internal server error
