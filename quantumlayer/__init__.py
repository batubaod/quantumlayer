"""
QuantumLayer — Post-quantum cryptographic security for blockchain applications.

Provides lattice-based key encapsulation, hash-based signatures,
zero-knowledge proofs, multi-chain key management, and quantum threat assessment.
"""

__version__ = "1.0.0"
__author__ = "QuantumLayer Team"

from quantumlayer.core.entropy import QuantumRNG
from quantumlayer.core.lattice import KyberKEM
from quantumlayer.core.hash_signatures import SPHINCSPlus
from quantumlayer.core.zk_proofs import SchnorrZKP
from quantumlayer.vault.keyvault import KeyVault
from quantumlayer.threat.analyzer import QuantumThreatAnalyzer

__all__ = [
    "QuantumRNG",
    "KyberKEM",
    "SPHINCSPlus",
    "SchnorrZKP",
    "KeyVault",
    "QuantumThreatAnalyzer",
]
