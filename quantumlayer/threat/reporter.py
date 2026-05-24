"""Threat report generation and formatting.

Generates comprehensive quantum threat reports with risk scores,
recommendations, and actionable migration plans.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from quantumlayer.threat.analyzer import ThreatLevel, ThreatReport
from quantumlayer.threat.scanner import ScanResult


@dataclass
class MigrationPlan:
    """Key migration plan from classical to quantum-resistant."""
    source_scheme: str
    target_scheme: str
    steps: list[str] = field(default_factory=list)
    estimated_gas: int = 0
    estimated_time_hours: float = 0.0
    priority: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_scheme": self.source_scheme,
            "target_scheme": self.target_scheme,
            "steps": self.steps,
            "estimated_gas": self.estimated_gas,
            "estimated_time_hours": self.estimated_time_hours,
            "priority": self.priority,
        }


@dataclass
class ThreatSummary:
    """Aggregated threat summary for multiple addresses."""
    total_addresses: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    minimal_count: int = 0
    average_safe_score: float = 0.0
    most_vulnerable: str = ""
    migration_plans: list[MigrationPlan] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)


class ThreatReporter:
    """Generate and format quantum threat reports.

    Example:
        >>> reporter = ThreatReporter()
        >>> summary = reporter.generate_summary(reports)
        >>> print(reporter.format_markdown(summary))
    """

    # Recommended migration targets
    MIGRATION_TARGETS = {
        "secp256k1": ("CRYSTALS-Dilithium", "Lattice-based signature scheme, NIST PQC standard"),
        "ed25519": ("CRYSTALS-Dilithium", "Lattice-based, compatible with modern chains"),
        "secp256r1": ("CRYSTALS-Dilithium", "NIST PQC replacement for ECDSA"),
        "RSA": ("SPHINCS+", "Hash-based signature, conservative security"),
    }

    def generate_summary(
        self,
        reports: list[ThreatReport | ScanResult],
    ) -> ThreatSummary:
        """Generate aggregated threat summary from multiple reports.

        Args:
            reports: List of ThreatReport or ScanResult objects.

        Returns:
            ThreatSummary with aggregated statistics.
        """
        summary = ThreatSummary(total_addresses=len(reports))
        scores = []
        worst_score = 100.0
        worst_addr = ""

        for report in reports:
            level = report.threat_level
            score = report.quantum_safe_score
            scores.append(score)

            if level == ThreatLevel.CRITICAL:
                summary.critical_count += 1
            elif level == ThreatLevel.HIGH:
                summary.high_count += 1
            elif level == ThreatLevel.MEDIUM:
                summary.medium_count += 1
            elif level == ThreatLevel.LOW:
                summary.low_count += 1
            else:
                summary.minimal_count += 1

            if score < worst_score:
                worst_score = score
                worst_addr = report.target

            # Generate migration plan if needed
            if level in (ThreatLevel.CRITICAL, ThreatLevel.HIGH):
                plan = self._create_migration_plan(report)
                summary.migration_plans.append(plan)

        summary.average_safe_score = sum(scores) / len(scores) if scores else 0
        summary.most_vulnerable = worst_addr

        return summary

    def format_markdown(self, summary: ThreatSummary) -> str:
        """Format summary as Markdown report.

        Args:
            summary: ThreatSummary to format.

        Returns:
            Markdown-formatted report string.
        """
        lines = [
            "# Quantum Threat Assessment Report",
            "",
            f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(summary.timestamp))}",
            "",
            "## Executive Summary",
            "",
            f"- **Total Addresses Analyzed:** {summary.total_addresses}",
            f"- **Average Quantum-Safe Score:** {summary.average_safe_score:.1f}/100",
            f"- **Most Vulnerable:** `{summary.most_vulnerable}`",
            "",
            "## Threat Distribution",
            "",
            f"| Level | Count | Percentage |",
            f"|-------|-------|------------|",
            f"| 🔴 CRITICAL | {summary.critical_count} | {self._pct(summary.critical_count, summary.total_addresses)} |",
            f"| 🟠 HIGH | {summary.high_count} | {self._pct(summary.high_count, summary.total_addresses)} |",
            f"| 🟡 MEDIUM | {summary.medium_count} | {self._pct(summary.medium_count, summary.total_addresses)} |",
            f"| 🟢 LOW | {summary.low_count} | {self._pct(summary.low_count, summary.total_addresses)} |",
            f"| ⚪ MINIMAL | {summary.minimal_count} | {self._pct(summary.minimal_count, summary.total_addresses)} |",
            "",
        ]

        if summary.migration_plans:
            lines.extend([
                "## Migration Plans",
                "",
            ])
            for i, plan in enumerate(summary.migration_plans, 1):
                lines.extend([
                    f"### Plan {i}: {plan.source_scheme} → {plan.target_scheme}",
                    f"- **Priority:** {plan.priority}",
                    f"- **Estimated Gas:** {plan.estimated_gas:,}",
                    f"- **Estimated Time:** {plan.estimated_time_hours:.1f} hours",
                    "",
                    "**Steps:**",
                ])
                for j, step in enumerate(plan.steps, 1):
                    lines.append(f"{j}. {step}")
                lines.append("")

        lines.extend([
            "## Recommendations",
            "",
            "1. **Immediate:** Migrate CRITICAL addresses to quantum-resistant keys",
            "2. **Short-term (6 months):** Begin HIGH priority migrations",
            "3. **Medium-term (1 year):** Complete all MEDIUM+ migrations",
            "4. **Ongoing:** Monitor quantum computing progress and adjust timeline",
            "",
            "---",
            "*Generated by QuantumLayer — Quantum-Resistant Blockchain Security Platform*",
        ])

        return "\n".join(lines)

    def format_json(self, summary: ThreatSummary) -> str:
        """Format summary as JSON.

        Args:
            summary: ThreatSummary to format.

        Returns:
            JSON-formatted string.
        """
        data = {
            "timestamp": summary.timestamp,
            "total_addresses": summary.total_addresses,
            "average_safe_score": round(summary.average_safe_score, 2),
            "most_vulnerable": summary.most_vulnerable,
            "distribution": {
                "critical": summary.critical_count,
                "high": summary.high_count,
                "medium": summary.medium_count,
                "low": summary.low_count,
                "minimal": summary.minimal_count,
            },
            "migration_plans": [p.to_dict() for p in summary.migration_plans],
        }
        return json.dumps(data, indent=2)

    def _create_migration_plan(self, report: ThreatReport | ScanResult) -> MigrationPlan:
        """Create a migration plan for a vulnerable address."""
        source = "secp256k1"  # Default
        target, _ = self.MIGRATION_TARGETS.get(
            source, ("CRYSTALS-Dilithium", "Lattice-based")
        )

        return MigrationPlan(
            source_scheme=source,
            target_scheme=target,
            steps=[
                f"Generate new {target} keypair for {report.target}",
                "Sign migration transaction with current key",
                f"Register new {target} public key on-chain",
                "Verify migration with ZK proof of key ownership",
                "Update all connected services with new key",
                "Revoke old ECDSA key after grace period (30 days)",
            ],
            estimated_gas=150000,
            estimated_time_hours=2.0,
            priority="critical" if report.threat_level == ThreatLevel.CRITICAL else "high",
        )

    def _pct(self, count: int, total: int) -> str:
        """Calculate percentage string."""
        if total == 0:
            return "0%"
        return f"{(count / total) * 100:.1f}%"
