"""
Risk Scorer — Enhanced with Explainability & Audit Report Generation
Calculates a 0-100 risk score with weighted factors and human-readable explanations.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List

from osint.orchestrator import ScanResult
from extraction.identifier_extractor import ExtractionResult
from extraction.sensitive_detector import SensitiveReport
from correlation.correlator import CorrelationResult

logger = logging.getLogger(__name__)


@dataclass
class RiskBreakdown:
    """Individual factor contribution."""

    factor: str
    weight: float
    raw_value: float
    weighted_score: float
    details: str = ""
    explanation: str = ""  # human-readable WHY


@dataclass
class RiskReport:
    """Final risk assessment with explanations."""

    total_score: float = 0.0
    level: str = "LOW"
    breakdown: List[RiskBreakdown] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    audit_summary: str = ""

    def to_dict(self) -> dict:
        return {
            "total_score": round(self.total_score, 1),
            "level": self.level,
            "breakdown": [
                {
                    "factor": b.factor,
                    "weight": b.weight,
                    "raw_value": round(b.raw_value, 2),
                    "weighted_score": round(b.weighted_score, 1),
                    "details": b.details,
                    "explanation": b.explanation,
                }
                for b in self.breakdown
            ],
            "recommendations": self.recommendations,
            "audit_summary": self.audit_summary,
        }


# ── Weight configuration ─────────────────────────────────────────────
WEIGHTS = {
    "platform_spread":   15,
    "leaked_api_keys":   20,
    "exposed_emails":    10,
    "exposed_phones":    10,
    "sensitive_data":    15,
    "breach_exposure":   15,
    "identity_linkage":  10,
    "metadata_leaks":     5,
}

TOTAL_POSSIBLE = sum(WEIGHTS.values())  # 100


def calculate_risk(
    scan: ScanResult,
    extraction: ExtractionResult,
    sensitive: SensitiveReport,
    correlation: CorrelationResult,
) -> RiskReport:
    """Calculate the overall digital footprint risk score with explanations."""

    report = RiskReport()

    # ── 1) Platform spread (0-15) ────────────────────────────────────
    platforms_found = len(scan.successful_platforms)
    max_platforms = max(len(scan.results), 1)
    platform_ratio = min(platforms_found / max_platforms, 1.0)
    ps = platform_ratio * WEIGHTS["platform_spread"]
    report.breakdown.append(RiskBreakdown(
        factor="Platform Spread",
        weight=WEIGHTS["platform_spread"],
        raw_value=platforms_found,
        weighted_score=ps,
        details=f"Found on {platforms_found}/{max_platforms} platforms",
        explanation=f"The target was found on {platforms_found} out of {max_platforms} scanned platforms, "
                    f"indicating {'high' if platforms_found >= 3 else 'moderate' if platforms_found >= 2 else 'low'} "
                    f"digital visibility. More platforms mean a larger attack surface for social engineering.",
    ))

    # ── 2) Leaked API keys (0-20) ────────────────────────────────────
    severity_multiplier = {"CRITICAL": 1.0, "HIGH": 0.7, "MEDIUM": 0.4, "LOW": 0.1}
    key_score = 0.0
    key_details = []
    for key in extraction.api_keys:
        sev = key.get("severity", "MEDIUM")
        key_score += severity_multiplier.get(sev, 0.4)
        key_details.append(f"{key['service']} ({sev})")
    key_score = min(key_score, 1.0) * WEIGHTS["leaked_api_keys"]
    report.breakdown.append(RiskBreakdown(
        factor="Leaked API Keys",
        weight=WEIGHTS["leaked_api_keys"],
        raw_value=len(extraction.api_keys),
        weighted_score=key_score,
        details=f"{len(extraction.api_keys)} keys found",
        explanation=f"Found {len(extraction.api_keys)} exposed API keys/tokens: "
                    f"{', '.join(key_details[:3]) if key_details else 'none'}. "
                    f"Exposed keys can lead to unauthorized access, data breaches, and financial loss."
                    if key_details else "No exposed API keys or tokens were detected.",
    ))

    # ── 3) Exposed emails (0-10) ─────────────────────────────────────
    email_count = len(set(scan.all_emails + extraction.emails))
    email_score = min(email_count / 5, 1.0) * WEIGHTS["exposed_emails"]
    report.breakdown.append(RiskBreakdown(
        factor="Exposed Emails",
        weight=WEIGHTS["exposed_emails"],
        raw_value=email_count,
        weighted_score=email_score,
        details=f"{email_count} unique emails exposed",
        explanation=f"{email_count} unique email addresses were discovered across public profiles and content. "
                    f"Exposed emails increase phishing risk and enable credential stuffing attacks."
                    if email_count > 0 else "No email addresses were found in public data.",
    ))

    # ── 4) Exposed phones (0-10) ─────────────────────────────────────
    phone_count = len(extraction.phones)
    phone_score = min(phone_count / 3, 1.0) * WEIGHTS["exposed_phones"]
    report.breakdown.append(RiskBreakdown(
        factor="Exposed Phones",
        weight=WEIGHTS["exposed_phones"],
        raw_value=phone_count,
        weighted_score=phone_score,
        details=f"{phone_count} phone numbers found",
        explanation=f"{phone_count} phone numbers were found publicly accessible. "
                    f"Exposed phone numbers enable SIM-swapping attacks, vishing, and can bypass 2FA."
                    if phone_count > 0 else "No phone numbers were found in public data.",
    ))

    # ── 5) Sensitive data (0-15) ─────────────────────────────────────
    sens_score = 0.0
    if sensitive.critical_count > 0:
        sens_score = 1.0
    elif sensitive.high_count > 0:
        sens_score = 0.7
    elif sensitive.total > 0:
        sens_score = 0.4
    sens_weighted = sens_score * WEIGHTS["sensitive_data"]
    report.breakdown.append(RiskBreakdown(
        factor="Sensitive Data Leaks",
        weight=WEIGHTS["sensitive_data"],
        raw_value=sensitive.total,
        weighted_score=sens_weighted,
        details=f"{sensitive.critical_count} critical, {sensitive.high_count} high severity findings",
        explanation=f"Detected {sensitive.total} sensitive data exposures "
                    f"({sensitive.critical_count} critical, {sensitive.high_count} high severity). "
                    f"This includes credentials, PII, and private keys that could be exploited."
                    if sensitive.total > 0 else "No sensitive data patterns were detected in public content.",
    ))

    # ── 6) Breach exposure (0-15) ────────────────────────────────────
    breach_result = scan.results.get("BreachDB")
    breach_count = 0
    if breach_result and breach_result.ok:
        breach_count = breach_result.extra.get("breaches_found", 0)
    breach_score = min(breach_count / 4, 1.0) * WEIGHTS["breach_exposure"]
    report.breakdown.append(RiskBreakdown(
        factor="Breach Exposure",
        weight=WEIGHTS["breach_exposure"],
        raw_value=breach_count,
        weighted_score=breach_score,
        details=f"Found in {breach_count} data breaches",
        explanation=f"The target's data was found in {breach_count} known data breaches. "
                    f"Breach exposure means passwords, emails, and personal data may already be in attacker databases."
                    if breach_count > 0 else "No data breach exposure was detected.",
    ))

    # ── 7) Identity linkage (0-10) ───────────────────────────────────
    cross_plat = correlation.cross_platform_count
    linkage_score = min(cross_plat / 5, 1.0) * WEIGHTS["identity_linkage"]
    report.breakdown.append(RiskBreakdown(
        factor="Cross-Platform Identity Linkage",
        weight=WEIGHTS["identity_linkage"],
        raw_value=cross_plat,
        weighted_score=linkage_score,
        details=f"{cross_plat} cross-platform correlations (confidence: {correlation.identity_confidence:.0%})",
        explanation=f"Found {cross_plat} cross-platform identity correlations with "
                    f"{correlation.identity_confidence:.0%} confidence. "
                    f"Strong cross-platform linkage means an attacker can build a comprehensive profile."
                    if cross_plat > 0 else "No significant cross-platform identity correlations were found.",
    ))

    # ── 8) Metadata leaks (0-5) ──────────────────────────────────────
    meta_count = len(extraction.metadata_leaks)
    meta_score = min(meta_count / 3, 1.0) * WEIGHTS["metadata_leaks"]
    leak_types = [m["type"] for m in extraction.metadata_leaks[:3]]
    report.breakdown.append(RiskBreakdown(
        factor="Metadata Leaks",
        weight=WEIGHTS["metadata_leaks"],
        raw_value=meta_count,
        weighted_score=meta_score,
        details=f"{meta_count} metadata leaks: {', '.join(leak_types) if leak_types else 'none'}",
        explanation=f"Detected {meta_count} personal metadata leaks ({', '.join(leak_types)}). "
                    f"Metadata such as employer, DOB, or address can be used for targeted attacks."
                    if meta_count > 0 else "No personal metadata leaks were detected.",
    ))

    # ── Total ────────────────────────────────────────────────────────
    report.total_score = sum(b.weighted_score for b in report.breakdown)
    report.level = _level(report.total_score)

    # ── Recommendations ──────────────────────────────────────────────
    report.recommendations = _generate_recommendations(scan, extraction, sensitive, report.total_score, breach_count)

    # ── Audit summary ────────────────────────────────────────────────
    report.audit_summary = _generate_audit_summary(scan, extraction, sensitive, correlation, report)

    logger.info("Risk score: %.1f (%s)", report.total_score, report.level)
    return report


def _level(score: float) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MODERATE"
    return "LOW"


def _generate_recommendations(
    scan: ScanResult,
    extraction: ExtractionResult,
    sensitive: SensitiveReport,
    score: float,
    breach_count: int,
) -> List[str]:
    recs: list[str] = []

    if len(extraction.api_keys) > 0:
        recs.append("🔑 Immediately rotate all exposed API keys and tokens")

    if sensitive.critical_count > 0:
        recs.append("🚨 Critical credentials detected — revoke and change passwords immediately")

    if breach_count > 0:
        recs.append("💀 Data found in breach databases — change passwords for all affected accounts")

    if len(scan.successful_platforms) >= 3:
        recs.append("🌐 High platform visibility — review privacy settings on all platforms")

    if len(set(scan.all_emails + extraction.emails)) > 2:
        recs.append("📧 Multiple emails exposed — enable 2FA and check haveibeenpwned.com")

    if len(extraction.phones) > 0:
        recs.append("📱 Phone numbers discoverable — remove from public profiles")

    if len(extraction.aadhaar_numbers) > 0:
        recs.append("🆔 Aadhaar numbers detected — file complaint with UIDAI for potential misuse")

    if len(extraction.metadata_leaks) > 0:
        recs.append("📋 Personal metadata exposed — remove employer/DOB/address from public profiles")

    if len(extraction.ip_addresses) > 0:
        recs.append("🌐 IP addresses found — consider using a VPN for better privacy")

    if score < 25:
        recs.append("✅ Low exposure — continue monitoring periodically")

    return recs


def _generate_audit_summary(
    scan: ScanResult,
    extraction: ExtractionResult,
    sensitive: SensitiveReport,
    correlation: CorrelationResult,
    report: RiskReport,
) -> str:
    """Generate a human-readable privacy audit report."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"═══════════════════════════════════════════════════════════",
        f"  PRIVACY RISK INTELLIGENCE AUDIT REPORT",
        f"  Generated: {timestamp}",
        f"  Target Query: {scan.query}",
        f"  Risk Score: {report.total_score:.1f}/100 ({report.level})",
        f"═══════════════════════════════════════════════════════════",
        f"",
        f"EXECUTIVE SUMMARY:",
        f"  The target '{scan.query}' was scanned across {len(scan.results)} platforms.",
        f"  {len(scan.successful_platforms)} platforms returned data.",
        f"  {extraction.total_identifiers} unique identifiers were extracted.",
        f"  {correlation.cross_platform_count} cross-platform correlations found.",
        f"  {sensitive.total} sensitive data exposures detected.",
        f"",
        f"RISK FACTORS:",
    ]

    for b in report.breakdown:
        lines.append(f"  [{b.weighted_score:.1f}/{b.weight}] {b.factor}: {b.explanation}")

    lines.extend([
        f"",
        f"RECOMMENDATIONS:",
    ])

    for i, rec in enumerate(report.recommendations, 1):
        lines.append(f"  {i}. {rec}")

    lines.append(f"")
    lines.append(f"═══════════════════════════════════════════════════════════")

    return "\n".join(lines)
