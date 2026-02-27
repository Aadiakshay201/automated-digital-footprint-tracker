"""
Sensitive Data Detector
Scans text for leaked credentials, PII patterns, and assigns severity levels.
Separate from identifier_extractor — focuses on *risk*-bearing content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List


@dataclass
class SensitiveFinding:
    """One sensitive-data finding."""

    category: str        # e.g. "API Key", "Password", "PII"
    pattern_name: str    # e.g. "AWS Secret Key"
    matched_text: str    # redacted snippet
    severity: str        # CRITICAL / HIGH / MEDIUM / LOW
    context: str = ""    # surrounding text (optional)


@dataclass
class SensitiveReport:
    """Aggregated findings."""

    findings: List[SensitiveFinding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    @property
    def total(self) -> int:
        return len(self.findings)

    def to_dict(self) -> dict:
        return {
            "total_findings": self.total,
            "critical": self.critical_count,
            "high": self.high_count,
            "findings": [
                {
                    "category": f.category,
                    "pattern_name": f.pattern_name,
                    "severity": f.severity,
                    "matched_text": f.matched_text,
                    "value": f.matched_text,
                    "match": f.matched_text,
                }
                for f in self.findings
            ],
        }


# ── Detection rules ──────────────────────────────────────────────────
_RULES: list[dict] = [
    # Credentials
    {"name": "AWS Access Key",    "cat": "API Key",    "sev": "CRITICAL", "re": re.compile(r"AKIA[0-9A-Z]{16}")},
    {"name": "AWS Secret Key",    "cat": "API Key",    "sev": "CRITICAL", "re": re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\w/+=]{40}")},
    {"name": "GitHub PAT",        "cat": "API Key",    "sev": "HIGH",     "re": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,255}")},
    {"name": "Slack Token",       "cat": "API Key",    "sev": "HIGH",     "re": re.compile(r"xox[bpors]\-[0-9]{10,13}\-[0-9]{10,13}[\-a-zA-Z0-9]{24,34}")},
    {"name": "Google API Key",    "cat": "API Key",    "sev": "HIGH",     "re": re.compile(r"AIza[0-9A-Za-z\-_]{35}")},
    {"name": "Stripe Secret",     "cat": "API Key",    "sev": "CRITICAL", "re": re.compile(r"sk_live_[0-9a-zA-Z]{24,99}")},
    {"name": "JWT Token",         "cat": "Token",      "sev": "MEDIUM",   "re": re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+")},
    {"name": "RSA Private Key",   "cat": "Key",        "sev": "CRITICAL", "re": re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----")},

    # PII
    {"name": "SSN",               "cat": "PII",        "sev": "CRITICAL", "re": re.compile(r"\b\d{3}-\d{2}-\d{4}\b")},
    {"name": "Credit Card",       "cat": "PII",        "sev": "CRITICAL", "re": re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")},

    # Generic secrets
    {"name": "Hardcoded Password","cat": "Password",   "sev": "HIGH",     "re": re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']?[^\s"\']{6,}')},
    {"name": "Hardcoded Secret",  "cat": "Secret",     "sev": "MEDIUM",   "re": re.compile(r'(?i)(?:secret|api_key|apikey|token)\s*[=:]\s*["\']?[\w\-/.+=]{8,}')},
]


def detect_sensitive(texts: List[str]) -> SensitiveReport:
    """Scan texts for sensitive data patterns."""
    combined = "\n".join(texts)
    report = SensitiveReport()

    for rule in _RULES:
        for match in rule["re"].finditer(combined):
            snippet = match.group(0)
            # Redact most of the value for safety
            redacted = snippet[:8] + "●●●●" + snippet[-4:] if len(snippet) > 16 else snippet[:4] + "●●●●"
            report.findings.append(
                SensitiveFinding(
                    category=rule["cat"],
                    pattern_name=rule["name"],
                    matched_text=redacted,
                    severity=rule["sev"],
                )
            )

    return report
