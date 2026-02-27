"""
Identifier Extractor
Regex + spaCy NER pipeline to pull structured identifiers from raw text.
Enhanced with Aadhaar patterns, location inference, and metadata leak detection.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set

logger = logging.getLogger(__name__)

# ── Try loading spaCy; fall back gracefully ──────────────────────────
_nlp = None
try:
    import spacy
    try:
        _nlp = spacy.load("en_core_web_sm")
    except OSError:
        logger.warning("spaCy model 'en_core_web_sm' not found — NER disabled. "
                       "Install with: python -m spacy download en_core_web_sm")
except ImportError:
    logger.warning("spaCy not installed — NER disabled.")


# ── Regex patterns ───────────────────────────────────────────────────
EMAIL_RE = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
)

PHONE_RE = re.compile(
    r"(?:\+?\d{1,3}[\s\-]?)?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}",
)

URL_RE = re.compile(
    r"https?://[^\s<>\"')\]]+",
)

# Aadhaar number pattern (12-digit Indian ID)
AADHAAR_RE = re.compile(
    r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
)

# PAN number (Indian tax ID)
PAN_RE = re.compile(
    r"\b[A-Z]{5}\d{4}[A-Z]\b",
)

# IP address patterns
IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b",
)

# Social-media specific URL patterns
SOCIAL_PATTERNS: Dict[str, re.Pattern] = {
    "twitter":   re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/[\w]+", re.I),
    "linkedin":  re.compile(r"https?://(?:www\.)?linkedin\.com/in/[\w\-]+", re.I),
    "facebook":  re.compile(r"https?://(?:www\.)?facebook\.com/[\w.]+", re.I),
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/[\w.]+", re.I),
    "github":    re.compile(r"https?://(?:www\.)?github\.com/[\w\-]+", re.I),
    "youtube":   re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|channel/|user/)[\w\-]+", re.I),
    "telegram":  re.compile(r"https?://(?:t\.me|telegram\.me)/[\w]+", re.I),
}

# API key patterns (service → regex)
API_KEY_PATTERNS: Dict[str, re.Pattern] = {
    "AWS Access Key":       re.compile(r"AKIA[0-9A-Z]{16}"),
    "AWS Secret Key":       re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\w/+=]{40}"),
    "GitHub Token":         re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,255}"),
    "Slack Token":          re.compile(r"xox[bpors]\-[0-9]{10,13}\-[0-9]{10,13}[\-a-zA-Z0-9]{24,34}"),
    "Google API Key":       re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Stripe Secret Key":    re.compile(r"sk_live_[0-9a-zA-Z]{24,99}"),
    "JWT Token":            re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+"),
    "Private Key":          re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"),
    "Generic Secret":       re.compile(r'(?i)(?:password|secret|api_key|apikey|token)\s*[=:]\s*["\']?[\w\-/.+=]{8,}'),
    "SendGrid API Key":     re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"),
    "Twilio API Key":       re.compile(r"SK[0-9a-fA-F]{32}"),
    "Firebase Key":         re.compile(r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}"),
}

# Location keywords for inference
LOCATION_KEYWORDS = re.compile(
    r"\b(?:based in|located in|living in|from|residing in|hometown|city)\s+([A-Z][a-zA-Z\s,]{2,40})",
    re.I,
)


# ── Result container ─────────────────────────────────────────────────
@dataclass
class ExtractionResult:
    """All identifiers extracted from a blob of text."""

    emails: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    social_links: Dict[str, List[str]] = field(default_factory=dict)
    api_keys: List[Dict[str, str]] = field(default_factory=list)   # {service, value, severity}
    entities: Dict[str, List[str]] = field(default_factory=dict)   # NER: PERSON, ORG, …
    aadhaar_numbers: List[str] = field(default_factory=list)
    pan_numbers: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    inferred_locations: List[str] = field(default_factory=list)
    metadata_leaks: List[Dict[str, str]] = field(default_factory=list)

    @property
    def total_identifiers(self) -> int:
        return (
            len(self.emails)
            + len(self.phones)
            + len(self.urls)
            + sum(len(v) for v in self.social_links.values())
            + len(self.api_keys)
            + len(self.aadhaar_numbers)
            + len(self.pan_numbers)
            + len(self.ip_addresses)
        )


# ── Public API ───────────────────────────────────────────────────────
def extract_identifiers(texts: List[str]) -> ExtractionResult:
    """Run full extraction pipeline on a list of text blobs."""
    combined = "\n".join(texts)
    result = ExtractionResult()

    # 1) Emails
    result.emails = list(set(EMAIL_RE.findall(combined)))

    # 2) Phones (basic dedup + filter out short matches)
    raw_phones = PHONE_RE.findall(combined)
    result.phones = list({p.strip() for p in raw_phones if len(p.strip()) >= 7})

    # 3) URLs
    result.urls = list(set(URL_RE.findall(combined)))

    # 4) Social links
    for platform, pattern in SOCIAL_PATTERNS.items():
        matches = list(set(pattern.findall(combined)))
        if matches:
            result.social_links[platform] = matches

    # 5) API keys
    for service, pattern in API_KEY_PATTERNS.items():
        for match in pattern.findall(combined):
            result.api_keys.append({
                "service": service,
                "value": match[:30] + "…" if len(match) > 30 else match,
                "severity": _key_severity(service),
            })

    # 6) Aadhaar numbers
    aadhaar_matches = AADHAAR_RE.findall(combined)
    result.aadhaar_numbers = list(set(a.replace(" ", "").replace("-", "") for a in aadhaar_matches))

    # 7) PAN numbers
    result.pan_numbers = list(set(PAN_RE.findall(combined)))

    # 8) IP addresses
    result.ip_addresses = list(set(IPV4_RE.findall(combined)))

    # 9) Location inference
    loc_matches = LOCATION_KEYWORDS.findall(combined)
    result.inferred_locations = list(set(loc.strip().rstrip(".,") for loc in loc_matches))

    # 10) NER via spaCy
    if _nlp is not None:
        doc = _nlp(combined[:100_000])  # limit to 100k chars
        ent_map: Dict[str, Set[str]] = {}
        for ent in doc.ents:
            if ent.label_ in ("PERSON", "ORG", "GPE", "LOC", "NORP"):
                ent_map.setdefault(ent.label_, set()).add(ent.text)
        result.entities = {k: list(v) for k, v in ent_map.items()}

        # Add GPE entities as inferred locations too
        if "GPE" in result.entities:
            result.inferred_locations.extend(result.entities["GPE"])
            result.inferred_locations = list(set(result.inferred_locations))

    # 11) Metadata leak detection
    result.metadata_leaks = _detect_metadata_leaks(combined)

    logger.info("Extracted %d identifiers from %d text blobs",
                result.total_identifiers, len(texts))
    return result


def _key_severity(service: str) -> str:
    critical = {"AWS Access Key", "AWS Secret Key", "Private Key", "Stripe Secret Key"}
    high = {"GitHub Token", "Slack Token", "JWT Token", "SendGrid API Key"}
    if service in critical:
        return "CRITICAL"
    if service in high:
        return "HIGH"
    return "MEDIUM"


def _detect_metadata_leaks(text: str) -> List[Dict[str, str]]:
    """Detect personal metadata that may have been inadvertently disclosed."""
    leaks: list[dict[str, str]] = []

    # Date of birth patterns
    dob_re = re.compile(r"(?i)\b(?:dob|date of birth|born on|birthday)[:\s]+(\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4})")
    for match in dob_re.findall(text):
        leaks.append({"type": "Date of Birth", "value": match, "severity": "HIGH"})

    # Physical address patterns
    addr_re = re.compile(r"\b\d{1,5}\s+\w+\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Way)\b", re.I)
    for match in addr_re.findall(text):
        leaks.append({"type": "Physical Address", "value": match, "severity": "HIGH"})

    # Employer / workplace
    employer_re = re.compile(r"(?i)(?:works? at|employed at|working at|engineer at|developer at)\s+([A-Z][\w\s&.]{2,30})")
    for match in employer_re.findall(text):
        leaks.append({"type": "Employer", "value": match.strip(), "severity": "MEDIUM"})

    return leaks
