"""
Advanced Cross-Platform Correlation Engine
Links identifiers with fuzzy matching, stylometric analysis, and confidence scoring.
"""

from __future__ import annotations

import logging
import re
import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from osint.orchestrator import ScanResult
from extraction.identifier_extractor import ExtractionResult

logger = logging.getLogger(__name__)

# ── Try importing fuzzywuzzy; graceful fallback ─────────────────────
try:
    from fuzzywuzzy import fuzz
    _HAS_FUZZY = True
except ImportError:
    _HAS_FUZZY = False
    logger.warning("fuzzywuzzy not installed — fuzzy matching disabled")


@dataclass
class Correlation:
    """A single cross-platform correlation."""

    identifier_type: str       # "email", "username", "social_link", "bio_similarity", "stylometric"
    value: str
    platforms: List[str]       # platforms where this identifier was found
    confidence: float = 1.0   # 0.0 – 1.0
    method: str = "exact"     # "exact", "fuzzy", "stylometric"


@dataclass
class CorrelationResult:
    """Full correlation analysis."""

    correlations: List[Correlation] = field(default_factory=list)
    platform_overlap_score: float = 0.0   # 0.0 – 1.0
    identity_confidence: float = 0.0      # overall linkage confidence

    @property
    def cross_platform_count(self) -> int:
        return sum(1 for c in self.correlations if len(c.platforms) > 1)

    def to_dict(self) -> dict:
        return {
            "total_correlations": len(self.correlations),
            "cross_platform": self.cross_platform_count,
            "overlap_score": round(self.platform_overlap_score, 2),
            "identity_confidence": round(self.identity_confidence, 2),
            "correlations": [
                {
                    "type": c.identifier_type,
                    "value": c.value,
                    "platforms": c.platforms,
                    "confidence": round(c.confidence, 2),
                    "method": c.method,
                }
                for c in self.correlations
            ],
        }


def correlate(scan: ScanResult, extraction: ExtractionResult) -> CorrelationResult:
    """Build cross-platform correlations from scan + extraction data."""

    result = CorrelationResult()

    # ── 1) Username correlations (exact) ─────────────────────────────
    username_map: Dict[str, List[str]] = {}
    for platform, fetch_result in scan.results.items():
        if fetch_result.username:
            uname = fetch_result.username.lower()
            username_map.setdefault(uname, []).append(platform)

    for uname, platforms in username_map.items():
        result.correlations.append(
            Correlation(
                identifier_type="username",
                value=uname,
                platforms=platforms,
                confidence=min(1.0, len(platforms) * 0.3),
                method="exact",
            )
        )

    # ── 2) Fuzzy username matching ───────────────────────────────────
    if _HAS_FUZZY:
        usernames = []
        for platform, fetch_result in scan.results.items():
            if fetch_result.username:
                usernames.append((platform, fetch_result.username))

        for i in range(len(usernames)):
            for j in range(i + 1, len(usernames)):
                p1, u1 = usernames[i]
                p2, u2 = usernames[j]
                if u1.lower() != u2.lower():
                    ratio = fuzz.ratio(u1.lower(), u2.lower())
                    partial = fuzz.partial_ratio(u1.lower(), u2.lower())
                    score = max(ratio, partial)
                    if score >= 70:  # 70% similarity threshold
                        result.correlations.append(
                            Correlation(
                                identifier_type="username_fuzzy",
                                value=f"{u1} ≈ {u2}",
                                platforms=[p1, p2],
                                confidence=score / 100,
                                method="fuzzy",
                            )
                        )

    # ── 3) Email correlations ────────────────────────────────────────
    email_platform: Dict[str, Set[str]] = {}
    for platform, fetch_result in scan.results.items():
        for email in fetch_result.emails:
            email_platform.setdefault(email.lower(), set()).add(platform)
    for email in extraction.emails:
        email_platform.setdefault(email.lower(), set()).add("NLP-extracted")

    for email, platforms in email_platform.items():
        result.correlations.append(
            Correlation(
                identifier_type="email",
                value=email,
                platforms=sorted(platforms),
                confidence=min(1.0, len(platforms) * 0.4),
                method="exact",
            )
        )

    # ── 4) Fuzzy email matching ──────────────────────────────────────
    if _HAS_FUZZY:
        all_emails = list(email_platform.keys())
        for i in range(len(all_emails)):
            for j in range(i + 1, len(all_emails)):
                e1, e2 = all_emails[i], all_emails[j]
                # Compare local parts
                local1 = e1.split("@")[0]
                local2 = e2.split("@")[0]
                ratio = fuzz.ratio(local1, local2)
                if ratio >= 80 and e1 != e2:
                    result.correlations.append(
                        Correlation(
                            identifier_type="email_fuzzy",
                            value=f"{e1} ≈ {e2}",
                            platforms=sorted(email_platform[e1] | email_platform[e2]),
                            confidence=ratio / 100,
                            method="fuzzy",
                        )
                    )

    # ── 5) Bio / profile similarity ──────────────────────────────────
    bios: list[tuple[str, str]] = []
    for platform, fetch_result in scan.results.items():
        if fetch_result.bio and len(fetch_result.bio.strip()) > 10:
            bios.append((platform, fetch_result.bio.strip()))

    if _HAS_FUZZY and len(bios) >= 2:
        for i in range(len(bios)):
            for j in range(i + 1, len(bios)):
                p1, b1 = bios[i]
                p2, b2 = bios[j]
                ratio = fuzz.token_sort_ratio(b1.lower(), b2.lower())
                if ratio >= 60:
                    result.correlations.append(
                        Correlation(
                            identifier_type="bio_similarity",
                            value=f"Bio match: {ratio}%",
                            platforms=[p1, p2],
                            confidence=ratio / 100,
                            method="fuzzy",
                        )
                    )

    # ── 6) Stylometric analysis (writing style) ─────────────────────
    text_by_platform: Dict[str, str] = {}
    for platform, fetch_result in scan.results.items():
        if fetch_result.raw_texts:
            text_by_platform[platform] = " ".join(fetch_result.raw_texts)

    if len(text_by_platform) >= 2:
        platforms_list = list(text_by_platform.keys())
        for i in range(len(platforms_list)):
            for j in range(i + 1, len(platforms_list)):
                p1, p2 = platforms_list[i], platforms_list[j]
                sim = _stylometric_similarity(text_by_platform[p1], text_by_platform[p2])
                if sim >= 0.5:
                    result.correlations.append(
                        Correlation(
                            identifier_type="stylometric",
                            value=f"Writing style match: {sim:.0%}",
                            platforms=[p1, p2],
                            confidence=sim,
                            method="stylometric",
                        )
                    )

    # ── 7) Social link correlations ──────────────────────────────────
    link_platform: Dict[str, Set[str]] = {}
    for platform, fetch_result in scan.results.items():
        for link in fetch_result.social_links:
            link_platform.setdefault(link, set()).add(platform)
    for soc_platform, links in extraction.social_links.items():
        for link in links:
            link_platform.setdefault(link, set()).add(f"text-{soc_platform}")

    for link, platforms in link_platform.items():
        result.correlations.append(
            Correlation(
                identifier_type="social_link",
                value=link,
                platforms=sorted(platforms),
                confidence=min(1.0, len(platforms) * 0.35),
                method="exact",
            )
        )

    # ── 8) Platform overlap score ────────────────────────────────────
    successful = len(scan.successful_platforms)
    total = len(scan.results)
    result.platform_overlap_score = successful / max(total, 1)

    # ── 9) Overall identity confidence ───────────────────────────────
    if result.correlations:
        avg_confidence = sum(c.confidence for c in result.correlations) / len(result.correlations)
        cross_factor = min(result.cross_platform_count / max(len(result.correlations), 1), 1.0)
        result.identity_confidence = (avg_confidence * 0.6) + (cross_factor * 0.4)
    else:
        result.identity_confidence = 0.0

    logger.info(
        "Correlation complete: %d total, %d cross-platform, %.0f%% identity confidence",
        len(result.correlations),
        result.cross_platform_count,
        result.identity_confidence * 100,
    )
    return result


# ═══════════════════════════════════════════════════════════════════════
# Stylometric Analysis
# ═══════════════════════════════════════════════════════════════════════

def _stylometric_similarity(text1: str, text2: str) -> float:
    """
    Compare writing styles using simple stylometric features.
    Returns a similarity score between 0.0 and 1.0.

    Features used:
    - Average word length
    - Vocabulary richness (type-token ratio)
    - Punctuation frequency
    - Average sentence length
    - Function word distribution
    """
    if len(text1) < 50 or len(text2) < 50:
        return 0.0

    f1 = _extract_style_features(text1)
    f2 = _extract_style_features(text2)

    if not f1 or not f2:
        return 0.0

    # Compute cosine similarity of feature vectors
    return _cosine_similarity(f1, f2)


def _extract_style_features(text: str) -> Dict[str, float]:
    """Extract stylometric feature vector from text."""
    words = re.findall(r"\b\w+\b", text.lower())
    sentences = re.split(r"[.!?]+", text)
    sentences = [s.strip() for s in sentences if s.strip()]

    if not words or not sentences:
        return {}

    # Function words (most common English)
    function_words = {
        "the", "a", "an", "is", "was", "are", "were", "be", "been",
        "being", "have", "has", "had", "do", "does", "did", "will",
        "would", "could", "should", "may", "might", "must", "shall",
        "can", "need", "dare", "ought", "used", "to", "of", "in",
        "for", "on", "with", "at", "by", "from", "as", "into",
        "through", "during", "before", "after", "above", "below",
        "between", "out", "off", "over", "under", "again", "further",
        "then", "once", "and", "but", "or", "nor", "not", "so", "yet",
        "both", "either", "neither", "each", "every", "all", "any",
        "few", "more", "most", "other", "some", "such", "no", "only",
        "own", "same", "than", "too", "very", "just", "because",
        "i", "me", "my", "we", "you", "he", "she", "it", "they",
        "this", "that", "these", "those",
    }

    word_count = len(words)
    unique_words = len(set(words))
    func_count = sum(1 for w in words if w in function_words)
    punct_count = sum(1 for c in text if c in ".,;:!?-()\"'")

    features = {
        "avg_word_length": sum(len(w) for w in words) / word_count,
        "type_token_ratio": unique_words / word_count,
        "avg_sentence_length": word_count / max(len(sentences), 1),
        "function_word_ratio": func_count / word_count,
        "punctuation_rate": punct_count / len(text),
        "exclamation_rate": text.count("!") / max(len(sentences), 1),
        "question_rate": text.count("?") / max(len(sentences), 1),
        "comma_rate": text.count(",") / word_count,
    }

    return features


def _cosine_similarity(v1: Dict[str, float], v2: Dict[str, float]) -> float:
    """Compute cosine similarity between two feature vectors."""
    keys = set(v1.keys()) | set(v2.keys())
    dot = sum(v1.get(k, 0) * v2.get(k, 0) for k in keys)
    mag1 = math.sqrt(sum(v1.get(k, 0) ** 2 for k in keys))
    mag2 = math.sqrt(sum(v2.get(k, 0) ** 2 for k in keys))
    if mag1 == 0 or mag2 == 0:
        return 0.0
    return dot / (mag1 * mag2)
