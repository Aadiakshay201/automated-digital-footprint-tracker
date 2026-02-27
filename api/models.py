"""
Pydantic request / response models for the API.
Enhanced with breach data, correlation details, audit report, and metadata leaks.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ── Requests ─────────────────────────────────────────────────────────
class ScanRequest(BaseModel):
    """Input for a new OSINT scan."""

    query: str = Field(..., min_length=1, max_length=200, description="Username, email, or phone to scan")
    query_type: str = Field(default="username", description="Type of input: username | email | phone")


# ── Responses ────────────────────────────────────────────────────────
class PlatformResult(BaseModel):
    platform: str
    username: Optional[str] = None
    display_name: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    profile_url: Optional[str] = None
    emails: List[str] = []
    social_links: List[str] = []
    extra: Dict[str, Any] = {}
    error: Optional[str] = None
    ok: bool = True


class ExtractionResponse(BaseModel):
    emails: List[str] = []
    phones: List[str] = []
    social_links: Dict[str, List[str]] = {}
    api_keys: List[Dict[str, str]] = []
    entities: Dict[str, List[str]] = {}
    aadhaar_numbers: List[str] = []
    pan_numbers: List[str] = []
    ip_addresses: List[str] = []
    inferred_locations: List[str] = []
    metadata_leaks: List[Dict[str, str]] = []
    total_identifiers: int = 0


class CorrelationResponse(BaseModel):
    total_correlations: int = 0
    cross_platform: int = 0
    overlap_score: float = 0.0
    identity_confidence: float = 0.0
    correlations: List[Dict[str, Any]] = []


class RiskResponse(BaseModel):
    total_score: float = 0.0
    level: str = "LOW"
    breakdown: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    audit_summary: str = ""


class SensitiveResponse(BaseModel):
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    findings: List[Dict[str, Any]] = []


class ScanResponse(BaseModel):
    """Full scan response."""

    scan_id: str
    query: str
    timestamp: str
    duration_seconds: float
    platforms: Dict[str, PlatformResult] = {}
    extraction: ExtractionResponse = ExtractionResponse()
    correlation: CorrelationResponse = CorrelationResponse()
    risk: RiskResponse = RiskResponse()
    sensitive: SensitiveResponse = SensitiveResponse()
    graph_stats: Dict[str, int] = {}
    graph_url: str = ""
