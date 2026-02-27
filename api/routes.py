"""
API Routes
Defines all FastAPI endpoints for the Digital Identity Intelligence Engine.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from api.models import (
    ScanRequest,
    ScanResponse,
    PlatformResult,
    ExtractionResponse,
    CorrelationResponse,
    RiskResponse,
    SensitiveResponse,
)
from osint.orchestrator import run_scan
from extraction.identifier_extractor import extract_identifiers
from extraction.sensitive_detector import detect_sensitive
from correlation.correlator import correlate
from graph.graph_builder import build_graph
from scoring.risk_scorer import calculate_risk
from visualization.graph_visualizer import generate_graph_html

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["OSINT"])

# In-memory scan results cache (demo mode)
_scan_cache: dict[str, ScanResponse] = {}


# ═════════════════════════════════════════════════════════════════════
# POST /api/scan — Full pipeline
# ═════════════════════════════════════════════════════════════════════
@router.post("/scan", response_model=ScanResponse)
async def start_scan(req: ScanRequest):
    """Run the complete OSINT scan pipeline."""

    scan_id = uuid.uuid4().hex[:12]
    logger.info("Starting scan %s for '%s' (type: %s)", scan_id, req.query, req.query_type)

    # ── Input Validation ─────────────────────────────────────────────
    import re
    if req.query_type == "email":
        # Strict Gmail validation: only letters, numbers, dots, ends with @gmail.com, no spaces
        gmail_pattern = r"^[a-zA-Z0-9\.]+@gmail\.com$"
        if not re.match(gmail_pattern, req.query):
            raise HTTPException(
                status_code=400,
                detail="Invalid Gmail format. Please enter a valid Gmail address."
            )

    # 1) OSINT Fetch
    scan = await run_scan(req.query, scan_id=scan_id)

    # 2) Collect all raw text
    all_texts = scan.all_raw_texts

    # 3) Identifier Extraction
    extraction = extract_identifiers(all_texts)

    # 4) Sensitive Detection
    sensitive = detect_sensitive(all_texts)

    # 5) Correlation
    correlation = correlate(scan, extraction)

    # 6) Risk Scoring
    risk = calculate_risk(scan, extraction, sensitive, correlation)

    # 7) Build Graph
    graph_stats = build_graph(scan_id, scan, extraction, correlation, sensitive)

    # 8) Generate Visualization
    graph_path = generate_graph_html(scan_id)

    # ── Build response ───────────────────────────────────────────────
    platforms = {}
    for name, r in scan.results.items():
        platforms[name] = PlatformResult(
            platform=r.platform,
            username=r.username,
            display_name=r.display_name,
            bio=r.bio,
            avatar_url=r.avatar_url,
            profile_url=r.profile_url,
            emails=r.emails,
            social_links=r.social_links,
            extra=r.extra,
            error=r.error,
            ok=r.ok,
        )

    response = ScanResponse(
        scan_id=scan_id,
        query=req.query,
        timestamp=datetime.now(timezone.utc).isoformat(),
        duration_seconds=scan.duration_seconds,
        platforms=platforms,
        extraction=ExtractionResponse(
            emails=extraction.emails,
            phones=extraction.phones,
            social_links=extraction.social_links,
            api_keys=extraction.api_keys,
            entities=extraction.entities,
            aadhaar_numbers=extraction.aadhaar_numbers,
            pan_numbers=extraction.pan_numbers,
            ip_addresses=extraction.ip_addresses,
            inferred_locations=extraction.inferred_locations,
            metadata_leaks=extraction.metadata_leaks,
            total_identifiers=extraction.total_identifiers,
        ),
        correlation=CorrelationResponse(**correlation.to_dict()),
        risk=RiskResponse(**risk.to_dict()),
        sensitive=SensitiveResponse(**sensitive.to_dict()),
        graph_stats=graph_stats,
        graph_url=f"/api/graph/{scan_id}",
    )

    _scan_cache[scan_id] = response
    return response


# ═════════════════════════════════════════════════════════════════════
# GET /api/report/{scan_id}
# ═════════════════════════════════════════════════════════════════════
@router.get("/report/{scan_id}", response_model=ScanResponse)
async def get_report(scan_id: str):
    """Retrieve a previously generated scan report."""
    if scan_id not in _scan_cache:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _scan_cache[scan_id]


# ═════════════════════════════════════════════════════════════════════
# GET /api/graph/{scan_id}
# ═════════════════════════════════════════════════════════════════════
@router.get("/graph/{scan_id}", response_class=HTMLResponse)
async def get_graph_visualization(scan_id: str):
    """Return the interactive graph HTML for embedding."""
    import os
    path = os.path.join("static", "graphs", f"{scan_id}.html")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Graph not found")
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


# ═════════════════════════════════════════════════════════════════════
# GET /api/audit/{scan_id}
# ═════════════════════════════════════════════════════════════════════
@router.get("/audit/{scan_id}")
async def get_audit_report(scan_id: str):
    """Return the human-readable audit report as plain text."""
    if scan_id not in _scan_cache:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = _scan_cache[scan_id]
    return {"scan_id": scan_id, "audit_summary": report.risk.audit_summary}
