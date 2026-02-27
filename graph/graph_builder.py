"""
Graph Builder
Takes scan + extraction + correlation results and populates the graph DB.
Enhanced schema: Repository, Leak nodes; OWNS, POSTED_ON, LINKED_TO, EXPOSED_IN, MENTIONED_IN edges.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from osint.orchestrator import ScanResult
from extraction.identifier_extractor import ExtractionResult
from correlation.correlator import CorrelationResult
from extraction.sensitive_detector import SensitiveReport
from graph.neo4j_client import (
    create_person_node,
    create_identifier_node,
    create_relationship,
    get_graph,
)

logger = logging.getLogger(__name__)


def build_graph(
    scan_id: str,
    scan: ScanResult,
    extraction: ExtractionResult,
    correlation: CorrelationResult,
    sensitive: SensitiveReport,
) -> Dict[str, Any]:
    """Populate the graph with all discovered data and return summary stats."""

    stats: Dict[str, int] = {"nodes": 0, "edges": 0}

    # ── Root Person node ─────────────────────────────────────────────
    person_id = create_person_node(scan_id, scan.query)
    stats["nodes"] += 1

    # ── Platform nodes ───────────────────────────────────────────────
    platform_node_ids: Dict[str, int] = {}
    for platform, result in scan.results.items():
        if result.ok:
            pid = create_identifier_node(scan_id, "Platform", {
                "name": platform,
                "profile_url": result.profile_url or "",
                "display_name": result.display_name or "",
            })
            platform_node_ids[platform] = pid
            create_relationship(scan_id, person_id, pid, "POSTED_ON")
            stats["nodes"] += 1
            stats["edges"] += 1

    # ── Username nodes ───────────────────────────────────────────────
    seen_usernames: set[str] = set()
    for platform, result in scan.results.items():
        if result.username and result.username.lower() not in seen_usernames:
            uid = create_identifier_node(scan_id, "Username", {
                "value": result.username,
                "platform": platform,
            })
            create_relationship(scan_id, person_id, uid, "OWNS")
            seen_usernames.add(result.username.lower())
            stats["nodes"] += 1
            stats["edges"] += 1

            if platform in platform_node_ids:
                create_relationship(scan_id, uid, platform_node_ids[platform], "LINKED_TO")
                stats["edges"] += 1

    # ── Email nodes ──────────────────────────────────────────────────
    all_emails = set(scan.all_emails + extraction.emails)
    for email in all_emails:
        eid = create_identifier_node(scan_id, "Email", {
            "value": email,
            "domain": email.split("@")[-1] if "@" in email else "",
        })
        create_relationship(scan_id, person_id, eid, "OWNS")
        stats["nodes"] += 1
        stats["edges"] += 1

    # ── Phone nodes ──────────────────────────────────────────────────
    for phone in extraction.phones:
        phid = create_identifier_node(scan_id, "Phone", {"value": phone})
        create_relationship(scan_id, person_id, phid, "OWNS")
        stats["nodes"] += 1
        stats["edges"] += 1

    # ── Social link nodes ────────────────────────────────────────────
    all_links = set(scan.all_social_links)
    for plat_links in extraction.social_links.values():
        all_links.update(plat_links)
    for link in all_links:
        lid = create_identifier_node(scan_id, "SocialLink", {
            "url": link,
            "platform": _guess_platform(link),
        })
        create_relationship(scan_id, person_id, lid, "LINKED_TO")
        stats["nodes"] += 1
        stats["edges"] += 1

    # ── Repository nodes (from GitHub) ───────────────────────────────
    github_result = scan.results.get("GitHub")
    if github_result and github_result.ok:
        repo_names = github_result.extra.get("repo_names", [])
        for repo_name in repo_names[:10]:
            rid = create_identifier_node(scan_id, "Repository", {
                "name": repo_name,
                "platform": "GitHub",
                "url": f"https://github.com/{github_result.username}/{repo_name}" if github_result.username else "",
            })
            create_relationship(scan_id, person_id, rid, "OWNS")
            stats["nodes"] += 1
            stats["edges"] += 1

            # Link to GitHub platform node
            if "GitHub" in platform_node_ids:
                create_relationship(scan_id, rid, platform_node_ids["GitHub"], "POSTED_ON")
                stats["edges"] += 1

    # ── Leak nodes (from breaches & sensitive findings) ──────────────
    breach_result = scan.results.get("BreachDB")
    if breach_result and breach_result.ok:
        breaches = breach_result.extra.get("breaches", [])
        for breach in breaches:
            leak_id = create_identifier_node(scan_id, "Leak", {
                "name": breach.get("breach_name", "Unknown"),
                "date": breach.get("breach_date", ""),
                "records": breach.get("records_exposed", ""),
                "severity": breach.get("severity", "MEDIUM"),
                "data_types": ", ".join(breach.get("data_types", [])),
            })
            create_relationship(scan_id, person_id, leak_id, "EXPOSED_IN")
            stats["nodes"] += 1
            stats["edges"] += 1

    # ── API Key / Sensitive nodes ────────────────────────────────────
    for key_info in extraction.api_keys:
        kid = create_identifier_node(scan_id, "APIKey", {
            "service": key_info["service"],
            "value": key_info["value"],
            "severity": key_info["severity"],
        })
        create_relationship(scan_id, person_id, kid, "EXPOSED_IN")
        stats["nodes"] += 1
        stats["edges"] += 1

    # ── Metadata leak nodes ──────────────────────────────────────────
    for leak in extraction.metadata_leaks:
        mlid = create_identifier_node(scan_id, "Leak", {
            "name": leak["type"],
            "date": "",
            "severity": leak["severity"],
            "data_types": leak["type"],
        })
        create_relationship(scan_id, person_id, mlid, "MENTIONED_IN")
        stats["nodes"] += 1
        stats["edges"] += 1

    # ── Correlation edges ────────────────────────────────────────────
    for corr in correlation.correlations:
        if len(corr.platforms) > 1 and corr.method in ("fuzzy", "stylometric"):
            # Create a correlation node for visual representation
            cid = create_identifier_node(scan_id, "Correlation", {
                "type": corr.identifier_type,
                "value": corr.value,
                "confidence": str(round(corr.confidence, 2)),
                "method": corr.method,
            })
            create_relationship(scan_id, person_id, cid, "LINKED_TO")
            stats["nodes"] += 1
            stats["edges"] += 1

    logger.info("Graph built: %d nodes, %d edges", stats["nodes"], stats["edges"])
    return stats


def _guess_platform(url: str) -> str:
    """Heuristic platform detection from URL."""
    domain_map = {
        "twitter.com": "Twitter", "x.com": "Twitter",
        "linkedin.com": "LinkedIn", "facebook.com": "Facebook",
        "instagram.com": "Instagram", "github.com": "GitHub",
        "youtube.com": "YouTube", "t.me": "Telegram",
        "telegram.me": "Telegram", "reddit.com": "Reddit",
    }
    for domain, name in domain_map.items():
        if domain in url.lower():
            return name
    return "Unknown"
