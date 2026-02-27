"""
OSINT Orchestrator
Runs all platform fetchers concurrently and aggregates results.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Dict, List

from osint.base import BaseFetcher, FetchResult
from osint.github_fetcher import GitHubFetcher
from osint.reddit_fetcher import RedditFetcher
from osint.pastebin_fetcher import PastebinFetcher
from osint.instagram_fetcher import InstagramFetcher
from osint.breach_fetcher import BreachFetcher

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """Aggregated results from all OSINT platforms."""

    query: str
    scan_id: str = ""
    results: Dict[str, FetchResult] = field(default_factory=dict)
    duration_seconds: float = 0.0

    @property
    def successful_platforms(self) -> List[str]:
        return [name for name, r in self.results.items() if r.ok]

    @property
    def all_raw_texts(self) -> List[str]:
        texts: list[str] = []
        for r in self.results.values():
            texts.extend(r.raw_texts)
        return texts

    @property
    def all_emails(self) -> List[str]:
        emails: list[str] = []
        for r in self.results.values():
            emails.extend(r.emails)
        return list(set(emails))

    @property
    def all_social_links(self) -> List[str]:
        links: list[str] = []
        for r in self.results.values():
            links.extend(r.social_links)
        return list(set(links))


# ── Registry of all built-in fetchers ────────────────────────────────
DEFAULT_FETCHERS: List[BaseFetcher] = [
    GitHubFetcher(),
    RedditFetcher(),
    PastebinFetcher(),
    InstagramFetcher(),
    BreachFetcher(),
]


async def run_scan(
    query: str,
    scan_id: str = "",
    fetchers: List[BaseFetcher] | None = None,
) -> ScanResult:
    """Run all OSINT fetchers concurrently for the given query."""

    fetchers = fetchers or DEFAULT_FETCHERS
    start = time.perf_counter()

    logger.info("Starting OSINT scan for '%s' across %d platforms", query, len(fetchers))

    tasks = [f.fetch(query) for f in fetchers]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)

    results: Dict[str, FetchResult] = {}
    for fetcher, result in zip(fetchers, raw_results):
        if isinstance(result, Exception):
            results[fetcher.platform_name] = FetchResult(
                platform=fetcher.platform_name,
                error=str(result),
            )
        else:
            results[fetcher.platform_name] = result

    elapsed = time.perf_counter() - start
    logger.info("Scan complete in %.2fs — %d platforms responded", elapsed, len(results))

    return ScanResult(
        query=query,
        scan_id=scan_id,
        results=results,
        duration_seconds=round(elapsed, 2),
    )
