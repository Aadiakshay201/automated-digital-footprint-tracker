"""
Abstract base class for all OSINT platform fetchers.

Every fetcher must implement:
  - platform_name  (property)
  - fetch(query)   (async — hit the platform and return raw data)
  - parse(raw)     (transform raw response into a normalised dict)
"""

from __future__ import annotations

import abc
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


# ── Normalised result container ──────────────────────────────────────
@dataclass
class FetchResult:
    """Uniform output expected from every fetcher."""

    platform: str = ""
    username: Optional[str] = None
    display_name: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    profile_url: Optional[str] = None
    emails: List[str] = field(default_factory=list)
    social_links: List[str] = field(default_factory=list)
    raw_texts: List[str] = field(default_factory=list)      # free-text for NLP
    extra: Dict[str, Any] = field(default_factory=dict)      # platform-specific
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None


# ── Abstract fetcher ─────────────────────────────────────────────────
class BaseFetcher(abc.ABC):
    """Base class all OSINT fetchers inherit from."""

    TIMEOUT = 15  # seconds

    # ── Every subclass must provide these ─────────────────────────────
    @property
    @abc.abstractmethod
    def platform_name(self) -> str:
        ...

    @abc.abstractmethod
    async def fetch(self, query: str) -> FetchResult:
        """Fetch data for *query* (username / email / phone) from this platform."""
        ...

    # ── Shared helpers ────────────────────────────────────────────────
    async def _get(self, url: str, **kwargs) -> httpx.Response:
        """Convenience GET with shared timeout and error wrapping."""
        headers = kwargs.pop("headers", {})
        headers.setdefault("User-Agent", "ADFT-OSINT-Scanner/1.0")
        async with httpx.AsyncClient(timeout=self.TIMEOUT) as client:
            resp = await client.get(url, headers=headers, **kwargs)
            resp.raise_for_status()
            return resp

    def _error_result(self, msg: str) -> FetchResult:
        logger.warning("[%s] %s", self.platform_name, msg)
        return FetchResult(platform=self.platform_name, error=msg)
