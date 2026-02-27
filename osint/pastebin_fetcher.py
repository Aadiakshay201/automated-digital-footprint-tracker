"""
Pastebin OSINT Fetcher
Searches for publicly accessible paste data related to a query.
Uses a Google-dorking-style approach and scrapes results.
"""

from __future__ import annotations

import logging
import re

from bs4 import BeautifulSoup

from osint.base import BaseFetcher, FetchResult

logger = logging.getLogger(__name__)


class PastebinFetcher(BaseFetcher):
    """Search Pastebin for public pastes mentioning the target query."""

    SEARCH_URL = "https://psbdmp.ws/api/v3/search/{query}"

    @property
    def platform_name(self) -> str:
        return "Pastebin"

    async def fetch(self, query: str) -> FetchResult:
        try:
            # Try the psbdmp (Pastebin dump search) API
            resp = await self._get(self.SEARCH_URL.format(query=query))

            # The API may return JSON list of paste IDs or HTML
            raw_texts: list[str] = []
            paste_ids: list[str] = []

            try:
                data = resp.json()
                if isinstance(data, list):
                    for item in data[:10]:  # limit to 10 pastes
                        paste_id = item.get("id", "")
                        if paste_id:
                            paste_ids.append(paste_id)
                            # Try to fetch paste content
                            try:
                                paste_resp = await self._get(
                                    f"https://pastebin.com/raw/{paste_id}"
                                )
                                raw_texts.append(paste_resp.text[:2000])
                            except Exception:
                                pass
            except Exception:
                # Fallback: parse as HTML
                soup = BeautifulSoup(resp.text, "html.parser")
                for tag in soup.find_all("td"):
                    text = tag.get_text(strip=True)
                    if len(text) > 20:
                        raw_texts.append(text[:2000])

            return FetchResult(
                platform=self.platform_name,
                username=query,
                profile_url=f"https://psbdmp.ws/api/v3/search/{query}",
                raw_texts=raw_texts,
                extra={
                    "paste_ids": paste_ids,
                    "pastes_found": len(paste_ids),
                },
            )

        except Exception as exc:
            return self._error_result(str(exc))
