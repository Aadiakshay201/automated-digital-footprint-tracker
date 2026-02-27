"""
Reddit OSINT Fetcher
Pulls public user profile and recent comments via Reddit's public JSON API.
"""

from __future__ import annotations

import logging

from osint.base import BaseFetcher, FetchResult

logger = logging.getLogger(__name__)


class RedditFetcher(BaseFetcher):
    """Fetch public Reddit profile and recent activity."""

    BASE = "https://www.reddit.com"

    @property
    def platform_name(self) -> str:
        return "Reddit"

    async def fetch(self, query: str) -> FetchResult:
        try:
            # 1) Profile
            resp = await self._get(
                f"{self.BASE}/user/{query}/about.json",
                headers={"Accept": "application/json"},
            )
            about = resp.json().get("data", {})

            # 2) Recent comments (up to 25)
            comments_resp = await self._get(
                f"{self.BASE}/user/{query}/comments.json?limit=25",
                headers={"Accept": "application/json"},
            )
            comments_data = comments_resp.json().get("data", {}).get("children", [])

            return self._parse(query, about, comments_data)

        except Exception as exc:
            return self._error_result(str(exc))

    def _parse(self, query: str, about: dict, comments: list) -> FetchResult:
        raw_texts: list[str] = []
        for c in comments:
            body = c.get("data", {}).get("body", "")
            if body:
                raw_texts.append(body)

        return FetchResult(
            platform=self.platform_name,
            username=query,
            display_name=about.get("subreddit", {}).get("title"),
            bio=about.get("subreddit", {}).get("public_description"),
            avatar_url=about.get("icon_img"),
            profile_url=f"{self.BASE}/user/{query}",
            raw_texts=raw_texts,
            extra={
                "comment_karma": about.get("comment_karma", 0),
                "link_karma": about.get("link_karma", 0),
                "created_utc": about.get("created_utc"),
                "is_gold": about.get("is_gold", False),
                "comment_count": len(comments),
            },
        )
