"""
Instagram OSINT Fetcher
Attempts to retrieve public profile metadata from Instagram.
Note: Instagram heavily rate-limits bots; this fetcher gracefully degrades.
"""

from __future__ import annotations

import json
import logging
import re

from osint.base import BaseFetcher, FetchResult

logger = logging.getLogger(__name__)


class InstagramFetcher(BaseFetcher):
    """Fetch public Instagram profile info."""

    @property
    def platform_name(self) -> str:
        return "Instagram"

    async def fetch(self, query: str) -> FetchResult:
        try:
            # Try the public JSON endpoint (may be blocked)
            url = f"https://www.instagram.com/api/v1/users/web_profile_info/?username={query}"
            headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
                "X-IG-App-ID": "936619743392459",
            }

            resp = await self._get(url, headers=headers)
            data = resp.json()
            user = data.get("data", {}).get("user", {})

            if not user:
                return self._error_result("Profile not found or is private")

            return self._parse(query, user)

        except Exception as exc:
            # Graceful degradation — still create a minimal result
            return FetchResult(
                platform=self.platform_name,
                username=query,
                profile_url=f"https://www.instagram.com/{query}/",
                error=f"Limited access: {exc}",
                extra={"note": "Instagram blocks automated requests; manual verification needed"},
            )

    def _parse(self, query: str, user: dict) -> FetchResult:
        bio = user.get("biography", "")
        social_links: list[str] = []

        # Extract URLs from bio
        external_url = user.get("external_url")
        if external_url:
            social_links.append(external_url)

        # Bio link entities
        for entity in user.get("bio_links", []):
            url = entity.get("url", "")
            if url:
                social_links.append(url)

        raw_texts = [bio] if bio else []

        return FetchResult(
            platform=self.platform_name,
            username=query,
            display_name=user.get("full_name"),
            bio=bio,
            avatar_url=user.get("profile_pic_url_hd") or user.get("profile_pic_url"),
            profile_url=f"https://www.instagram.com/{query}/",
            social_links=social_links,
            raw_texts=raw_texts,
            extra={
                "followers": user.get("edge_followed_by", {}).get("count", 0),
                "following": user.get("edge_follow", {}).get("count", 0),
                "posts": user.get("edge_owner_to_timeline_media", {}).get("count", 0),
                "is_private": user.get("is_private", True),
                "is_verified": user.get("is_verified", False),
                "category": user.get("category_name"),
            },
        )
