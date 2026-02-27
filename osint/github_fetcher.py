"""
GitHub OSINT Fetcher
Pulls public user profile, repos, and recent events from the GitHub REST API.
"""

from __future__ import annotations

import logging
from typing import List

from config import settings
from osint.base import BaseFetcher, FetchResult

logger = logging.getLogger(__name__)


class GitHubFetcher(BaseFetcher):
    """Fetch public profile, repos, and commit emails from GitHub."""

    API = "https://api.github.com"

    @property
    def platform_name(self) -> str:
        return "GitHub"

    # ── Main entry point ──────────────────────────────────────────────
    async def fetch(self, query: str) -> FetchResult:
        try:
            headers = {"Accept": "application/vnd.github+json"}
            if settings.github_token:
                headers["Authorization"] = f"Bearer {settings.github_token}"

            # 1) User profile
            resp = await self._get(f"{self.API}/users/{query}", headers=headers)
            profile = resp.json()

            # 2) Public repos (first 30)
            repos_resp = await self._get(
                f"{self.API}/users/{query}/repos?per_page=30&sort=updated",
                headers=headers,
            )
            repos = repos_resp.json()

            # 3) Recent public events (may contain commit emails)
            events_resp = await self._get(
                f"{self.API}/users/{query}/events/public?per_page=30",
                headers=headers,
            )
            events = events_resp.json()

            return self._parse(profile, repos, events)

        except Exception as exc:
            return self._error_result(str(exc))

    # ── Parse helpers ─────────────────────────────────────────────────
    def _parse(self, profile: dict, repos: list, events: list) -> FetchResult:
        emails = self._extract_emails(events)
        social_links = self._extract_social(profile)
        raw_texts = self._collect_texts(profile, repos)

        return FetchResult(
            platform=self.platform_name,
            username=profile.get("login"),
            display_name=profile.get("name"),
            bio=profile.get("bio"),
            avatar_url=profile.get("avatar_url"),
            profile_url=profile.get("html_url"),
            emails=emails,
            social_links=social_links,
            raw_texts=raw_texts,
            extra={
                "public_repos": profile.get("public_repos", 0),
                "followers": profile.get("followers", 0),
                "following": profile.get("following", 0),
                "company": profile.get("company"),
                "location": profile.get("location"),
                "blog": profile.get("blog"),
                "created_at": profile.get("created_at"),
                "repo_names": [r.get("name") for r in repos[:10]],
            },
        )

    @staticmethod
    def _extract_emails(events: list) -> List[str]:
        """Pull unique emails from push-event commit payloads."""
        emails: set[str] = set()
        for ev in events:
            if ev.get("type") == "PushEvent":
                for commit in ev.get("payload", {}).get("commits", []):
                    author = commit.get("author", {})
                    email = author.get("email", "")
                    if email and "noreply" not in email:
                        emails.add(email)
        return list(emails)

    @staticmethod
    def _extract_social(profile: dict) -> List[str]:
        links: list[str] = []
        blog = profile.get("blog")
        if blog:
            links.append(blog)
        twitter = profile.get("twitter_username")
        if twitter:
            links.append(f"https://twitter.com/{twitter}")
        return links

    @staticmethod
    def _collect_texts(profile: dict, repos: list) -> List[str]:
        texts: list[str] = []
        for field in ("bio", "company", "location", "blog"):
            val = profile.get(field)
            if val:
                texts.append(str(val))
        for repo in repos[:10]:
            desc = repo.get("description")
            if desc:
                texts.append(desc)
        return texts
