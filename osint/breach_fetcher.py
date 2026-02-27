"""
Breach Dataset Simulation Fetcher
Simulates searching breach databases (like HIBP-style) for a given query.
In production, this would connect to real breach-check APIs.
For the hackathon, we simulate realistic breach data.
"""

from __future__ import annotations

import hashlib
import logging
import random
from datetime import datetime, timedelta

from osint.base import BaseFetcher, FetchResult

logger = logging.getLogger(__name__)

# ── Simulated breach database ───────────────────────────────────────
# Realistic breach entries for demo / hackathon mode
_SIMULATED_BREACHES = [
    {"name": "LinkedIn 2021",      "date": "2021-06-22", "records": "700M",  "data_types": ["email", "phone", "name", "employer"]},
    {"name": "Facebook 2019",      "date": "2019-09-28", "records": "533M",  "data_types": ["email", "phone", "name", "location"]},
    {"name": "Adobe 2013",         "date": "2013-10-04", "records": "153M",  "data_types": ["email", "password_hint", "encrypted_password"]},
    {"name": "Canva 2019",         "date": "2019-05-24", "records": "137M",  "data_types": ["email", "name", "username", "location"]},
    {"name": "Dropbox 2012",       "date": "2012-07-01", "records": "68M",   "data_types": ["email", "password_hash"]},
    {"name": "MyFitnessPal 2018",  "date": "2018-02-01", "records": "150M",  "data_types": ["email", "username", "ip_address"]},
    {"name": "Exactis 2018",       "date": "2018-06-26", "records": "340M",  "data_types": ["email", "phone", "address", "interests"]},
    {"name": "Zynga 2019",         "date": "2019-09-01", "records": "170M",  "data_types": ["email", "username", "password_hash"]},
    {"name": "Dubsmash 2018",      "date": "2018-12-01", "records": "162M",  "data_types": ["email", "username", "password_hash"]},
    {"name": "Wattpad 2020",       "date": "2020-06-01", "records": "271M",  "data_types": ["email", "username", "ip_address", "name"]},
]


class BreachFetcher(BaseFetcher):
    """Simulate breach dataset lookups for a target identity."""

    @property
    def platform_name(self) -> str:
        return "BreachDB"

    async def fetch(self, query: str) -> FetchResult:
        try:
            # Deterministic seeding based on query — same query = same results
            seed = int(hashlib.md5(query.encode()).hexdigest()[:8], 16)
            rng = random.Random(seed)

            # Simulate 1-5 breaches
            num_breaches = rng.randint(1, 5)
            breaches = rng.sample(_SIMULATED_BREACHES, min(num_breaches, len(_SIMULATED_BREACHES)))

            raw_texts: list[str] = []
            breach_details: list[dict] = []
            emails_found: list[str] = []

            for breach in breaches:
                detail = {
                    "breach_name": breach["name"],
                    "breach_date": breach["date"],
                    "records_exposed": breach["records"],
                    "data_types": breach["data_types"],
                    "severity": _breach_severity(breach["data_types"]),
                }
                breach_details.append(detail)

                # Simulate finding leaked data
                leak_text = f"[{breach['name']}] Exposed data types: {', '.join(breach['data_types'])}"
                raw_texts.append(leak_text)

                # Simulate finding email variants
                if "email" in breach["data_types"]:
                    if "@" in query:
                        emails_found.append(query)
                    else:
                        domain = rng.choice(["gmail.com", "yahoo.com", "outlook.com", "proton.me"])
                        emails_found.append(f"{query}@{domain}")

            return FetchResult(
                platform=self.platform_name,
                username=query,
                profile_url="https://haveibeenpwned.com/",
                emails=list(set(emails_found)),
                raw_texts=raw_texts,
                extra={
                    "breaches_found": len(breach_details),
                    "breaches": breach_details,
                    "total_records_exposed": sum(
                        _parse_records(b["records_exposed"]) for b in breach_details
                    ),
                    "data_types_exposed": list(set(
                        dt for b in breach_details for dt in b["data_types"]
                    )),
                    "note": "Simulated breach data for hackathon demo",
                },
            )

        except Exception as exc:
            return self._error_result(str(exc))


def _breach_severity(data_types: list[str]) -> str:
    critical_types = {"password_hash", "encrypted_password", "password_hint"}
    high_types = {"phone", "address", "ip_address"}
    if any(dt in critical_types for dt in data_types):
        return "CRITICAL"
    if any(dt in high_types for dt in data_types):
        return "HIGH"
    return "MEDIUM"


def _parse_records(record_str: str) -> int:
    """Parse '700M' -> 700_000_000."""
    record_str = record_str.strip().upper()
    if record_str.endswith("M"):
        return int(float(record_str[:-1]) * 1_000_000)
    if record_str.endswith("K"):
        return int(float(record_str[:-1]) * 1_000)
    return int(record_str)
