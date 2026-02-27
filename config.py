"""
Application configuration — reads from .env file via pydantic-settings.
"""

from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    # ── Neo4j ──────────────────────────────────────────────
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "password"

    # ── Optional API keys ──────────────────────────────────
    github_token: Optional[str] = None
    reddit_client_id: Optional[str] = None
    reddit_client_secret: Optional[str] = None

    # ── App ────────────────────────────────────────────────
    app_env: str = "development"
    log_level: str = "INFO"

    # If True, skip Neo4j and use in-memory graph (demo mode)
    use_in_memory: bool = True

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


settings = Settings()
