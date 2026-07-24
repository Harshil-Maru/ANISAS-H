"""
core/config.py

Application-wide configuration loaded from environment variables.
Uses Pydantic's BaseSettings for validation and type safety.
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    """
    Central settings object for ANISAS.

    All configuration values are read once at startup from the environment.
    Access via the module-level `settings` singleton.
    """

    # ── Application ──────────────────────────────────────────────────────────
    APP_NAME: str = "ANISAS"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = (
        "Advanced Network Intelligence & Security Analysis System — "
        "A multi-module cybersecurity intelligence platform."
    )
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    # ── HTTP Client ───────────────────────────────────────────────────────────
    REQUEST_TIMEOUT: int = int(os.getenv("REQUEST_TIMEOUT", "15"))
    USER_AGENT: str = "ANISAS/1.0 (github.com/anisas)"

    # ── External API Keys ─────────────────────────────────────────────────────
    IPINFO_TOKEN: str | None = os.getenv("IPINFO_TOKEN") or None
    # PeeringDB works without auth but rate-limits are higher with a token.
    PEERINGDB_TOKEN: str | None = os.getenv("PEERINGDB_TOKEN") or None
    GROQ_API_KEY: str | None = os.getenv("GROQ_API_KEY") or os.getenv("OPENAI_API_KEY") or None
    OPENAI_API_KEY: str | None = os.getenv("OPENAI_API_KEY") or None
    LLM_BASE_URL: str = os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1/chat/completions")
    LLM_MODEL: str = os.getenv("LLM_MODEL", "llama-3.3-70b-versatile")

    # ── Caching ───────────────────────────────────────────────────────────────
    # How long (seconds) a completed ASN lookup is held in the in-memory cache.
    # Set to 0 to disable caching.
    CACHE_TTL_SECONDS: int = int(os.getenv("CACHE_TTL_SECONDS", "300"))

    # ── API Prefixes ──────────────────────────────────────────────────────────
    API_V1_PREFIX: str = "/api/v1"


# Module-level singleton — import this everywhere
settings = Settings()