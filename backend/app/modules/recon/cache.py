"""
modules/recon/cache.py

Module 2-specific TTL cache for intermediate recon results.

Reuses the same ``TTLCache`` class from ``app.core.cache`` but provides
a dedicated singleton with Module 2's configured TTL and a typed wrapper
for ``ReconReport`` objects.

Usage:
    from app.modules.recon.cache import recon_cache
    report = recon_cache.get_report(session_id)
    recon_cache.store_report(session_id, report)
"""

from __future__ import annotations

from typing import Optional

from app.core.cache import TTLCache
from app.core.config import settings
from app.core.logger import get_logger

logger = get_logger(__name__)


class ReconCache:
    """
    Typed cache wrapper for Module 2 recon session results.

    Stores serialised ``ReconReport`` dicts (not Pydantic objects) to
    avoid issues with forward references during pickling and to ensure
    JSON-safe storage.

    Wraps ``TTLCache`` with domain-specific key prefixes to prevent
    collisions with Module 1 cache entries.
    """

    _REPORT_PREFIX = "recon:report:"
    _SESSION_PREFIX = "recon:session:"

    def __init__(self, ttl_seconds: int = settings.RECON_CACHE_TTL_S) -> None:
        """
        Initialise the recon cache.

        Args:
            ttl_seconds: Cache entry lifetime. Defaults to ``RECON_CACHE_TTL_S``.
        """
        self._cache: TTLCache = TTLCache(ttl_seconds=ttl_seconds)
        logger.info("ReconCache: initialised (TTL=%ds)", ttl_seconds)

    # ── Report storage ────────────────────────────────────────────────────────

    def get_report(self, session_id: str) -> Optional[dict]:
        """
        Retrieve a cached report dict by session ID.

        Args:
            session_id: UUID string identifying the recon session.

        Returns:
            The stored report dict, or ``None`` if absent / expired.
        """
        return self._cache.get(f"{self._REPORT_PREFIX}{session_id}")

    def store_report(self, session_id: str, report_dict: dict) -> None:
        """
        Cache a serialised report dict.

        Args:
            session_id: UUID session identifier.
            report_dict: ``ReconReport.model_dump()`` output.
        """
        self._cache.set(f"{self._REPORT_PREFIX}{session_id}", report_dict)
        logger.debug("ReconCache: stored report for session=%s", session_id)

    # ── Session status storage ─────────────────────────────────────────────

    def get_session(self, session_id: str) -> Optional[dict]:
        """
        Retrieve a cached session status dict.

        Args:
            session_id: UUID session identifier.

        Returns:
            Cached session dict, or ``None`` if absent / expired.
        """
        return self._cache.get(f"{self._SESSION_PREFIX}{session_id}")

    def store_session(self, session_id: str, session_dict: dict) -> None:
        """
        Cache a serialised session dict.

        Args:
            session_id: UUID session identifier.
            session_dict: ``ReconSession.model_dump()`` output.
        """
        self._cache.set(f"{self._SESSION_PREFIX}{session_id}", session_dict)
        logger.debug("ReconCache: stored session for session_id=%s", session_id)

    def invalidate(self, session_id: str) -> None:
        """
        Remove both the report and session entries for a session ID.

        Args:
            session_id: UUID session identifier.
        """
        self._cache.invalidate(f"{self._REPORT_PREFIX}{session_id}")
        self._cache.invalidate(f"{self._SESSION_PREFIX}{session_id}")


# ── Module-level singleton ─────────────────────────────────────────────────────
recon_cache: ReconCache = ReconCache()
