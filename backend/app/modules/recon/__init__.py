"""
modules/recon/__init__.py

Module 2 — Network Reconnaissance Engine.

Public API surface:
  - ``ReconService``   — full pipeline orchestrator.
  - ``run_recon()``    — convenience function (module-level entry point).
  - ``ReconReport``    — primary output model (consumed by Module 3).
  - ``ReconSummary``   — compact summary model.
  - ``recon_cache``    — module-level TTL cache singleton.

All other symbols are internal to Module 2 and subject to change.
"""

from app.modules.recon.service import ReconService, run_recon, get_recon_service
from app.modules.recon.models import ReconReport, ReconSummary, ReconSession, ReconStatus
from app.modules.recon.cache import recon_cache

__all__ = [
    "ReconService",
    "run_recon",
    "get_recon_service",
    "ReconReport",
    "ReconSummary",
    "ReconSession",
    "ReconStatus",
    "recon_cache",
]
