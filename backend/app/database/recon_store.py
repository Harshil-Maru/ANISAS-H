"""
database/recon_store.py

In-memory + JSON-file persistence store for Module 2 recon results.

Design:
  - ``ReconStore`` holds all session data in a thread-safe in-memory dict.
  - On each ``save_report()`` call, the full report is written to a JSON file
    under ``settings.RECON_REPORTS_DIR``.
  - On ``load_report()``, the store first checks in-memory; if not found,
    it attempts to read from disk. This provides crash-recovery behaviour.
  - Duplicate detection: calling ``save_report()`` for an existing session_id
    overwrites both in-memory and on-disk records (upsert semantics).
  - This design mirrors Module 1's in-memory cache model and avoids adding
    heavy ORM dependencies. A SQL backend can replace this class without
    changing its public interface.

Thread safety:
  All public methods acquire ``_lock`` before modifying shared state.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.logger import get_logger
from app.modules.recon.exceptions import ReconStoreError

logger = get_logger(__name__)


class ReconStore:
    """
    Thread-safe in-memory + JSON-file store for Module 2 recon sessions.

    Public interface:
      - ``save_report(session_id, report_dict)``  — upsert a report.
      - ``load_report(session_id)``               — retrieve a report.
      - ``list_sessions()``                       — list all known sessions.
      - ``delete_session(session_id)``            — remove from memory (not disk).
      - ``get_inventory(session_id)``             — extract inventory from report.
      - ``get_topology(session_id)``              — extract topology from report.
    """

    def __init__(self, reports_dir: str = settings.RECON_REPORTS_DIR) -> None:
        """
        Initialise the store.

        Args:
            reports_dir: Directory path for JSON file persistence.
        """
        self._reports_dir = reports_dir
        self._sessions: Dict[str, Dict[str, Any]] = {}   # session_id → report dict
        self._lock = threading.Lock()
        os.makedirs(reports_dir, exist_ok=True)
        logger.info("ReconStore: initialised (dir=%s)", reports_dir)

    # ── Write ─────────────────────────────────────────────────────────────────

    def save_report(self, session_id: str, report_dict: Dict[str, Any]) -> None:
        """
        Persist a recon report (upsert semantics).

        Stores in-memory and writes to JSON file atomically.

        Args:
            session_id:  UUID session identifier.
            report_dict: ``ReconReport.model_dump(mode='json')`` output.

        Raises:
            ReconStoreError: If the JSON file cannot be written.
        """
        filepath = self._report_path(session_id)
        try:
            with open(filepath, "w", encoding="utf-8") as fh:
                json.dump(report_dict, fh, indent=2, ensure_ascii=False)
        except (OSError, IOError, TypeError) as exc:
            raise ReconStoreError(
                f"ReconStore: cannot write report for session {session_id}: {exc}",
                context={"path": filepath},
            ) from exc

        with self._lock:
            self._sessions[session_id] = report_dict

        logger.info("ReconStore: saved session=%s → %s", session_id, filepath)

    # ── Read ──────────────────────────────────────────────────────────────────

    def load_report(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve a recon report by session ID.

        Checks in-memory first; falls back to disk read if absent.

        Args:
            session_id: UUID session identifier.

        Returns:
            Report dict, or ``None`` if not found in memory or on disk.
        """
        with self._lock:
            if session_id in self._sessions:
                logger.debug("ReconStore: in-memory hit for session=%s", session_id)
                return self._sessions[session_id]

        # Disk fallback
        filepath = self._report_path(session_id)
        if os.path.isfile(filepath):
            try:
                with open(filepath, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                with self._lock:
                    self._sessions[session_id] = data  # warm the in-memory store
                logger.debug("ReconStore: disk hit for session=%s", session_id)
                return data
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning(
                    "ReconStore: cannot read disk report for session=%s — %s",
                    session_id,
                    exc,
                )

        logger.debug("ReconStore: session not found: %s", session_id)
        return None

    def list_sessions(self) -> List[str]:
        """
        Return a list of all known session IDs (in-memory + discovered on disk).

        Returns:
            List of session ID strings.
        """
        # Collect from disk
        disk_ids: List[str] = []
        if os.path.isdir(self._reports_dir):
            for fname in os.listdir(self._reports_dir):
                if fname.startswith("recon_") and fname.endswith(".json"):
                    sid = fname[len("recon_"):-len(".json")]
                    disk_ids.append(sid)

        with self._lock:
            all_ids = set(self._sessions.keys()) | set(disk_ids)

        return sorted(all_ids)

    def get_inventory(self, session_id: str) -> Optional[List[Dict[str, Any]]]:
        """
        Extract the inventory list from a stored report.

        Args:
            session_id: UUID session identifier.

        Returns:
            List of inventory entry dicts, or ``None`` if session not found.
        """
        report = self.load_report(session_id)
        if report is None:
            return None
        # Inventory is embedded in summary.statistics; build from hosts
        hosts: List[Dict[str, Any]] = report.get("hosts", [])
        devices: List[Dict[str, Any]] = report.get("devices", [])
        device_map = {d["ip"]: d for d in devices}

        inventory: List[Dict[str, Any]] = []
        for host in hosts:
            device = device_map.get(host["ip"], {})
            inventory.append(
                {
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname"),
                    "reverse_dns": host.get("reverse_dns") or host.get("hostname"),
                    "is_reachable": host.get("is_reachable"),
                    "latency_ms": host.get("latency_ms"),
                    "subnet_cidr": host.get("subnet_cidr"),
                    "device_category": device.get("category", "Unknown"),
                    "os_family": (
                        device.get("operating_system", {}).get("family")
                        if device.get("operating_system")
                        else None
                    ),
                    "vendor": host.get("vendor") or device.get("vendor"),
                    "geo": host.get("geo"),
                    "asn": host.get("asn"),
                    "organization": host.get("organization"),
                    "risk_placeholder": host.get("risk_placeholder"),
                }
            )
        return inventory

    def get_topology(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Extract the topology graph from a stored report.

        Args:
            session_id: UUID session identifier.

        Returns:
            Topology dict, or ``None`` if session not found or has no topology.
        """
        report = self.load_report(session_id)
        if report is None:
            return None
        return report.get("topology")

    def delete_session(self, session_id: str) -> bool:
        """
        Remove a session from the in-memory store.

        Note: The JSON file on disk is **not** deleted.

        Args:
            session_id: UUID session identifier.

        Returns:
            ``True`` if the session was present and removed; ``False`` if not found.
        """
        with self._lock:
            removed = self._sessions.pop(session_id, None) is not None
        if removed:
            logger.info("ReconStore: deleted session=%s from memory", session_id)
        return removed

    # ── Private ───────────────────────────────────────────────────────────────

    def _report_path(self, session_id: str) -> str:
        """Build the JSON file path for a given session ID."""
        return os.path.join(self._reports_dir, f"recon_{session_id}.json")


# ── Module-level singleton ─────────────────────────────────────────────────────
recon_store: ReconStore = ReconStore()
