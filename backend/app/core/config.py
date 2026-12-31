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

    # ── Module 2: Network Reconnaissance ──────────────────────────────────────
    RECON_MAX_WORKERS: int = int(os.getenv("RECON_MAX_WORKERS", "20"))
    RECON_HOST_TIMEOUT_S: float = float(os.getenv("RECON_HOST_TIMEOUT_S", "0.3"))
    RECON_PORT_TIMEOUT_S: float = float(os.getenv("RECON_PORT_TIMEOUT_S", "0.15"))
    RECON_MAX_HOSTS_PER_SUBNET: int = int(os.getenv("RECON_MAX_HOSTS_PER_SUBNET", "16"))
    RECON_MAX_IPV6_PREFIX_LEN: int = int(os.getenv("RECON_MAX_IPV6_PREFIX_LEN", "112"))
    RECON_ENABLE_PORT_SCAN: bool = os.getenv("RECON_ENABLE_PORT_SCAN", "true").lower() == "true"
    RECON_ENABLE_OS_FINGERPRINT: bool = os.getenv("RECON_ENABLE_OS_FINGERPRINT", "true").lower() == "true"
    RECON_REPORTS_DIR: str = os.getenv("RECON_REPORTS_DIR", "reports")
    RECON_DEFAULT_PORTS: str = os.getenv("RECON_DEFAULT_PORTS", "22,80,443,554,631,9100,8080")
    RECON_BANNER_MAX_BYTES: int = int(os.getenv("RECON_BANNER_MAX_BYTES", "1024"))
    RECON_CACHE_TTL_S: int = int(os.getenv("RECON_CACHE_TTL_S", "3600"))

    # Scan profiles dictionary: Bounded scanning with adaptive dynamic chunking
    RECON_PROFILES: dict = {
        "quick": {
            "max_workers": 15,
            "host_timeout_s": 0.2,
            "port_timeout_s": 0.1,
            "max_hosts_per_subnet": 16,
            "ports": "80,443",
            "iot_ports": [80, 443, 554, 8080],
            "wireless_rescan": False,
        },
        "standard": {
            "max_workers": 30,
            "host_timeout_s": 0.3,
            "port_timeout_s": 0.15,
            "max_hosts_per_subnet": 64,
            "ports": "22,80,443,554,631,9100,8080",
            "iot_ports": None,
            "wireless_rescan": False,
        },
        "comprehensive": {
            "max_workers": 50,
            "host_timeout_s": 0.5,
            "port_timeout_s": 0.25,
            "max_hosts_per_subnet": 256,
            "ports": "21,22,23,25,53,80,110,135,139,143,443,445,554,631,993,995,1433,1521,3306,3389,5432,5900,6379,8000,8080,8443,9100,27017,37777",
            "iot_ports": None,
            "wireless_rescan": True,
        },
    }

    # ── Module 4: Surveillance & IoT Fingerprinting ───────────────────────────
    IOT_CONNECT_TIMEOUT_SECONDS: float = float(os.getenv("IOT_CONNECT_TIMEOUT_SECONDS", "1.0"))
    IOT_SCAN_WORKERS: int = int(os.getenv("IOT_SCAN_WORKERS", "32"))
    IOT_BANNER_TIMEOUT_SECONDS: float = float(os.getenv("IOT_BANNER_TIMEOUT_SECONDS", "1.5"))
    IOT_BANNER_MAX_BYTES: int = int(os.getenv("IOT_BANNER_MAX_BYTES", "1024"))
    IOT_RTSP_TIMEOUT_SECONDS: float = float(os.getenv("IOT_RTSP_TIMEOUT_SECONDS", "1.5"))
    IOT_RTSP_MAX_BYTES: int = int(os.getenv("IOT_RTSP_MAX_BYTES", "1024"))
    IOT_TLS_TIMEOUT_SECONDS: float = float(os.getenv("IOT_TLS_TIMEOUT_SECONDS", "2.0"))
    IOT_HTTP_TIMEOUT_SECONDS: float = float(os.getenv("IOT_HTTP_TIMEOUT_SECONDS", "2.0"))
    IOT_HTTP_MAX_BYTES: int = int(os.getenv("IOT_HTTP_MAX_BYTES", "16384"))
    IOT_CACHE_TTL_SECONDS: int = int(os.getenv("IOT_CACHE_TTL_SECONDS", "600"))
    IOT_VENDOR_MIN_CONFIDENCE: int = int(os.getenv("IOT_VENDOR_MIN_CONFIDENCE", "50"))
    IOT_DEVICE_MIN_CONFIDENCE: int = int(os.getenv("IOT_DEVICE_MIN_CONFIDENCE", "50"))
    IOT_CVE_MAX_RESULTS: int = int(os.getenv("IOT_CVE_MAX_RESULTS", "10"))
    IOT_PIPELINE_MAX_WORKERS: int = int(os.getenv("IOT_PIPELINE_MAX_WORKERS", "8"))
    NVD_API_KEY: str | None = os.getenv("NVD_API_KEY") or None

    # ── API Prefixes ──────────────────────────────────────────────────────────
    API_V1_PREFIX: str = "/api/v1"

    # ── CORS ──────────────────────────────────────────────────────────────────
    # Only these web pages may call the API from a browser. Comma-separated.
    # The dashboard at /dashboard is served by the API itself, so it always works.
    CORS_ORIGINS: list[str] = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5500,http://127.0.0.1:5500",
        ).split(",")
        if o.strip()
    ]


# Module-level singleton — import this everywhere
settings = Settings()