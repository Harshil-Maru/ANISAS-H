"""Database of known vendor/model default credential profiles for passive risk assessment."""

from __future__ import annotations

# Static mapping: vendor -> default credential risk level & default credentials info
# Used exclusively for passive risk assessment (no active authentication attempts).
DEFAULT_CREDENTIAL_PROFILES: dict[str, dict[str, str]] = {
    "Hikvision": {
        "default_user": "admin",
        "default_pass": "12345 / admin12345",
        "risk": "High",
        "recommendation": "Ensure initial password setup wizard was completed and default admin password changed.",
    },
    "Dahua": {
        "default_user": "admin",
        "default_pass": "admin",
        "risk": "High",
        "recommendation": "Change initial admin password from default 'admin'.",
    },
    "Ubiquiti": {
        "default_user": "ubnt",
        "default_pass": "ubnt",
        "risk": "Medium",
        "recommendation": "Change default 'ubnt' user credentials on device web/SSH interface.",
    },
    "MikroTik": {
        "default_user": "admin",
        "default_pass": "(blank)",
        "risk": "High",
        "recommendation": "Set a strong admin password via WinBox or RouterOS WebFig.",
    },
    "TP-Link": {
        "default_user": "admin",
        "default_pass": "admin",
        "risk": "Medium",
        "recommendation": "Update router/device admin password from default.",
    },
    "Netgear": {
        "default_user": "admin",
        "default_pass": "password",
        "risk": "Medium",
        "recommendation": "Change router admin password from default 'password'.",
    },
    "Cisco": {
        "default_user": "cisco / admin",
        "default_pass": "cisco / admin",
        "risk": "High",
        "recommendation": "Ensure default Cisco enablement/admin accounts are secured or disabled.",
    },
    "Zmodo": {
        "default_user": "admin",
        "default_pass": "111111 / admin",
        "risk": "High",
        "recommendation": "Update Zmodo camera default password.",
    },
    "Foscam": {
        "default_user": "admin",
        "default_pass": "(blank)",
        "risk": "High",
        "recommendation": "Set an admin password for Foscam web interface.",
    },
    "XMEye": {
        "default_user": "admin",
        "default_pass": "(blank)",
        "risk": "High",
        "recommendation": "Set password for default 'admin' account on port 34567 / web.",
    },
}


def lookup_credential_profile(vendor: str) -> dict[str, str] | None:
    """Look up default credential risk profile for a vendor."""
    if not vendor or vendor == "Unknown":
        return None

    return DEFAULT_CREDENTIAL_PROFILES.get(vendor)
