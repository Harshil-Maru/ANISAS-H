"""End-of-Life (EOL) and End-of-Support (EOS) database for IoT devices."""

from __future__ import annotations

from typing import TypedDict


class LifecycleInfo(TypedDict):
    status: str  # "supported", "eol", "eos"
    eol_date: str | None
    eos_date: str | None
    recommendation: str


# Static database of known EOL/EOS legacy IoT device models
EOL_DATABASE: dict[str, LifecycleInfo] = {
    # Hikvision legacy series
    "DS-2CD2xx2": {
        "status": "eos",
        "eol_date": "2020-01-01",
        "eos_date": "2021-06-01",
        "recommendation": "Device model DS-2CD2xx2 is End-of-Support. Replace with current G2 series camera.",
    },
    "DS-2CD2032": {
        "status": "eos",
        "eol_date": "2019-12-01",
        "eos_date": "2021-01-01",
        "recommendation": "Device is past End-of-Support. Replace immediately.",
    },
    # Dahua legacy DVRs
    "DVR5108": {
        "status": "eos",
        "eol_date": "2018-05-01",
        "eos_date": "2020-01-01",
        "recommendation": "Dahua DVR5108 is End-of-Support and contains known unpatchable vulnerabilities.",
    },
    # D-Link legacy routers
    "DIR-600": {
        "status": "eos",
        "eol_date": "2015-01-01",
        "eos_date": "2016-01-01",
        "recommendation": "D-Link DIR-600 router is EOL/EOS. Upgrade to modern supported router.",
    },
    "DIR-850L": {
        "status": "eos",
        "eol_date": "2021-03-01",
        "eos_date": "2022-03-01",
        "recommendation": "D-Link DIR-850L is End-of-Support. Replace device.",
    },
    # Ubiquiti legacy APs
    "UAP-OUTDOOR": {
        "status": "eol",
        "eol_date": "2021-03-01",
        "eos_date": "2021-03-01",
        "recommendation": "Legacy UniFi AP is EOL and not supported in UniFi Controller v6+.",
    },
}


import re


def lookup_lifecycle(vendor: str, model: str) -> LifecycleInfo | None:
    """Look up lifecycle status for a vendor and model."""
    if not model or model == "Unknown":
        return None

    # Check exact match
    if model in EOL_DATABASE:
        return EOL_DATABASE[model]

    # Check regex / pattern matches
    for key, info in EOL_DATABASE.items():
        if key.endswith("*") and model.startswith(key[:-1]):
            return info
        if "xx" in key:
            pattern = re.escape(key).replace(r"xx", r"\d{2}")
            if re.search(pattern, model):
                return info

    return None
