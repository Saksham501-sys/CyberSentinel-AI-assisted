"""Threat-intelligence enrichment: local IOC list + optional external lookups."""
import datetime
from typing import Optional

# ---------------------------------------------------------------------------
# Local IOC database (ships with the app — no network required)
# ---------------------------------------------------------------------------
LOCAL_IOCS: dict[str, dict] = {
    # Malicious IPs
    "185.220.101.42": {
        "type": "ip", "value": "185.220.101.42",
        "threat_type": "C2 Server", "confidence": 95,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-15",
        "tags": ["apt", "c2", "cobalt-strike"],
    },
    "91.234.56.78": {
        "type": "ip", "value": "91.234.56.78",
        "threat_type": "Brute-Force Origin", "confidence": 88,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-10",
        "tags": ["brute-force", "credential-stuffing"],
    },
    "45.33.32.156": {
        "type": "ip", "value": "45.33.32.156",
        "threat_type": "Scanner", "confidence": 60,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-10-20",
        "tags": ["scanner", "recon"],
    },
    "198.51.100.23": {
        "type": "ip", "value": "198.51.100.23",
        "threat_type": "Data Exfiltration Drop", "confidence": 92,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-12",
        "tags": ["exfil", "staging"],
    },
    "203.0.113.100": {
        "type": "ip", "value": "203.0.113.100",
        "threat_type": "Ransomware C2", "confidence": 97,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-14",
        "tags": ["ransomware", "c2"],
    },
    # Malicious domains
    "evil-corp.xyz": {
        "type": "domain", "value": "evil-corp.xyz",
        "threat_type": "C2 Domain", "confidence": 90,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-13",
        "tags": ["c2", "dga"],
    },
    "hr-benefits-update.com": {
        "type": "domain", "value": "hr-benefits-update.com",
        "threat_type": "Phishing Domain", "confidence": 94,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-11",
        "tags": ["phishing", "social-engineering"],
    },
    "secure-login-verify.net": {
        "type": "domain", "value": "secure-login-verify.net",
        "threat_type": "Credential Harvesting", "confidence": 96,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-14",
        "tags": ["phishing", "credential-harvesting"],
    },
    "update-service-cdn.com": {
        "type": "domain", "value": "update-service-cdn.com",
        "threat_type": "Malware Distribution", "confidence": 85,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-09",
        "tags": ["malware", "dropper"],
    },
    # File hashes
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4": {
        "type": "hash", "value": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
        "threat_type": "Credential Harvester", "confidence": 93,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-12",
        "tags": ["trojan", "credential-stealer"],
    },
    "deadbeefdeadbeefdeadbeefdeadbeef": {
        "type": "hash", "value": "deadbeefdeadbeefdeadbeefdeadbeef",
        "threat_type": "Ransomware Binary", "confidence": 99,
        "source": "CyberSentinel IOC Feed", "last_seen": "2024-11-14",
        "tags": ["ransomware", "encryption"],
    },
}

# Simple in-memory cache for external lookups
_cache: dict[str, dict] = {}


def lookup_ioc(indicator: str) -> Optional[dict]:
    """Look up an indicator in the local IOC database."""
    return LOCAL_IOCS.get(indicator)


def enrich_ip(ip: str) -> dict:
    """Return enrichment data for an IP address. Local first, then cache."""
    local = lookup_ioc(ip)
    if local:
        return {**local, "enrichment_source": "local"}
    if ip in _cache:
        return _cache[ip]
    return {
        "type": "ip",
        "value": ip,
        "threat_type": None,
        "confidence": 0,
        "source": "not-found",
        "tags": [],
        "enrichment_source": "none",
    }


def enrich_domain(domain: str) -> dict:
    """Return enrichment data for a domain."""
    local = lookup_ioc(domain)
    if local:
        return {**local, "enrichment_source": "local"}
    return {
        "type": "domain",
        "value": domain,
        "threat_type": None,
        "confidence": 0,
        "source": "not-found",
        "tags": [],
        "enrichment_source": "none",
    }


def is_known_malicious(indicator: str) -> bool:
    ioc = lookup_ioc(indicator)
    return ioc is not None and ioc.get("confidence", 0) >= 70


def get_all_iocs() -> list[dict]:
    return list(LOCAL_IOCS.values())
