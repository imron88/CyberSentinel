"""
IP geolocation via ip-api.com (free, no key required, 45 req/min limit).
Results are cached in-process to avoid hammering the API.
"""
import asyncio
import httpx
from typing import Optional, Dict, Any
from functools import lru_cache

_GEO_CACHE: Dict[str, Dict[str, Any]] = {}
_PRIVATE_RANGES = [
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "127.", "::1", "0.",
]

_COUNTRY_FLAGS: Dict[str, str] = {
    "US": "🇺🇸", "CN": "🇨🇳", "RU": "🇷🇺", "DE": "🇩🇪", "FR": "🇫🇷",
    "GB": "🇬🇧", "BR": "🇧🇷", "IN": "🇮🇳", "JP": "🇯🇵", "KR": "🇰🇷",
    "NL": "🇳🇱", "CA": "🇨🇦", "AU": "🇦🇺", "SG": "🇸🇬", "HK": "🇭🇰",
    "UA": "🇺🇦", "TR": "🇹🇷", "IR": "🇮🇷", "VN": "🇻🇳", "ID": "🇮🇩",
    "PK": "🇵🇰", "AR": "🇦🇷", "MX": "🇲🇽", "NG": "🇳🇬", "ZA": "🇿🇦",
}


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_RANGES)


def _flag(country_code: Optional[str]) -> str:
    if not country_code:
        return "🌐"
    return _COUNTRY_FLAGS.get(country_code.upper(), "🌐")


async def lookup_ip(ip: str) -> Dict[str, Any]:
    """Return geo info dict for the given IP. Uses cache to avoid repeat calls."""
    if ip in _GEO_CACHE:
        return _GEO_CACHE[ip]

    if _is_private(ip):
        result = {
            "country": "Private Network",
            "country_code": "LAN",
            "city": "Internal",
            "flag": "🏠",
        }
        _GEO_CACHE[ip] = result
        return result

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,countryCode,city,isp"},
            )
            data = resp.json()
            if data.get("status") == "success":
                cc = data.get("countryCode", "")
                result = {
                    "country": data.get("country", "Unknown"),
                    "country_code": cc,
                    "city": data.get("city", "Unknown"),
                    "flag": _flag(cc),
                }
            else:
                result = {
                    "country": "Unknown",
                    "country_code": "",
                    "city": "Unknown",
                    "flag": "🌐",
                }
    except Exception:
        result = {
            "country": "Unknown",
            "country_code": "",
            "city": "Unknown",
            "flag": "🌐",
        }

    _GEO_CACHE[ip] = result
    return result


async def enrich_threats(threats: list) -> list:
    """Batch enrich a list of ThreatEvent dicts/objects with geo data."""
    unique_ips = list({t.source_ip if hasattr(t, "source_ip") else t["source_ip"] for t in threats})
    # fetch all unique IPs concurrently (rate-limited by semaphore)
    sem = asyncio.Semaphore(5)

    async def _safe_lookup(ip: str) -> None:
        async with sem:
            await lookup_ip(ip)
            await asyncio.sleep(0.05)   # gentle rate limiting

    await asyncio.gather(*[_safe_lookup(ip) for ip in unique_ips])

    enriched = []
    for t in threats:
        ip = t.source_ip if hasattr(t, "source_ip") else t["source_ip"]
        geo = _GEO_CACHE.get(ip, {})
        if hasattr(t, "model_dump"):
            d = t.model_dump()
        else:
            d = dict(t)
        d["country"] = geo.get("country")
        d["country_code"] = geo.get("country_code")
        d["city"] = geo.get("city")
        enriched.append(d)
    return enriched
