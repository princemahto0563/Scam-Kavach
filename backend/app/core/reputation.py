from __future__ import annotations

import base64
from collections import deque
from datetime import datetime, timezone
import time
from typing import Protocol
from urllib.parse import urlparse
import httpx
from app.config import Settings
from app.core.security import (
    assert_safe_reputation_endpoint,
    is_valid_public_domain_for_passive_lookup,
)
from app.schemas.scan import (
    LocalizedText,
    ReputationStatus,
    ThreatIntelLookupStatus,
    ThreatIntelProviderName,
    ThreatIntelResponse,
)

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
THREAT_INTEL_TIMEOUT_SECONDS = 3.5
THREAT_INTEL_CACHE_TTL_SECONDS = 900

THREAT_INTEL_DISCLAIMER = LocalizedText(
    en=(
        "External threat intelligence is strictly optional and opt-in. Provider absence, consent omission, rate limits, "
        "or clean lookup misses must never be treated as proof that a website is SAFE."
    ),
    hi=(
        "बाहरी थ्रेट इंटेलिजेंस पूरी तरह वैकल्पिक और आपकी अनुमति पर आधारित है। प्रदाता अनुपलब्ध होने या सूची में न मिलने को वेबसाइट के सुरक्षित (SAFE) होने का प्रमाण न मानें।"
    ),
)


def check_passive_reputation(domain: str) -> ReputationStatus:
    """
    Passive offline placeholder used during ordinary zero-fetch scans (/api/v1/analyze).
    Never makes outbound HTTP requests and never returns 'clean' when intelligence is inactive.
    """
    if not is_valid_public_domain_for_passive_lookup(domain):
        return "unavailable"
    return "unavailable"


class ThreatIntelProvider(Protocol):
    name: ThreatIntelProviderName

    async def lookup(self, target_url: str, client: httpx.AsyncClient) -> ThreatIntelLookupStatus:
        ...


class GoogleSafeBrowsingProvider:
    name: ThreatIntelProviderName = "google_safe_browsing"

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    async def lookup(self, target_url: str, client: httpx.AsyncClient) -> ThreatIntelLookupStatus:
        endpoint = assert_safe_reputation_endpoint(GSB_ENDPOINT)
        resp = await client.post(
            endpoint,
            params={"key": self._api_key},
            json={
                "client": {"clientId": "scam-kavach", "clientVersion": "0.2.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": target_url}],
                },
            },
        )
        if resp.status_code == 429:
            return "rate_limited"
        if resp.status_code != 200:
            return "unavailable"
        data = resp.json()
        matches = data.get("matches") if isinstance(data, dict) else None
        return "flagged" if isinstance(matches, list) and len(matches) > 0 else "no_match"


class VirusTotalProvider:
    name: ThreatIntelProviderName = "virustotal"

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    async def lookup(self, target_url: str, client: httpx.AsyncClient) -> ThreatIntelLookupStatus:
        base_url = assert_safe_reputation_endpoint(VT_URL_ENDPOINT)
        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")
        lookup_url = assert_safe_reputation_endpoint(f"{base_url}/{url_id}")
        resp = await client.get(
            lookup_url,
            headers={"x-apikey": self._api_key, "Accept": "application/json"},
        )
        if resp.status_code == 429:
            return "rate_limited"
        if resp.status_code == 404:
            return "no_match"
        if resp.status_code != 200:
            return "unavailable"
        data = resp.json()
        if not isinstance(data, dict):
            return "no_match"
        inner = data.get("data")
        attrs = inner.get("attributes") if isinstance(inner, dict) else None
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
        if not isinstance(stats, dict):
            return "no_match"
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        return "flagged" if (malicious > 0 or suspicious > 0) else "no_match"


class _ThreatIntelRateLimiter:
    def __init__(self, max_requests: int = 12, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._hits.setdefault(key, deque())
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(now)
        return True


_MAX_CACHE_ENTRIES = 500
_threat_intel_rate_limiter = _ThreatIntelRateLimiter(max_requests=12, window_seconds=60)
_threat_intel_cache: dict[tuple[ThreatIntelProviderName, str], tuple[ThreatIntelLookupStatus, float]] = {}


def _cache_threat_intel_result(
    key: tuple[ThreatIntelProviderName, str],
    status: ThreatIntelLookupStatus,
    now_mono: float,
) -> None:
    expired = [k for k, (_, exp) in _threat_intel_cache.items() if exp <= now_mono]
    for k in expired:
        _threat_intel_cache.pop(k, None)
    if len(_threat_intel_cache) >= _MAX_CACHE_ENTRIES:
        oldest_key = next(iter(_threat_intel_cache))
        _threat_intel_cache.pop(oldest_key, None)
    _threat_intel_cache[key] = (status, now_mono + THREAT_INTEL_CACHE_TTL_SECONDS)


def _status_note(status: ThreatIntelLookupStatus, provider: ThreatIntelProviderName) -> LocalizedText:
    label = "Google Safe Browsing" if provider == "google_safe_browsing" else "VirusTotal"
    notes: dict[ThreatIntelLookupStatus, LocalizedText] = {
        "consent_required": LocalizedText(
            en=f"{label} lookup skipped: explicit user consent is required before sending any URL externally.",
            hi=f"{label} जाँच रोकी गई: बाहरी सेवा को लिंक भेजने से पहले आपकी स्पष्ट अनुमति आवश्यक है।",
        ),
        "not_configured": LocalizedText(
            en=f"{label} is not currently active on this server (optional API key / feature flag disabled). SCAM KAVACH heuristic and local ML checks remain active.",
            hi=f"इस सर्वर पर {label} अभी सक्रिय नहीं है। स्थानीय नियम और ML जाँच पूरी तरह सक्रिय हैं।",
        ),
        "flagged": LocalizedText(
            en=f"{label} reported threat matches for this URL. Treat the page as unsafe.",
            hi=f"{label} डेटाबेस में इस लिंक पर जोखिम संकेत मिले हैं। इसे असुरक्षित मानें।",
        ),
        "no_match": LocalizedText(
            en=f"No active blocklist match was returned by {label}. Zero-day phishing sites may still be absent—never assume a no-match response guarantees SAFE.",
            hi=f"{label} सूची में अभी कोई प्रविष्टि नहीं मिली। नए स्कैम लिंक सूची में बाद में जुड़ते हैं, इसलिए इसे सुरक्षित होने की गारंटी न समझें।",
        ),
        "rate_limited": LocalizedText(
            en=f"{label} lookup temporarily rate-limited. Do not interpret missing results as safe.",
            hi=f"{label} जाँच सीमा पूरी हो गई। अधूरी जाँच को सुरक्षित न समझें।",
        ),
        "timeout": LocalizedText(
            en=f"{label} lookup timed out. Do not treat a failed external check as safe.",
            hi=f"{label} जाँच का समय समाप्त हो गया। असफल जाँच को सुरक्षित न मानें।",
        ),
        "unavailable": LocalizedText(
            en=f"{label} lookup was unavailable or target URL is not eligible for public lookup. Never treat unavailable intelligence as SAFE.",
            hi=f"{label} जाँच अनुपलब्ध रही। अनुपलब्ध रिपोर्ट को कभी सुरक्षित (SAFE) न समझें।",
        ),
    }
    return notes[status]


def _resolve_server_provider(
    provider_name: ThreatIntelProviderName, settings: Settings
) -> ThreatIntelProvider | None:
    if not settings.threat_intel_enabled:
        return None
    if provider_name == "google_safe_browsing" and settings.google_safe_browsing_api_key:
        return GoogleSafeBrowsingProvider(settings.google_safe_browsing_api_key.strip())
    if provider_name == "virustotal" and settings.virustotal_api_key:
        return VirusTotalProvider(settings.virustotal_api_key.strip())
    return None


async def query_optional_threat_intel(
    raw_url: str,
    provider_name: ThreatIntelProviderName,
    user_consent: bool,
    settings: Settings,
    client_key: str = "local",
    provider_override: ThreatIntelProvider | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ThreatIntelResponse:
    """
    Strictly opt-in server-side threat intelligence adapter.
    Never called automatically during /api/v1/analyze; keeps API keys strictly server-side,
    respects consent, validates public HTTP/HTTPS targets, rate-limits, caches briefly,
    and never returns SAFE on errors or missing credentials.
    """
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    cleaned = raw_url.strip()

    if not user_consent:
        return ThreatIntelResponse(
            provider=provider_name,
            status="consent_required",
            isExternalCallMade=False,
            checkedAt=now_iso,
            note=_status_note("consent_required", provider_name),
            disclaimer=THREAT_INTEL_DISCLAIMER,
        )

    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme not in {"http", "https"}
        or bool(parsed.username)
        or bool(parsed.password)
        or parsed.port not in (None, 80, 443)
        or not is_valid_public_domain_for_passive_lookup(hostname)
    ):
        return ThreatIntelResponse(
            provider=provider_name,
            status="unavailable",
            isExternalCallMade=False,
            checkedAt=now_iso,
            note=_status_note("unavailable", provider_name),
            disclaimer=THREAT_INTEL_DISCLAIMER,
        )

    provider = provider_override or _resolve_server_provider(provider_name, settings)
    if provider is None:
        return ThreatIntelResponse(
            provider=provider_name,
            status="not_configured",
            isExternalCallMade=False,
            checkedAt=now_iso,
            note=_status_note("not_configured", provider_name),
            disclaimer=THREAT_INTEL_DISCLAIMER,
        )

    cache_key = (provider_name, cleaned)
    now_mono = time.monotonic()
    cached_entry = _threat_intel_cache.get(cache_key)
    if cached_entry and cached_entry[1] > now_mono:
        status = cached_entry[0]
        return ThreatIntelResponse(
            provider=provider_name,
            status=status,
            isExternalCallMade=False,
            threatMatched=(status == "flagged"),
            cached=True,
            checkedAt=now_iso,
            note=_status_note(status, provider_name),
            disclaimer=THREAT_INTEL_DISCLAIMER,
        )

    if not _threat_intel_rate_limiter.allow(client_key):
        return ThreatIntelResponse(
            provider=provider_name,
            status="rate_limited",
            isExternalCallMade=False,
            checkedAt=now_iso,
            note=_status_note("rate_limited", provider_name),
            disclaimer=THREAT_INTEL_DISCLAIMER,
        )

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(THREAT_INTEL_TIMEOUT_SECONDS),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            status = await provider.lookup(cleaned, client)
    except httpx.TimeoutException:
        status = "timeout"
    except httpx.HTTPError:
        status = "unavailable"
    except Exception:
        status = "unavailable"

    if status in {"flagged", "no_match"}:
        _cache_threat_intel_result(cache_key, status, now_mono)

    return ThreatIntelResponse(
        provider=provider_name,
        status=status,
        isExternalCallMade=True,
        threatMatched=(status == "flagged"),
        cached=False,
        checkedAt=now_iso,
        note=_status_note(status, provider_name),
        disclaimer=THREAT_INTEL_DISCLAIMER,
    )
