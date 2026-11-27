import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import httpx
import pytest
from app.config import Settings
from app.core.domain_intel import (
    DomainValidationError,
    analyze_domain_lookalike,
    extract_registrable_domain,
    rdap_rate_limiter,
    run_domain_intelligence,
)
from app.core.security import assert_safe_rdap_url
from app.db.history_store import HistoryStore
from app.main import create_app


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_lookalike_diffs_homograph_and_punycode() -> None:
    # 1. Hyphen + keyword insertion + TLD difference (sbi-kyc-update.in vs sbi.co.in)
    sbi_diff = analyze_domain_lookalike("sbi-kyc-update.in", "sbi-kyc-update.in")
    assert sbi_diff.isOfficialVerified is False
    assert sbi_diff.isLookalike is True
    assert sbi_diff.matchedBrand == "State Bank of India (SBI)"
    assert sbi_diff.officialDomain in {"sbi.co.in", "onlinesbi.sbi"}
    assert "hyphen_insertion" in sbi_diff.mutationTypes
    assert any(tok.op == "inserted" for tok in sbi_diff.suspiciousTokens)

    # 2. Missing character (hdfcbnk.com vs hdfcbank.com)
    missing_diff = analyze_domain_lookalike("hdfcbnk.com", "hdfcbnk.com")
    assert missing_diff.isLookalike is True
    assert missing_diff.officialDomain == "hdfcbank.com"
    assert "missing_character" in missing_diff.mutationTypes
    assert any(tok.op == "missing" and "a" in tok.text for tok in missing_diff.officialTokens)

    # 3. Reordered characters (hfdcbank.com vs hdfcbank.com)
    reordered_diff = analyze_domain_lookalike("hfdcbank.com", "hfdcbank.com")
    assert reordered_diff.isLookalike is True
    assert reordered_diff.officialDomain == "hdfcbank.com"
    assert "reordered_characters" in reordered_diff.mutationTypes
    assert any(tok.op == "reordered" for tok in reordered_diff.suspiciousTokens)

    # 4. Character substitution (onl1nesb1.sbi)
    sub_diff = analyze_domain_lookalike("onl1nesb1.sbi", "onl1nesb1.sbi")
    assert sub_diff.isLookalike is True
    assert sub_diff.officialDomain == "onlinesbi.sbi"
    assert "character_substitution" in sub_diff.mutationTypes

    # 5. Punycode + Unicode homograph detection (xn--pple-43d.com -> аpple.com)
    puny_diff = analyze_domain_lookalike("xn--pple-43d.com", "xn--pple-43d.com")
    assert puny_diff.hasPunycode is True
    assert puny_diff.hasUnicodeHomograph is True
    assert puny_diff.punycodeDecoded is not None
    assert "punycode_idn" in puny_diff.mutationTypes
    assert "unicode_homograph" in puny_diff.mutationTypes
    assert len(puny_diff.homographDetails) >= 1
    assert any(tok.op == "homograph" for tok in puny_diff.suspiciousTokens)

    # 6. Official safe domain check
    official = analyze_domain_lookalike("sbi.co.in", "sbi.co.in")
    assert official.isOfficialVerified is True
    assert official.isLookalike is False


def test_domain_validation_and_rdap_ssrf_guards() -> None:
    for invalid in ("localhost", "127.0.0.1", "169.254.169.254", "notadomain", "bad host.com", "ftp://sbi.co.in"):
        with pytest.raises(DomainValidationError):
            extract_registrable_domain(invalid)

    assert extract_registrable_domain("https://login.sbi-kyc-update.in/yono?x=1")[0] == "sbi-kyc-update.in"
    assert extract_registrable_domain("https://www.onlinesbi.sbi")[0] == "onlinesbi.sbi"

    with pytest.raises(ValueError):
        assert_safe_rdap_url("http://rdap.nixiregistry.in/rdap/domain/example.in")
    with pytest.raises(ValueError):
        assert_safe_rdap_url("https://rdap.org:8443/domain/example.com", resolve_dns=False)
    with pytest.raises(ValueError):
        assert_safe_rdap_url("https://127.0.0.1/rdap/domain/example.com", resolve_dns=False)
    with pytest.raises(ValueError):
        assert_safe_rdap_url("https://evil.untrusted.example/rdap", require_allowlist=True, resolve_dns=False)


def test_rdap_new_old_missing_in_timeout_ratelimit_and_cache(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path / "rdap_test.db")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if url.endswith("/domain/new-scam-site.in"):
            assert request.url.host == "rdap.nixiregistry.in"
            return httpx.Response(
                200,
                json={
                    "objectClassName": "domain",
                    "events": [{"eventAction": "registration", "eventDate": _iso_days_ago(7)}],
                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Demo Registrar Pvt"]]]}],
                },
            )
        if url.endswith("/domain/sbi.co.in"):
            assert request.url.host == "rdap.nixiregistry.in"
            return httpx.Response(
                200,
                json={
                    "objectClassName": "domain",
                    "events": [{"eventAction": "registration", "eventDate": _iso_days_ago(1500)}],
                },
            )
        if url.endswith("/domain/missing-events.com"):
            return httpx.Response(200, json={"objectClassName": "domain", "events": []})
        if url.endswith("/domain/ratelimited.com"):
            return httpx.Response(429, json={"errorCode": 429})
        if url.endswith("/domain/timedout.com"):
            raise httpx.ReadTimeout("Simulated RDAP timeout")
        if url.endswith("/domain/redirect-ssrf.com"):
            return httpx.Response(302, headers={"location": "https://127.0.0.1/secret"})
        if url == "https://data.iana.org/rdap/dns.json":
            return httpx.Response(
                200,
                json={"services": [[["io"], ["https://rdap.nic.io/"]]]},
            )
        if url == "https://rdap.nic.io/domain/custom-tld.io":
            return httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": _iso_days_ago(12)}]
                },
            )
        return httpx.Response(404)

    async def run_cases() -> None:
        rdap_rate_limiter._hits.clear()
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
            # 1. .in domain under 30 days via NIXI + SQLite cache check
            res_new = await run_domain_intelligence("https://pay.new-scam-site.in/kyc", store, "t1", client)
            assert res_new.asciiDomain == "new-scam-site.in"
            assert res_new.rdap.status == "available"
            assert res_new.rdap.isNewlyRegistered is True
            assert res_new.rdap.ageDays is not None and res_new.rdap.ageDays <= 30
            assert res_new.rdap.registrar == "Demo Registrar Pvt"
            assert res_new.rdap.registrySource == "rdap.nixiregistry.in"
            assert res_new.rdap.cached is False

            # Repeat call must come from SQLite cache with zero extra HTTP hits
            prev_count = len(seen_urls)
            res_cached = await run_domain_intelligence("new-scam-site.in", store, "t1", client)
            assert res_cached.rdap.cached is True
            assert len(seen_urls) == prev_count

            # 2. Older .in official domain
            res_old = await run_domain_intelligence("sbi.co.in", store, "t1", client)
            assert res_old.rdap.status == "available"
            assert res_old.rdap.isNewlyRegistered is False
            assert res_old.rdap.ageDays is not None and res_old.rdap.ageDays >= 1499
            assert res_old.lookalike.isOfficialVerified is True

            # 3. Missing registration date
            res_missing = await run_domain_intelligence("missing-events.com", store, "t1", client)
            assert res_missing.rdap.status == "missing_registration_date"
            assert res_missing.rdap.ageDays is None
            assert "unavailable" in res_missing.rdap.note.en.lower()

            # 4. Rate limited
            res_rl = await run_domain_intelligence("ratelimited.com", store, "t1", client)
            assert res_rl.rdap.status == "rate_limited"
            assert res_rl.rdap.ageDays is None

            # 5. Timeout
            res_to = await run_domain_intelligence("timedout.com", store, "t1", client)
            assert res_to.rdap.status == "timeout"

            # 6. Redirect to internal SSRF IP blocked cleanly -> unavailable
            res_ssrf = await run_domain_intelligence("redirect-ssrf.com", store, "t1", client)
            assert res_ssrf.rdap.status == "unavailable"

            # 7. IANA dns.json bootstrap for non-static TLD (.io)
            res_io = await run_domain_intelligence("custom-tld.io", store, "t1", client)
            assert res_io.rdap.status == "available"
            assert res_io.rdap.isNewlyRegistered is True
            assert res_io.rdap.registrySource == "rdap.nic.io"

    asyncio.run(run_cases())


def test_domain_intel_api_and_no_rdap_during_ordinary_analyze(tmp_path: Path) -> None:
    settings = Settings(sqlite_db_path=str(tmp_path / "api_domain_intel.db"))
    with TestClient(create_app(settings)) as client:
        # Invalid domain rejected with 422
        assert client.post("/api/v1/domain-intel", json={"domainOrUrl": "127.0.0.1"}).status_code == 422
        assert client.post("/api/v1/domain-intel", json={"domainOrUrl": "localhost"}).status_code == 422
        assert client.post("/api/v1/domain-intel", json={"domainOrUrl": "invalid host"}).status_code == 422

        # Ordinary /analyze must NEVER invoke run_domain_intelligence or lookup_rdap_domain
        with patch("app.core.domain_intel.lookup_rdap_domain", side_effect=AssertionError("RDAP must not run on /analyze")):
            analyze_resp = client.post(
                "/api/v1/analyze",
                json={"input": "Update KYC at http://sbi-kyc-update.in/login", "language": "en"},
            )
            assert analyze_resp.status_code == 200
            assert analyze_resp.json()["urlAnatomyList"][0]["reputationStatus"] == "unavailable"
