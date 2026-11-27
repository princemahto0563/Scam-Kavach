from pathlib import Path
import json
import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.reputation import query_optional_threat_intel
from app.core.risk_scorer import assess_rule_ml_evidence
from app.main import create_app
from app.schemas.scan import (
    LocalizedText,
    MlClassificationStatus,
    MlSubModelResult,
    RuleHit,
)
from ml.evaluate_engine import run_evaluation

REAL_ARTIFACTS = Path(__file__).resolve().parent.parent / "ml" / "artifacts"
EVAL_DATASET = Path(__file__).resolve().parent / "eval_dataset.json"


def _make_client(tmp_path: Path, **setting_overrides) -> TestClient:
    settings = Settings(
        sqlite_db_path=str(tmp_path / "phase_upgrade.db"),
        ml_artifacts_dir=str(REAL_ARTIFACTS),
        **setting_overrides,
    )
    return TestClient(create_app(settings))


def test_disagreement_handler_mixed_evidence_and_preservation() -> None:
    note = LocalizedText(en="n", hi="n")

    # Case 1: Rules say SAFE while ML flags DANGEROUS -> mixed_evidence banner, requiresFurtherVerification=True
    ml_risky = MlClassificationStatus(
        status="active",
        label=note,
        note=note,
        urlModel=MlSubModelResult(
            modelName="url-tfidf-lexical-logreg",
            modelVersion="1.0.0",
            status="active",
            prediction="DANGEROUS",
            rawScore=0.86,
            topIndicators=["char:.invalid"],
            note=note,
        ),
        messageModel=MlSubModelResult(
            modelName="message-word-char-tfidf-logreg",
            modelVersion="1.0.0",
            status="not_applicable",
            note=note,
        ),
    )
    res_safe_vs_risky = assess_rule_ml_evidence("SAFE", 0, [], ml_risky)
    assert res_safe_vs_risky.status == "mixed_evidence"
    assert res_safe_vs_risky.requiresFurtherVerification is True
    assert "MIXED EVIDENCE" in res_safe_vs_risky.headline.en
    assert len(res_safe_vs_risky.disagreeingSignals) == 1

    # Case 2: Strong deterministic DANGEROUS rules + ML says SAFE -> DANGEROUS verdict stays preserved + mixed_evidence surfaced
    ml_safe = MlClassificationStatus(
        status="active",
        label=note,
        note=note,
        urlModel=MlSubModelResult(
            modelName="url-tfidf-lexical-logreg",
            modelVersion="1.0.0",
            status="active",
            prediction="SAFE",
            rawScore=0.14,
            topIndicators=[],
            note=note,
        ),
    )
    dummy_rule = RuleHit(
        id="R1",
        name=LocalizedText(en="Fake Brand URL", hi="नकली ब्रांड लिंक"),
        source="url",
        severity="high",
        points=65,
        explanation=note,
    )
    res_danger_override = assess_rule_ml_evidence("DANGEROUS", 65, [dummy_rule], ml_safe)
    assert res_danger_override.status == "mixed_evidence"
    assert res_danger_override.ruleSignal == "DANGEROUS"
    assert "High-Risk Rules Preserved" in res_danger_override.headline.en

    # Case 3: Unsupported Devanagari text -> unsupported_script handled explicitly
    ml_hindi_skip = MlClassificationStatus(
        status="active",
        label=note,
        note=note,
        messageModel=MlSubModelResult(
            modelName="message-word-char-tfidf-logreg",
            modelVersion="1.0.0",
            status="unsupported_script",
            note=note,
        ),
    )
    res_hindi = assess_rule_ml_evidence("DANGEROUS", 60, [dummy_rule], ml_hindi_skip)
    assert res_hindi.status == "unsupported_script"
    assert "Devanagari" in res_hindi.headline.en

    # Case 4: ML unavailable -> ml_unavailable, requiresFurtherVerification=True when rule says SAFE
    ml_down = MlClassificationStatus(status="unavailable", label=note, note=note)
    res_down = assess_rule_ml_evidence("SAFE", 0, [], ml_down)
    assert res_down.status == "ml_unavailable"
    assert res_down.requiresFurtherVerification is True

    # Case 5: Aligned low borderline score -> aligned with low confidence caveat
    ml_borderline = MlClassificationStatus(
        status="active",
        label=note,
        note=note,
        urlModel=MlSubModelResult(
            modelName="url-tfidf-lexical-logreg",
            modelVersion="1.0.0",
            status="active",
            prediction="SUSPICIOUS",
            rawScore=0.49,
            topIndicators=[],
            note=note,
        ),
    )
    res_low = assess_rule_ml_evidence("SUSPICIOUS", 25, [dummy_rule], ml_borderline)
    assert res_low.status == "aligned"
    assert res_low.mlConfidenceLevel == "low"
    assert res_low.requiresFurtherVerification is True


def test_pipeline_emits_evidence_assessment_and_handles_benign_banking_disagreement(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "Payment of Rs. 500 received in your bank account via UPI.",
                "language": "en",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == "SAFE"
        assert body["evidenceAssessment"] is not None
        assert body["evidenceAssessment"]["ruleSignal"] == "SAFE"
        if body["mlStatus"]["messageModel"]["prediction"] != "SAFE":
            assert body["evidenceAssessment"]["status"] == "mixed_evidence"
            assert body["evidenceAssessment"]["requiresFurtherVerification"] is True


def test_reproducible_50_case_evaluation_benchmark() -> None:
    raw_doc = json.loads(EVAL_DATASET.read_text(encoding="utf-8"))
    cases = raw_doc["cases"]
    assert 40 <= len(cases) <= 60
    legit_urls = [c for c in cases if c["category"] == "legitimate_url"]
    assert len(legit_urls) >= 15

    report = run_evaluation(dataset_path=EVAL_DATASET, artifacts_dir=REAL_ARTIFACTS)
    assert report.totalCases == 50
    assert report.legitimateCount == 18
    assert report.riskyCount == 32
    # Must achieve zero false positives on legitimate URLs/benign checks and high recall/F1
    assert report.confusionMatrix["fp"] == 0
    assert report.precision == 1.0
    assert report.recall >= 0.90
    assert report.f1Score >= 0.94
    assert report.falsePositiveRate == 0.0
    assert "fake_kyc" in report.perCategory
    assert "legitimate_url" in report.perCategory
    assert report.perCategory["fake_kyc"]["unsupportedScriptCount"] >= 1


def test_optional_threat_intel_requires_consent_keys_and_never_fakes_safe(tmp_path: Path) -> None:
    # 1. Endpoint without userConsent must never send outbound requests
    with _make_client(tmp_path) as client:
        no_consent = client.post(
            "/api/v1/threat-intel",
            json={"url": "https://example.org/", "provider": "google_safe_browsing", "userConsent": False},
        )
        assert no_consent.status_code == 200
        nc = no_consent.json()
        assert nc["status"] == "consent_required"
        assert nc["isExternalCallMade"] is False
        assert nc["threatMatched"] is False

        # 2. With consent but no configured API keys -> not_configured (never returns clean/safe)
        no_key = client.post(
            "/api/v1/threat-intel",
            json={"url": "https://example.org/", "provider": "virustotal", "userConsent": True},
        )
        assert no_key.status_code == 200
        nk = no_key.json()
        assert nk["status"] == "not_configured"
        assert nk["isExternalCallMade"] is False


async def _run_mocked_provider_test(transport: httpx.AsyncBaseTransport, provider_name: str, api_key: str):
    settings = Settings(
        threat_intel_enabled=True,
        google_safe_browsing_api_key=api_key if provider_name == "google_safe_browsing" else None,
        virustotal_api_key=api_key if provider_name == "virustotal" else None,
    )
    return await query_optional_threat_intel(
        raw_url="https://phishing-test-case.example/login",
        provider_name=provider_name,  # type: ignore[arg-type]
        user_consent=True,
        settings=settings,
        client_key="test-unit",
        transport=transport,
    )


def test_threat_intel_providers_with_mocked_transport() -> None:
    import asyncio

    # Mock GSB flagged match -> returns status='flagged', threatMatched=True
    gsb_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
    )
    flagged = asyncio.run(
        _run_mocked_provider_test(gsb_transport, "google_safe_browsing", "fake-gsb-key")
    )
    assert flagged.status == "flagged"
    assert flagged.threatMatched is True
    assert flagged.isExternalCallMade is True

    # Mock VirusTotal HTTP 500 -> must actually reach transport (host allowlisted) and fail safely as 'unavailable'
    vt_error_transport = httpx.MockTransport(lambda req: httpx.Response(500, json={"error": "down"}))
    err_res = asyncio.run(_run_mocked_provider_test(vt_error_transport, "virustotal", "fake-vt-key"))
    assert err_res.status == "unavailable"
    assert err_res.isExternalCallMade is True
    assert err_res.threatMatched is False

    # Reject credentials embedded in URL userinfo without making external call
    creds_res = asyncio.run(
        query_optional_threat_intel(
            raw_url="https://user:secretpass@example.com/login",
            provider_name="google_safe_browsing",
            user_consent=True,
            settings=Settings(threat_intel_enabled=True, google_safe_browsing_api_key="fake-gsb-key"),
            client_key="test-creds",
            transport=gsb_transport,
        )
    )
    assert creds_res.status == "unavailable"
    assert creds_res.isExternalCallMade is False

    # Verify TTL cache hit + per-client sliding-window rate limit + VT null data guard
    call_count = 0

    def _counting_vt(req: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(200, json={"data": None})

    vt_null_transport = httpx.MockTransport(_counting_vt)
    vt_settings = Settings(threat_intel_enabled=True, virustotal_api_key="fake-vt-key")
    first_vt = asyncio.run(
        query_optional_threat_intel(
            raw_url="https://cache-check-domain.example/path",
            provider_name="virustotal",
            user_consent=True,
            settings=vt_settings,
            client_key="rate-limit-test-ip",
            transport=vt_null_transport,
        )
    )
    assert first_vt.status == "no_match"
    assert first_vt.cached is False
    assert first_vt.isExternalCallMade is True
    assert call_count == 1

    cached_vt = asyncio.run(
        query_optional_threat_intel(
            raw_url="https://cache-check-domain.example/path",
            provider_name="virustotal",
            user_consent=True,
            settings=vt_settings,
            client_key="rate-limit-test-ip",
            transport=vt_null_transport,
        )
    )
    assert cached_vt.cached is True
    assert cached_vt.isExternalCallMade is False
    assert call_count == 1

    # Exhaust 12-request window cleanly on unique URLs -> 12th external call succeeds, next rate-limited
    for idx in range(11):
        res_rl = asyncio.run(
            query_optional_threat_intel(
                raw_url=f"https://unique-rl-{idx}.example/",
                provider_name="virustotal",
                user_consent=True,
                settings=vt_settings,
                client_key="rate-limit-test-ip",
                transport=vt_null_transport,
            )
        )
        assert res_rl.status == "no_match"
    blocked_rl = asyncio.run(
        query_optional_threat_intel(
            raw_url="https://unique-rl-overflow.example/",
            provider_name="virustotal",
            user_consent=True,
            settings=vt_settings,
            client_key="rate-limit-test-ip",
            transport=vt_null_transport,
        )
    )
    assert blocked_rl.status == "rate_limited"
    assert blocked_rl.isExternalCallMade is False
