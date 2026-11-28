from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch
import pytest

from app.core.ml_classifier import MlEngine
from app.db.history_store import HistoryStore
from app.schemas.scan import LocalizedText, MlClassificationStatus, ScanResult
from ml.evaluate_indian_benchmark import (
    EvaluatedCaseOutcome,
    classify_pipeline_output,
    compute_classification_metrics,
    evaluate_indian_benchmark,
    load_and_validate_benchmark,
    render_ts_module,
    validate_scanner_result_schema,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = BACKEND_ROOT / "ml" / "benchmarks" / "indian_eval_benchmark_v1.json"
ARTIFACTS_DIR = BACKEND_ROOT / "ml" / "artifacts"
REPORT_JSON_PATH = REPO_ROOT / "src" / "data" / "indianBenchmarkReport.json"
REPORT_TS_PATH = REPO_ROOT / "src" / "data" / "indianBenchmarkReport.ts"


def test_indian_benchmark_dataset_integrity() -> None:
    doc = load_and_validate_benchmark(DATASET_PATH)
    cases = doc["cases"]
    assert len(cases) == 50

    scam_cases = [c for c in cases if c["groundTruthLabel"] == "SCAM"]
    genuine_cases = [c for c in cases if c["groundTruthLabel"] == "GENUINE"]
    assert len(scam_cases) == 30
    assert len(genuine_cases) == 20

    expected_scam_cats = {
        "fake_kyc": 5,
        "upi_trap": 5,
        "india_post_parcel": 5,
        "electricity_threat": 5,
        "fake_job_lottery": 5,
        "digital_arrest": 5,
    }
    expected_genuine_cats = {
        "bank_alert_otp": 5,
        "genuine_delivery": 5,
        "ordinary_utility": 5,
        "routine_service": 5,
    }
    for cat, expected_n in expected_scam_cats.items():
        matched = [c for c in scam_cases if c["category"] == cat]
        assert len(matched) == expected_n, f"Expected {expected_n} cases for {cat}"
    for cat, expected_n in expected_genuine_cats.items():
        matched = [c for c in genuine_cases if c["category"] == cat]
        assert len(matched) == expected_n, f"Expected {expected_n} cases for {cat}"

    # Verify realistic EN + Hinglish language mix and safe synthetic fixtures
    langs = {c["language"] for c in cases}
    assert langs == {"en", "hi"}
    assert sum(1 for c in cases if c["language"] == "hi") >= 15
    assert sum(1 for c in cases if c["language"] == "en") >= 25

    for c in scam_cases:
        if "http://" in c["text"] or "https://" in c["text"]:
            assert ".invalid" in c["text"], f"Scam benchmark URL must use RFC 2606 .invalid domain: {c['id']}"


def test_benchmark_validation_rejects_broken_fixtures_and_schema_drift(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_bench.json"
    bad_file.write_text(
        json.dumps(
            {
                "benchmarkId": "bad",
                "version": "1.0.0",
                "evaluatedDate": "2026-11-28",
                "provenance": "live-user-data",
                "cases": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="provenance"):
        load_and_validate_benchmark(bad_file)

    # Schema drift validator catches unexpected verdicts cleanly
    fake_result = ScanResult(
        id="scan-1",
        timestamp="2026-11-28T00:00:00Z",
        input="Test benign message for schema validator",
        inputType="message",
        scamCategoryKey="none",
        scamCategory=LocalizedText(en="None", hi="कोई नहीं"),
        verdict="SAFE",
        riskScore=0,
        summary=LocalizedText(en="ok", hi="ok"),
        mlStatus=MlClassificationStatus(
            status="active",
            label=LocalizedText(en="a", hi="a"),
            note=LocalizedText(en="n", hi="n"),
        ),
    )
    validate_scanner_result_schema(fake_result, "ok-1")
    with pytest.raises((ValueError, TypeError)):
        validate_scanner_result_schema({"verdict": "SAFE"}, "broken-dict")  # type: ignore[arg-type]


def test_classification_mapping_and_unknown_metrics_math() -> None:
    assert classify_pipeline_output(verdict="DANGEROUS", severity_level="HIGH") == "POSITIVE"
    assert classify_pipeline_output(verdict="SUSPICIOUS", severity_level="MEDIUM") == "POSITIVE"
    assert classify_pipeline_output(verdict="SAFE", severity_level="LOW") == "NEGATIVE"
    # UNKNOWN and UNAVAILABLE never count as SAFE / NEGATIVE even when verdict is SAFE
    assert classify_pipeline_output(verdict="SAFE", severity_level="UNKNOWN") == "UNKNOWN_OR_UNAVAILABLE"
    assert classify_pipeline_output(verdict="SAFE", severity_level="UNAVAILABLE") == "UNKNOWN_OR_UNAVAILABLE"
    assert classify_pipeline_output(verdict="SUSPICIOUS", severity_level="UNKNOWN") == "UNKNOWN_OR_UNAVAILABLE"
    assert classify_pipeline_output(verdict="BROKEN", severity_level="LOW") == "UNKNOWN_OR_UNAVAILABLE"

    def _row(cid: str, truth: str, verdict: str, sev: str, cat: str = "fake_kyc") -> EvaluatedCaseOutcome:
        return EvaluatedCaseOutcome(
            id=cid,
            category=cat,
            language="en",
            groundTruthLabel=truth,  # type: ignore[arg-type]
            predictedVerdict=verdict,  # type: ignore[arg-type]
            predictedSeverity=sev,  # type: ignore[arg-type]
            mappedClass=classify_pipeline_output(verdict=verdict, severity_level=sev),
            riskScore=50 if verdict != "SAFE" else 0,
            evidenceStatus="aligned" if sev != "UNKNOWN" else "mixed_evidence",
            mlStatus="active",
            explanation="test",
            textPreview="preview",
        )

    outcomes = [
        _row("tp1", "SCAM", "DANGEROUS", "HIGH"),
        _row("tp2", "SCAM", "DANGEROUS", "HIGH"),
        _row("tp3", "SCAM", "SUSPICIOUS", "MEDIUM"),
        _row("fn1", "SCAM", "SAFE", "LOW"),
        _row("unk_scam", "SCAM", "SAFE", "UNKNOWN"),
        _row("tn1", "GENUINE", "SAFE", "LOW", cat="bank_alert_otp"),
        _row("tn2", "GENUINE", "SAFE", "LOW", cat="bank_alert_otp"),
        _row("fp1", "GENUINE", "SUSPICIOUS", "MEDIUM", cat="bank_alert_otp"),
        _row("unk_gen", "GENUINE", "SAFE", "UNAVAILABLE", cat="bank_alert_otp"),
    ]
    metrics = compute_classification_metrics(outcomes)

    assert metrics["totalCases"] == 9
    assert metrics["decidedCases"] == 7
    assert metrics["confusionMatrix"] == {"tp": 3, "tn": 2, "fp": 1, "fn": 1}
    assert metrics["unknownUnavailableCount"] == 2
    assert metrics["unknownFromScamCount"] == 1
    assert metrics["unknownFromGenuineCount"] == 1
    assert metrics["precision"] == 0.75
    assert metrics["recall"] == 0.75
    assert metrics["f1Score"] == 0.75
    assert metrics["accuracy"] == round(5 / 7, 4)
    assert metrics["overallCorrectCoverage"] == round(5 / 9, 4)
    assert metrics["falsePositiveRate"] == round(1 / 3, 4)
    assert metrics["falseNegativeRate"] == round(1 / 4, 4)


def test_indian_benchmark_reproducibility_no_network_no_persistence_and_report_parity(
    tmp_path: Path,
) -> None:
    def _deny_network(*args, **kwargs):
        raise AssertionError("Evaluation attempted an unexpected outbound network call!")

    db_path = tmp_path / "eval_isolation.db"
    store = HistoryStore(db_path)
    assert store.count_scans() == 0

    with (
        patch("httpx.Client", side_effect=_deny_network),
        patch("httpx.AsyncClient", side_effect=_deny_network),
        patch("urllib.request.urlopen", side_effect=_deny_network),
    ):
        report_a = evaluate_indian_benchmark(dataset_path=DATASET_PATH, artifacts_dir=ARTIFACTS_DIR)
        report_b = evaluate_indian_benchmark(dataset_path=DATASET_PATH, artifacts_dir=ARTIFACTS_DIR)

    # 1. Deterministic identical output across runs
    assert report_a == report_b
    assert store.count_scans() == 0

    # 2. Exported frontend JSON & TypeScript report match live scanner pipeline identically
    assert REPORT_JSON_PATH.exists(), "Run evaluate_indian_benchmark --write-json to generate report JSON"
    committed_json = json.loads(REPORT_JSON_PATH.read_text(encoding="utf-8"))
    assert committed_json == report_a

    assert REPORT_TS_PATH.exists(), "Run evaluate_indian_benchmark --write-ts to generate report TS"
    assert REPORT_TS_PATH.read_text(encoding="utf-8") == render_ts_module(report_a)

    # 3. Sanity invariants on real pipeline evaluation
    m = report_a["metrics"]
    cm = m["confusionMatrix"]
    assert m["totalCases"] == 50
    assert cm["tp"] + cm["tn"] + cm["fp"] + cm["fn"] + m["unknownUnavailableCount"] == 50
    assert MlEngine(ARTIFACTS_DIR).health_status == "active"
