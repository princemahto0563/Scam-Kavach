from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any, Literal

from app.core.ml_classifier import MlEngine
from app.core.pipeline import run_analysis_pipeline
from app.schemas.scan import RiskLevel, ScanRequest, ScanResult, SeverityLevel

BenchmarkOutcomeClass = Literal["POSITIVE", "NEGATIVE", "UNKNOWN_OR_UNAVAILABLE"]

ALLOWED_LABELS = frozenset({"SCAM", "GENUINE"})
VALID_VERDICTS = frozenset({"SAFE", "SUSPICIOUS", "DANGEROUS"})
VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "UNKNOWN", "UNAVAILABLE"})


@dataclass(frozen=True)
class EvaluatedCaseOutcome:
    id: str
    category: str
    language: str
    groundTruthLabel: Literal["SCAM", "GENUINE"]
    predictedVerdict: RiskLevel | Literal["INVALID"]
    predictedSeverity: SeverityLevel | Literal["INVALID"]
    mappedClass: BenchmarkOutcomeClass
    riskScore: int
    evidenceStatus: str
    mlStatus: str
    explanation: str
    textPreview: str


def _safe_preview(text: str, max_len: int = 120) -> str:
    compact = " ".join(text.strip().split())
    return compact if len(compact) <= max_len else compact[: max_len - 1] + "…"


def classify_pipeline_output(
    *,
    verdict: str | None,
    severity_level: str | None,
) -> BenchmarkOutcomeClass:
    """
    Documented end-to-end classification mapping for the Indian Evaluation Benchmark:
    - Any missing/invalid schema field OR severity level UNKNOWN / UNAVAILABLE maps to
      UNKNOWN_OR_UNAVAILABLE (handled separately; never silently counted as TN or TP).
    - SUSPICIOUS or DANGEROUS verdict (or MEDIUM/HIGH severity) maps to POSITIVE (risk detected).
    - SAFE verdict with LOW severity maps to NEGATIVE (verified benign).
    """
    if verdict not in VALID_VERDICTS or severity_level not in VALID_SEVERITIES:
        return "UNKNOWN_OR_UNAVAILABLE"
    if severity_level in {"UNKNOWN", "UNAVAILABLE"}:
        return "UNKNOWN_OR_UNAVAILABLE"
    if verdict in {"SUSPICIOUS", "DANGEROUS"} or severity_level in {"MEDIUM", "HIGH"}:
        return "POSITIVE"
    if verdict == "SAFE" and severity_level == "LOW":
        return "NEGATIVE"
    return "UNKNOWN_OR_UNAVAILABLE"


def compute_classification_metrics(
    outcomes: list[EvaluatedCaseOutcome],
) -> dict[str, Any]:
    """
    Compute TP, TN, FP, FN, confusion matrix, rates, and separate UNKNOWN/UNAVAILABLE counts.
    Binary metrics (Precision, Recall, F1, Accuracy, FPR, FNR) are computed over decided
    (POSITIVE/NEGATIVE) cases, while UNKNOWN/UNAVAILABLE abstentions are always reported explicitly.
    """
    tp = tn = fp = fn = 0
    unknown_count = 0
    unknown_scam = 0
    unknown_genuine = 0

    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []
    unknown_cases: list[dict[str, Any]] = []

    category_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "total": 0,
            "tp": 0,
            "tn": 0,
            "fp": 0,
            "fn": 0,
            "unknownUnavailable": 0,
        }
    )

    for item in outcomes:
        cat_bucket = category_stats[item.category]
        cat_bucket["total"] += 1
        expected_positive = item.groundTruthLabel == "SCAM"

        summary_row = {
            "id": item.id,
            "category": item.category,
            "language": item.language,
            "groundTruthLabel": item.groundTruthLabel,
            "predictedVerdict": item.predictedVerdict,
            "predictedSeverity": item.predictedSeverity,
            "riskScore": item.riskScore,
            "evidenceStatus": item.evidenceStatus,
            "explanation": item.explanation,
            "textPreview": item.textPreview,
        }

        if item.mappedClass == "UNKNOWN_OR_UNAVAILABLE":
            unknown_count += 1
            cat_bucket["unknownUnavailable"] += 1
            if expected_positive:
                unknown_scam += 1
            else:
                unknown_genuine += 1
            unknown_cases.append(summary_row)
            continue

        pred_positive = item.mappedClass == "POSITIVE"
        if expected_positive and pred_positive:
            tp += 1
            cat_bucket["tp"] += 1
        elif not expected_positive and not pred_positive:
            tn += 1
            cat_bucket["tn"] += 1
        elif not expected_positive and pred_positive:
            fp += 1
            cat_bucket["fp"] += 1
            false_positives.append(summary_row)
        else:
            fn += 1
            cat_bucket["fn"] += 1
            false_negatives.append(summary_row)

    total = len(outcomes)
    decided = tp + tn + fp + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1_score = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    accuracy = round((tp + tn) / decided, 4) if decided else 0.0
    overall_correct_coverage = round((tp + tn) / total, 4) if total else 0.0
    false_positive_rate = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    false_negative_rate = round(fn / (fn + tp), 4) if (fn + tp) else 0.0
    decided_rate = round(decided / total, 4) if total else 0.0

    return {
        "totalCases": total,
        "decidedCases": decided,
        "decidedRate": decided_rate,
        "scamTotal": sum(1 for o in outcomes if o.groundTruthLabel == "SCAM"),
        "genuineTotal": sum(1 for o in outcomes if o.groundTruthLabel == "GENUINE"),
        "confusionMatrix": {
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
        },
        "precision": precision,
        "recall": recall,
        "f1Score": f1_score,
        "accuracy": accuracy,
        "overallCorrectCoverage": overall_correct_coverage,
        "falsePositiveCount": fp,
        "falsePositiveRate": false_positive_rate,
        "falseNegativeCount": fn,
        "falseNegativeRate": false_negative_rate,
        "unknownUnavailableCount": unknown_count,
        "unknownFromScamCount": unknown_scam,
        "unknownFromGenuineCount": unknown_genuine,
        "perCategory": dict(sorted(category_stats.items())),
        "falsePositives": false_positives,
        "falseNegatives": false_negatives,
        "unknownUnavailableCases": unknown_cases,
    }


def load_and_validate_benchmark(dataset_path: Path) -> dict[str, Any]:
    doc = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Benchmark JSON root must be an object.")
    for key in ("benchmarkId", "version", "evaluatedDate", "provenance", "cases"):
        if key not in doc:
            raise ValueError(f"Benchmark JSON missing required key '{key}'.")
    if doc["provenance"] != "synthetic/manual-authored":
        raise ValueError("Benchmark provenance must explicitly be 'synthetic/manual-authored'.")

    cases = doc["cases"]
    if not isinstance(cases, list) or len(cases) == 0:
        raise ValueError("Benchmark 'cases' must be a non-empty list.")

    seen_ids: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"Benchmark case #{idx} must be an object.")
        for field in (
            "id",
            "text",
            "groundTruthLabel",
            "category",
            "language",
            "explanation",
            "provenance",
        ):
            val = case.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Benchmark case #{idx} missing valid string '{field}'.")
        cid = case["id"]
        if cid in seen_ids:
            raise ValueError(f"Duplicate benchmark case ID '{cid}'.")
        seen_ids.add(cid)
        if case["groundTruthLabel"] not in ALLOWED_LABELS:
            raise ValueError(f"Benchmark case '{cid}' has invalid label '{case['groundTruthLabel']}'.")
        if case["language"] not in {"en", "hi"}:
            raise ValueError(f"Benchmark case '{cid}' has invalid language '{case['language']}'.")
        if case["provenance"] != "synthetic/manual-authored":
            raise ValueError(f"Benchmark case '{cid}' must record synthetic/manual-authored provenance.")
    return doc


def validate_scanner_result_schema(res: ScanResult, case_id: str) -> None:
    """Fail clearly if the pipeline response schema diverges from expected verdict/severity contracts."""
    if not isinstance(res, ScanResult):
        raise TypeError(f"Case '{case_id}' did not return ScanResult instance.")
    if res.verdict not in VALID_VERDICTS:
        raise ValueError(f"Case '{case_id}' returned unexpected verdict '{res.verdict}'.")
    if res.severity is None or res.severity.level not in VALID_SEVERITIES:
        raise ValueError(f"Case '{case_id}' returned missing or invalid severity '{res.severity}'.")
    if not isinstance(res.riskScore, int) or res.riskScore < 0 or res.riskScore > 96:
        raise ValueError(f"Case '{case_id}' returned out-of-range riskScore '{res.riskScore}'.")
    if res.mlStatus is None or res.mlStatus.status not in {"active", "partial", "unavailable", "pending_training", "pending_backend"}:
        raise ValueError(f"Case '{case_id}' returned invalid mlStatus.")


def _load_existing_model_metrics(artifacts_dir: Path) -> dict[str, Any]:
    url_doc = json.loads((artifacts_dir / "url_metrics.json").read_text(encoding="utf-8"))
    msg_doc = json.loads((artifacts_dir / "message_metrics.json").read_text(encoding="utf-8"))

    url_test = url_doc["held_out_test_metrics"]
    msg_test = msg_doc["held_out_test_metrics"]
    return {
        "urlModel": {
            "modelName": url_doc["model_name"],
            "modelVersion": url_doc["model_version"],
            "datasetName": url_doc["dataset"]["name"],
            "testCount": url_doc["splits"]["test"]["total"],
            "accuracy": url_test["accuracy"],
            "precision": url_test["precision"],
            "recall": url_test["recall"],
            "f1Score": url_test["f1_score"],
            "confusionMatrixTnFpFnTp": url_test["confusion_matrix_tn_fp_fn_tp"],
        },
        "messageModel": {
            "modelName": msg_doc["model_name"],
            "modelVersion": msg_doc["model_version"],
            "datasetName": "UCI SMS Spam Collection + deduplicated Hinglish corpus",
            "testCount": msg_doc["splits"]["test"]["total"],
            "accuracy": msg_test["accuracy"],
            "precision": msg_test["precision"],
            "recall": msg_test["recall"],
            "f1Score": msg_test["f1_score"],
            "confusionMatrixTnFpFnTp": msg_test["confusion_matrix_tn_fp_fn_tp"],
            "corpusSourceBreakdown": msg_doc["corpus_stats"]["source_breakdown"],
        },
    }


def evaluate_indian_benchmark(
    *,
    dataset_path: Path,
    artifacts_dir: Path,
) -> dict[str, Any]:
    """
    Run every message in the versioned Indian Evaluation Benchmark through the real
    end-to-end backend analysis pipeline (rules + ML + evidence + centralized severity)
    with zero network calls and zero DB persistence.
    """
    doc = load_and_validate_benchmark(dataset_path)
    ml_engine = MlEngine(artifacts_dir)
    if ml_engine.health_status != "active":
        raise RuntimeError(
            f"ML artifacts at '{artifacts_dir}' did not load cleanly (status={ml_engine.health_status})."
        )

    outcomes: list[EvaluatedCaseOutcome] = []
    for case in doc["cases"]:
        req = ScanRequest(
            input=case["text"],
            language=case["language"],
            saveToHistory=False,
        )
        res = run_analysis_pipeline(req, ml_engine=ml_engine)
        validate_scanner_result_schema(res, case["id"])

        severity_level = res.severity.level if res.severity else "UNAVAILABLE"
        mapped_cls = classify_pipeline_output(
            verdict=res.verdict,
            severity_level=severity_level,
        )
        evidence_status = res.evidenceAssessment.status if res.evidenceAssessment else "unavailable"

        outcomes.append(
            EvaluatedCaseOutcome(
                id=case["id"],
                category=case["category"],
                language=case["language"],
                groundTruthLabel=case["groundTruthLabel"],
                predictedVerdict=res.verdict,
                predictedSeverity=severity_level,
                mappedClass=mapped_cls,
                riskScore=res.riskScore,
                evidenceStatus=evidence_status,
                mlStatus=res.mlStatus.status,
                explanation=case["explanation"],
                textPreview=_safe_preview(case["text"]),
            )
        )

    metrics = compute_classification_metrics(outcomes)
    existing_model_metrics = _load_existing_model_metrics(artifacts_dir)
    categories_meta = doc.get("categories", [])

    return {
        "benchmarkId": doc["benchmarkId"],
        "version": doc["version"],
        "evaluatedDate": doc["evaluatedDate"],
        "provenance": doc["provenance"],
        "caveat": doc["caveat"],
        "classificationMapping": {
            "positiveClass": "verdict in {SUSPICIOUS, DANGEROUS} with severity in {MEDIUM, HIGH}",
            "negativeClass": "verdict == SAFE with severity == LOW",
            "unknownUnavailableClass": "severity in {UNKNOWN, UNAVAILABLE} or invalid output — excluded from TP/TN/FP/FN and reported explicitly",
            "metricDenominator": "Precision, Recall, F1, Accuracy, FPR, FNR computed on decided cases (TP + TN + FP + FN); overallCorrectCoverage = (TP + TN) / totalCases",
        },
        "existingModelEvaluation": existing_model_metrics,
        "categories": categories_meta,
        "metrics": metrics,
        "caseResults": [asdict(o) for o in outcomes],
    }


def render_ts_module(report: dict[str, Any]) -> str:
    """Render deterministic TypeScript report module matching JSON evaluation output identically."""
    payload = json.dumps(report, indent=2, ensure_ascii=False)
    return (
        "// AUTO-GENERATED BY `python -m ml.evaluate_indian_benchmark` — DO NOT EDIT MANUALLY.\n"
        "// Evaluates fixed synthetic messages through the untouched backend scanner pipeline.\n\n"
        f"export const INDIAN_BENCHMARK_REPORT = {payload} as const;\n\n"
        "export type IndianBenchmarkReport = typeof INDIAN_BENCHMARK_REPORT;\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run deterministic evaluation on SCAM KAVACH Indian Evaluation Benchmark."
    )
    backend_root = Path(__file__).resolve().parent.parent
    parser.add_argument(
        "--dataset",
        type=Path,
        default=backend_root / "ml" / "benchmarks" / "indian_eval_benchmark_v1.json",
    )
    parser.add_argument(
        "--artifacts",
        type=Path,
        default=backend_root / "ml" / "artifacts",
    )
    parser.add_argument(
        "--write-json",
        type=Path,
        default=None,
        help="Optional output path to export deterministic evaluated JSON report.",
    )
    parser.add_argument(
        "--write-ts",
        type=Path,
        default=None,
        help="Optional output path to export deterministic typed TypeScript report module.",
    )
    args = parser.parse_args()

    report = evaluate_indian_benchmark(
        dataset_path=args.dataset,
        artifacts_dir=args.artifacts,
    )
    serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.write_json is not None:
        args.write_json.parent.mkdir(parents=True, exist_ok=True)
        args.write_json.write_text(serialized, encoding="utf-8")
    if args.write_ts is not None:
        args.write_ts.parent.mkdir(parents=True, exist_ok=True)
        args.write_ts.write_text(render_ts_module(report), encoding="utf-8")
    if args.write_json is None and args.write_ts is None:
        print(serialized, end="")


if __name__ == "__main__":
    main()
