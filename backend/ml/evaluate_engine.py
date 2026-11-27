from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any
from app.core.ml_classifier import MlEngine
from app.core.pipeline import run_analysis_pipeline
from app.schemas.scan import RiskLevel, ScanRequest

VERDICT_ORDER: dict[RiskLevel, int] = {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}


@dataclass
class CategoryEvalStats:
    total: int
    correct: int
    accuracy: float
    predictedCounts: dict[str, int]
    avgRiskScore: float
    mixedEvidenceCount: int
    unsupportedScriptCount: int


@dataclass
class EvaluationReport:
    datasetName: str
    totalCases: int
    legitimateCount: int
    riskyCount: int
    confusionMatrix: dict[str, int]
    accuracy: float
    precision: float
    recall: float
    f1Score: float
    falsePositiveRate: float
    falseNegativeRate: float
    minVerdictMatchCount: int
    perCategory: dict[str, dict[str, Any]]
    misclassifiedIds: list[str]
    disclaimer: str


def run_evaluation(
    dataset_path: Path,
    artifacts_dir: Path,
) -> EvaluationReport:
    """
    Evaluate SCAM KAVACH rules + SHA-256 verified ML engine on a held-out synthetic dataset.
    Never modifies models, never persists scan records, and never fetches submitted URLs.
    """
    raw_doc = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = raw_doc["cases"]
    ml_engine = MlEngine(artifacts_dir)

    tn = fp = fn = tp = 0
    min_verdict_matches = 0
    misclassified: list[str] = []

    cat_records: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for case in cases:
        req = ScanRequest(
            input=case["input"],
            language=case.get("language", "en"),
            saveToHistory=False,
        )
        res = run_analysis_pipeline(req, ml_engine=ml_engine)

        expected_risky = bool(case["expectedIsRisky"])
        pred_risky = res.verdict in {"SUSPICIOUS", "DANGEROUS"}
        is_binary_correct = pred_risky == expected_risky

        if not expected_risky and not pred_risky:
            tn += 1
        elif not expected_risky and pred_risky:
            fp += 1
        elif expected_risky and not pred_risky:
            fn += 1
        else:
            tp += 1

        if not is_binary_correct:
            misclassified.append(case["id"])

        expected_min: RiskLevel = case["expectedMinVerdict"]
        if (
            (not expected_risky and res.verdict == "SAFE")
            or (expected_risky and VERDICT_ORDER[res.verdict] >= VERDICT_ORDER[expected_min])
        ):
            min_verdict_matches += 1

        msg_sub = res.mlStatus.messageModel
        is_unsupported_script = bool(msg_sub and msg_sub.status == "unsupported_script")
        is_mixed = bool(res.evidenceAssessment and res.evidenceAssessment.status == "mixed_evidence")

        cat_records[case["category"]].append(
            {
                "correct": is_binary_correct,
                "verdict": res.verdict,
                "riskScore": res.riskScore,
                "mixed": is_mixed,
                "unsupportedScript": is_unsupported_script,
            }
        )

    total = len(cases)
    legit_total = tn + fp
    risky_total = fn + tp
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) else 0.0
    acc = round((tp + tn) / total, 4) if total else 0.0

    per_category: dict[str, dict[str, Any]] = {}
    for cat, items in sorted(cat_records.items()):
        verdict_counts = {"SAFE": 0, "SUSPICIOUS": 0, "DANGEROUS": 0}
        for item in items:
            verdict_counts[item["verdict"]] += 1
        cat_correct = sum(1 for i in items if i["correct"])
        cat_stats = CategoryEvalStats(
            total=len(items),
            correct=cat_correct,
            accuracy=round(cat_correct / len(items), 4),
            predictedCounts=verdict_counts,
            avgRiskScore=round(sum(i["riskScore"] for i in items) / len(items), 1),
            mixedEvidenceCount=sum(1 for i in items if i["mixed"]),
            unsupportedScriptCount=sum(1 for i in items if i["unsupportedScript"]),
        )
        per_category[cat] = asdict(cat_stats)

    return EvaluationReport(
        datasetName=raw_doc["dataset_name"],
        totalCases=total,
        legitimateCount=legit_total,
        riskyCount=risky_total,
        confusionMatrix={"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        accuracy=acc,
        precision=precision,
        recall=recall,
        f1Score=f1,
        falsePositiveRate=fpr,
        falseNegativeRate=fnr,
        minVerdictMatchCount=min_verdict_matches,
        perCategory=per_category,
        misclassifiedIds=misclassified,
        disclaimer=raw_doc["caveat"],
    )


if __name__ == "__main__":
    backend_root = Path(__file__).resolve().parent.parent
    report = run_evaluation(
        dataset_path=backend_root / "tests" / "eval_dataset.json",
        artifacts_dir=backend_root / "ml" / "artifacts",
    )
    print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
