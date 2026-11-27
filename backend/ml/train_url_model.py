import csv
import hashlib
import json
import time
from collections import Counter
from pathlib import Path
import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from app.core.ml_features import UrlCanonicalizer, UrlLexicalExtractor, canonicalize_url_for_ml


RANDOM_SEED = 42
BACKEND_ROOT = Path(__file__).resolve().parent.parent
RAW_CSV = BACKEND_ROOT / "ml" / "raw" / "phiusiil_extracted" / "PhiUSIIL_Phishing_URL_Dataset.csv"
ARTIFACTS_DIR = BACKEND_ROOT / "ml" / "artifacts"


def load_deduplicated_phiusiil(csv_path: Path) -> tuple[list[str], list[int], dict]:
    seen: dict[str, int] = {}
    conflicts: set[str] = set()
    total_raw = 0

    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_raw += 1
            raw_url = (row.get("URL") or "").strip()
            lbl_str = (row.get("label") or "").strip()
            if not raw_url or lbl_str not in {"0", "1"}:
                continue
            # PhiUSIIL label: 1 = legitimate, 0 = phishing -> map to 1 = phishing, 0 = legitimate
            y_val = 1 if lbl_str == "0" else 0
            canon = canonicalize_url_for_ml(raw_url)
            if canon in conflicts:
                continue
            if canon in seen:
                if seen[canon] != y_val:
                    del seen[canon]
                    conflicts.add(canon)
            else:
                seen[canon] = y_val

    urls = list(seen.keys())
    labels = [seen[u] for u in urls]
    stats = {
        "total_raw_rows": total_raw,
        "deduplicated_rows": len(urls),
        "dropped_duplicate_or_conflict_rows": total_raw - len(urls),
        "conflicting_urls_removed": len(conflicts),
        "class_distribution": {
            "legitimate_0": int(Counter(labels)[0]),
            "phishing_1": int(Counter(labels)[1]),
        },
    }
    return urls, labels, stats


def build_pipeline(c_value: float) -> Pipeline:
    features = FeatureUnion(
        [
            (
                "char_tfidf",
                Pipeline(
                    [
                        ("canon", UrlCanonicalizer()),
                        (
                            "tfidf",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                max_features=35000,
                                min_df=3,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "lexical_stats",
                Pipeline(
                    [
                        ("extract", UrlLexicalExtractor()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            (
                "clf",
                LogisticRegression(
                    C=c_value,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=RANDOM_SEED,
                ),
            ),
        ]
    )


def main() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    urls, labels, data_stats = load_deduplicated_phiusiil(RAW_CSV)

    # 70% train, 15% val, 15% test (strictly stratified, zero leakage)
    X_train, X_temp, y_train, y_temp = train_test_split(
        urls, labels, test_size=0.30, stratify=labels, random_state=RANDOM_SEED
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=RANDOM_SEED
    )

    # Tune C strictly on validation set
    best_c = 1.0
    best_val_f1 = -1.0
    val_trials = []
    for c_val in (0.5, 1.0, 2.0):
        candidate = build_pipeline(c_val)
        candidate.fit(X_train, y_train)
        val_preds = candidate.predict(X_val)
        val_f1 = float(f1_score(y_val, val_preds))
        val_trials.append({"C": c_val, "val_f1": round(val_f1, 5)})
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_c = c_val

    # Fit final pipeline on Train split only (not touching Test!) and evaluate on held-out Test
    final_model = build_pipeline(best_c)
    final_model.fit(X_train, y_train)

    t0 = time.perf_counter()
    test_preds = final_model.predict(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_sample_ms = elapsed_ms / len(X_test)

    cm = confusion_matrix(y_test, test_preds).tolist()
    fp_examples = [
        X_test[i] for i in range(len(X_test)) if y_test[i] == 0 and test_preds[i] == 1
    ][:5]
    fn_examples = [
        X_test[i] for i in range(len(X_test)) if y_test[i] == 1 and test_preds[i] == 0
    ][:5]

    artifact_path = ARTIFACTS_DIR / "url_pipeline.joblib"
    joblib.dump(final_model, artifact_path, compress=3)
    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    metrics = {
        "model_name": "url-tfidf-lexical-logreg",
        "model_version": "1.0.0",
        "dataset": {
            "name": "PhiUSIIL Phishing URL Dataset (UCI ID 967)",
            "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
            "license": "CC BY 4.0",
            "preprocessing": "Excluded all webpage/HTML/DOM features; stripped scheme (http/https) and leading 'www.' to eliminate dataset collection-prefix leakage; deduplicated and dropped conflicting labels.",
            **data_stats,
        },
        "splits": {
            "random_seed": RANDOM_SEED,
            "train": {"total": len(X_train), "counts": dict(Counter(y_train))},
            "validation": {"total": len(X_val), "counts": dict(Counter(y_val))},
            "test": {"total": len(X_test), "counts": dict(Counter(y_test))},
        },
        "tuning": {"best_C": best_c, "validation_trials": val_trials},
        "held_out_test_metrics": {
            "accuracy": round(float(accuracy_score(y_test, test_preds)), 4),
            "precision": round(float(precision_score(y_test, test_preds)), 4),
            "recall": round(float(recall_score(y_test, test_preds)), 4),
            "f1_score": round(float(f1_score(y_test, test_preds)), 4),
            "confusion_matrix_tn_fp_fn_tp": cm,
            "batch_inference_ms_per_url": round(per_sample_ms, 5),
            "sample_false_positives": fp_examples,
            "sample_false_negatives": fn_examples,
        },
        "artifact": {
            "filename": artifact_path.name,
            "size_bytes": artifact_path.stat().st_size,
            "sha256": sha256,
        },
        "limitation_note": "Held-out metrics reflect the PhiUSIIL 2024 corpus distribution; URL-only lexical models cannot inspect dynamic page content or live domain age.",
    }

    (ARTIFACTS_DIR / "url_metrics.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
