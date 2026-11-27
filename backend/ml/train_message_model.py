import hashlib
import json
import time
import zipfile
from collections import Counter
from pathlib import Path
import joblib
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

from app.core.ml_features import normalize_message_for_ml


RANDOM_SEED = 42
BACKEND_ROOT = Path(__file__).resolve().parent.parent
UCI_ZIP = BACKEND_ROOT / "ml" / "raw" / "uci_sms.zip"
HINGLISH_JSON = BACKEND_ROOT / "ml" / "raw" / "hinglish_scam.json"
ARTIFACTS_DIR = BACKEND_ROOT / "ml" / "artifacts"


def load_clean_message_corpus() -> tuple[list[str], list[int], list[str], dict]:
    seen: dict[str, tuple[int, str]] = {}
    conflicts: set[str] = set()
    uci_raw = 0
    hf_raw = 0

    # 1. Load UCI SMS Spam Collection (English)
    with zipfile.ZipFile(UCI_ZIP) as zf:
        raw_text = zf.read("SMSSpamCollection").decode("utf-8", errors="replace")
        for line in raw_text.splitlines():
            if "\t" not in line:
                continue
            uci_raw += 1
            lbl_str, msg = line.split("\t", 1)
            norm = normalize_message_for_ml(msg)
            if not norm or lbl_str not in {"ham", "spam"}:
                continue
            y_val = 1 if lbl_str == "spam" else 0
            if norm in conflicts:
                continue
            if norm in seen:
                if seen[norm][0] != y_val:
                    del seen[norm]
                    conflicts.add(norm)
            else:
                seen[norm] = (y_val, "uci_sms_en")

    # 2. Merge unique non-overlapping rows from CC-BY-4.0 Hinglish & Financial Fraud dataset
    hf_payload = json.loads(HINGLISH_JSON.read_text(encoding="utf-8"))
    hf_rows = hf_payload.get("rows", hf_payload if isinstance(hf_payload, list) else [])
    added_non_uci = 0
    for row in hf_rows:
        hf_raw += 1
        norm = normalize_message_for_ml(str(row.get("text", "")))
        lbl = row.get("label")
        if not norm or lbl not in {0, 1}:
            continue
        if norm in conflicts:
            continue
        if norm in seen:
            if seen[norm][0] != int(lbl):
                del seen[norm]
                conflicts.add(norm)
        else:
            seen[norm] = (int(lbl), "hf_bolewara_cc_by_4")
            added_non_uci += 1

    texts = list(seen.keys())
    labels = [seen[t][0] for t in texts]
    sources = [seen[t][1] for t in texts]

    stats = {
        "uci_raw_rows": uci_raw,
        "hf_raw_rows": hf_raw,
        "hf_unique_rows_added_after_dedup": added_non_uci,
        "total_deduplicated_rows": len(texts),
        "conflicting_rows_removed": len(conflicts),
        "class_distribution": {
            "benign_ham_0": int(Counter(labels)[0]),
            "spam_scam_1": int(Counter(labels)[1]),
        },
        "source_breakdown": dict(Counter(sources)),
    }
    return texts, labels, sources, stats


def build_pipeline(c_value: float) -> Pipeline:
    text_features = FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=25000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    return Pipeline(
        [
            ("features", text_features),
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
    texts, labels, sources, data_stats = load_clean_message_corpus()

    # Stratify jointly on (label, source) so the small non-UCI financial/Hinglish split is balanced across train/val/test
    strata = [f"{lbl}_{src}" for lbl, src in zip(labels, sources)]

    X_train, X_temp, y_train, y_temp, _, s_temp = train_test_split(
        texts, labels, strata, test_size=0.30, stratify=strata, random_state=RANDOM_SEED
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=s_temp, random_state=RANDOM_SEED
    )

    best_c = 1.0
    best_val_f1 = -1.0
    val_trials = []
    for c_val in (0.5, 1.0, 2.0, 4.0):
        candidate = build_pipeline(c_val)
        candidate.fit(X_train, y_train)
        val_preds = candidate.predict(X_val)
        val_f1 = float(f1_score(y_val, val_preds))
        val_trials.append({"C": c_val, "val_f1": round(val_f1, 5)})
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_c = c_val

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

    artifact_path = ARTIFACTS_DIR / "message_pipeline.joblib"
    joblib.dump(final_model, artifact_path, compress=3)
    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    metrics = {
        "model_name": "message-word-char-tfidf-logreg",
        "model_version": "1.0.0",
        "datasets": [
            {
                "name": "UCI SMS Spam Collection (ID 228)",
                "source_url": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
                "license": "Academic/Research Corpus (UCI ML Repository)",
                "label_definition": "Ordinary commercial/promotional SMS spam (1) vs ham (0) — not exclusively financial phishing.",
            },
            {
                "name": "bolewara/hinglish-scam-text-dataset (deduplicated non-UCI rows)",
                "source_url": "https://huggingface.co/datasets/bolewara/hinglish-scam-text-dataset",
                "license": "CC BY 4.0",
                "label_definition": "Hand-written Indian financial scam / Hinglish fraud & benign messages (only 87 non-UCI rows retained after strict deduplication).",
            },
        ],
        "corpus_stats": data_stats,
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
            "batch_inference_ms_per_msg": round(per_sample_ms, 5),
            "sample_false_positives": fp_examples,
            "sample_false_negatives": fn_examples,
        },
        "artifact": {
            "filename": artifact_path.name,
            "size_bytes": artifact_path.stat().st_size,
            "sha256": sha256,
        },
        "limitation_note": (
            "Trained primarily on English SMS spam (UCI) plus only 87 deduplicated non-UCI financial/Hinglish rows, "
            "and 0 verified Devanagari Hindi training samples. Ordinary commercial SMS spam is overrepresented relative to modern "
            "targeted Indian KYC/UPI phishing, and pure Devanagari text falls outside the trained vocabulary."
        ),
    }

    (ARTIFACTS_DIR / "message_metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(metrics, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
