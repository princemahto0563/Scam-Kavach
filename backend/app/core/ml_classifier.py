import hashlib
import json
import time
from pathlib import Path
from typing import Any
import joblib
import numpy as np
from app.core.ml_features import devanagari_script_ratio, normalize_message_for_ml
from app.schemas.scan import (
    LocalizedText,
    MlClassificationStatus,
    MlSubModelResult,
    RiskLevel,
)


def _score_to_band(score: float) -> RiskLevel:
    if score >= 0.72:
        return "DANGEROUS"
    if score >= 0.45:
        return "SUSPICIOUS"
    return "SAFE"


def _extract_union_feature_names(features: Any) -> list[str]:
    """Resolve feature names across FeatureUnion branches without relying on pass-through wrappers."""
    if not hasattr(features, "transformer_list"):
        return [str(name) for name in features.get_feature_names_out()]

    names: list[str] = []
    for branch_name, trans in features.transformer_list:
        if trans == "drop":
            continue
        short_branch = str(branch_name).replace("_tfidf", "").replace("_stats", "")
        if hasattr(trans, "named_steps"):
            if "tfidf" in trans.named_steps:
                sub = trans.named_steps["tfidf"].get_feature_names_out()
            elif "extract" in trans.named_steps and hasattr(
                trans.named_steps["extract"], "get_feature_names_out"
            ):
                sub = trans.named_steps["extract"].get_feature_names_out()
            else:
                sub = trans.get_feature_names_out()
        else:
            sub = trans.get_feature_names_out()
        names.extend(f"{short_branch}:{item}" for item in sub)
    return names


def _top_linear_indicators(pipeline: Any, sample_text: str, limit: int = 4) -> list[str]:
    """Extract top positive contributing feature names from TF-IDF + LogisticRegression."""
    try:
        features = pipeline.named_steps["features"]
        clf = pipeline.named_steps["clf"]
        vec = features.transform([sample_text])
        coef = clf.coef_[0]
        feature_names = _extract_union_feature_names(features)
        if len(feature_names) != len(coef):
            return []
        # Compute elementwise log-odds contribution x_i * w_i
        row = vec.toarray()[0] if hasattr(vec, "toarray") else np.asarray(vec)[0]
        contributions = row * coef
        pos_indices = [int(i) for i in np.argsort(contributions)[::-1] if contributions[i] > 0.02]
        return [feature_names[idx] for idx in pos_indices[:limit]]
    except Exception:
        return []


class MlEngine:
    """
    Loads SHA-256 verified scikit-learn pipelines from backend/ml/artifacts/.
    Fails safely to 'unavailable' if artifacts are missing, tampered, or corrupted.
    """

    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir
        self.url_model: Any = None
        self.message_model: Any = None
        self.url_meta: dict[str, Any] = {}
        self.message_meta: dict[str, Any] = {}
        self.url_error: str | None = None
        self.message_error: str | None = None
        self._load_all()

    def _verify_and_load(self, model_file: str, metrics_file: str) -> tuple[Any, dict[str, Any], str | None]:
        model_path = self.artifacts_dir / model_file
        metrics_path = self.artifacts_dir / metrics_file
        if not model_path.exists() or not metrics_path.exists():
            return None, {}, "Artifact or metadata file missing"

        try:
            meta = json.loads(metrics_path.read_text(encoding="utf-8"))
            expected_sha = str(meta.get("artifact", {}).get("sha256", "")).strip().lower()
            if len(expected_sha) != 64:
                return None, {}, "Invalid artifact checksum metadata"
            actual_sha = hashlib.sha256(model_path.read_bytes()).hexdigest().lower()
            if actual_sha != expected_sha:
                return None, {}, "Artifact SHA-256 mismatch (refusing untrusted/corrupted file)"
            model = joblib.load(model_path)
            return model, meta, None
        except Exception as exc:
            return None, {}, f"Failed to load artifact safely: {type(exc).__name__}"

    def _load_all(self) -> None:
        self.url_model, self.url_meta, self.url_error = self._verify_and_load(
            "url_pipeline.joblib", "url_metrics.json"
        )
        self.message_model, self.message_meta, self.message_error = self._verify_and_load(
            "message_pipeline.joblib", "message_metrics.json"
        )

    @property
    def health_status(self) -> str:
        if self.url_model is not None and self.message_model is not None:
            return "active"
        if self.url_model is not None or self.message_model is not None:
            return "partial"
        return "unavailable"

    def predict(
        self,
        text: str,
        input_type: str,
        urls: list[str],
    ) -> MlClassificationStatus:
        t0 = time.perf_counter()

        url_result = self._predict_urls(urls)
        msg_result = self._predict_message(text, input_type)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if self.url_model is None and self.message_model is None:
            return MlClassificationStatus(
                status="unavailable",
                modelVersion="unavailable",
                urlModel=url_result,
                messageModel=msg_result,
                inferenceLatencyMs=latency_ms,
                label=LocalizedText(
                    en="ML Models Unavailable (Rule Engine Active)",
                    hi="ML मॉडल अनुपलब्ध (नियम-आधारित इंजन सक्रिय)",
                ),
                note=LocalizedText(
                    en="Trained ML artifacts could not be verified or loaded. Deterministic rules remain fully active.",
                    hi="ML मॉडल फ़ाइलें उपलब्ध या सत्यापित नहीं हैं। नियम-आधारित जाँच पूरी तरह सक्रिय है।",
                ),
                plannedEndpoint="POST /api/v1/analyze",
            )

        overall_status = "active" if (self.url_model is not None and self.message_model is not None) else "partial"
        version = self.url_meta.get("model_version") or self.message_meta.get("model_version") or "1.0.0"

        return MlClassificationStatus(
            status=overall_status,  # type: ignore[arg-type]
            modelVersion=str(version),
            urlModel=url_result,
            messageModel=msg_result,
            inferenceLatencyMs=latency_ms,
            label=LocalizedText(
                en="Independent ML Signal Active (Does Not Replace Rules)",
                hi="स्वतंत्र ML संकेत सक्रिय (नियम निर्णय से अलग)",
            ),
            note=LocalizedText(
                en=(
                    "ML outputs reflect statistical similarity to public benchmark datasets (PhiUSIIL / UCI SMS), "
                    "not calibrated real-world certainty. Deterministic rules remain authoritative."
                ),
                hi=(
                    "ML परिणाम सार्वजनिक डेटासेट पर आधारित सांख्यिकीय समानता दिखाते हैं, वास्तविक दुनिया की निश्चितता नहीं। "
                    "अंतिम निर्णय में नियम-आधारित जाँच प्रमुख रहती है।"
                ),
            ),
            plannedEndpoint="POST /api/v1/analyze",
        )

    def _predict_urls(self, urls: list[str]) -> MlSubModelResult:
        model_name = str(self.url_meta.get("model_name", "url-tfidf-lexical-logreg"))
        model_ver = str(self.url_meta.get("model_version", "1.0.0"))

        if not urls:
            return MlSubModelResult(
                modelName=model_name,
                modelVersion=model_ver,
                status="not_applicable",
                note=LocalizedText(
                    en="No URL present in input; URL classifier skipped.",
                    hi="इनपुट में कोई लिंक नहीं मिला; URL मॉडल लागू नहीं।",
                ),
            )

        if self.url_model is None:
            return MlSubModelResult(
                modelName=model_name,
                modelVersion=model_ver,
                status="unavailable",
                note=LocalizedText(
                    en="URL ML model artifact is unavailable.",
                    hi="URL ML मॉडल फ़ाइल उपलब्ध नहीं है।",
                ),
            )

        probs = self.url_model.predict_proba(urls)[:, 1]
        best_idx = int(np.argmax(probs))
        best_prob = float(probs[best_idx])
        best_url = urls[best_idx]

        return MlSubModelResult(
            modelName=model_name,
            modelVersion=model_ver,
            status="active",
            prediction=_score_to_band(best_prob),
            rawScore=round(best_prob, 4),
            topIndicators=_top_linear_indicators(self.url_model, best_url, limit=4),
            note=LocalizedText(
                en="Evaluated purely on lexical URL features (no webpage fetched). Dataset benchmark score only.",
                hi="केवल लिंक की बनावट के आधार पर आकलन (वेबसाइट नहीं खोली गई)। केवल डेटासेट बेंचमार्क स्कोर।",
            ),
        )

    def _predict_message(self, text: str, input_type: str) -> MlSubModelResult:
        model_name = str(self.message_meta.get("model_name", "message-word-char-tfidf-logreg"))
        model_ver = str(self.message_meta.get("model_version", "1.0.0"))

        if input_type == "url":
            return MlSubModelResult(
                modelName=model_name,
                modelVersion=model_ver,
                status="not_applicable",
                note=LocalizedText(
                    en="URL-only input; message classifier skipped.",
                    hi="केवल लिंक इनपुट; संदेश मॉडल लागू नहीं।",
                ),
            )

        if self.message_model is None:
            return MlSubModelResult(
                modelName=model_name,
                modelVersion=model_ver,
                status="unavailable",
                note=LocalizedText(
                    en="Message ML model artifact is unavailable.",
                    hi="संदेश ML मॉडल फ़ाइल उपलब्ध नहीं है।",
                ),
            )

        if devanagari_script_ratio(text) >= 0.25:
            return MlSubModelResult(
                modelName=model_name,
                modelVersion=model_ver,
                status="unsupported_script",
                note=LocalizedText(
                    en=(
                        "Predominantly Devanagari Hindi text: no verified labelled Devanagari corpus was available "
                        "for training, so ML prediction is omitted in favor of deterministic Hindi rules."
                    ),
                    hi=(
                        "मुख्यतः देवनागरी हिंदी संदेश: प्रशिक्षण के लिए सत्यापित देवनागरी डेटासेट उपलब्ध न होने के कारण "
                        "ML स्कोर नहीं दिखाया गया है; हिंदी नियम इंजन सक्रिय है।"
                    ),
                ),
            )

        clean_text = normalize_message_for_ml(text)
        prob = float(self.message_model.predict_proba([clean_text])[0, 1])

        return MlSubModelResult(
            modelName=model_name,
            modelVersion=model_ver,
            status="active",
            prediction=_score_to_band(prob),
            rawScore=round(prob, 4),
            topIndicators=_top_linear_indicators(self.message_model, clean_text, limit=4),
            note=LocalizedText(
                en=(
                    "Trained mainly on English SMS spam (UCI) plus 87 Hinglish/financial rows; ordinary spam differs "
                    "from targeted phishing and benign banking texts may score higher without rule context."
                ),
                hi=(
                    "मुख्यतः अंग्रेज़ी SMS स्पैम (UCI) और 87 हिंग्लिश प्रविष्टियों पर प्रशिक्षित; सामान्य बैंकिंग संदेशों में "
                    "केवल ML स्कोर उच्च आ सकता है, इसलिए नियम-आधारित जाँच निर्णायक है।"
                ),
            ),
        )
