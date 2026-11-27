from typing import Literal
from app.schemas.scan import (
    EvidenceAssessment,
    LocalizedText,
    MlClassificationStatus,
    MlSubModelResult,
    RiskLevel,
    RuleHit,
)


def calculate_calibrated_risk_score(rule_hits: list[RuleHit]) -> int:
    """
    Diminishing-returns deterministic rule aggregation (max 96).
    This is a heuristic rule score, NOT a machine-learning scam probability.
    """
    if not rule_hits:
        return 0
    sorted_hits = sorted(rule_hits, key=lambda h: h.points, reverse=True)
    weights = (1.0, 0.6, 0.38)
    total = 0.0
    for idx, hit in enumerate(sorted_hits):
        mult = weights[idx] if idx < len(weights) else 0.18
        total += hit.points * mult
    return min(96, round(total))


def classify_verdict(risk_score: int, rule_hits: list[RuleHit]) -> RiskLevel:
    high_count = sum(1 for r in rule_hits if r.severity == "high")
    if risk_score >= 58 or high_count >= 2:
        return "DANGEROUS"
    if risk_score >= 18 or len(rule_hits) >= 1:
        return "SUSPICIOUS"
    return "SAFE"


def build_verdict_summary(
    verdict: RiskLevel, rule_count: int, mark_count: int
) -> LocalizedText:
    if verdict == "DANGEROUS":
        return LocalizedText(
            en=f"High-risk scam indicators detected ({rule_count} rule signals, {mark_count} red-pen marks). Treat this message as unsafe and do not click or pay.",
            hi=f"अत्यधिक जोखिम वाले स्कैम संकेत मिले हैं ({rule_count} नियम संकेत, {mark_count} लाल निशान)। इस संदेश पर भरोसा न करें और कोई लिंक न खोलें।",
        )
    if verdict == "SUSPICIOUS":
        return LocalizedText(
            en=f"Caution advised: {rule_count} suspicious indicator(s) spotted. Verify independently through official channels before acting.",
            hi=f"सावधानी बरतें: {rule_count} संदिग्ध संकेत मिले हैं। कोई भी कदम उठाने से पहले आधिकारिक माध्यम से पुष्टि करें।",
        )
    return LocalizedText(
        en="No strong phishing URL or scam language indicators were detected by local rules. Still verify unexpected requests independently—this is not a guarantee of safety.",
        hi="स्थानीय नियमों में कोई बड़ा फ़िशिंग लिंक या स्कैम संकेत नहीं मिला। फिर भी किसी अनजान अनुरोध की अलग से पुष्टि करें—यह पूर्ण सुरक्षा की गारंटी नहीं है।",
    )


DEFAULT_RECOMMENDED_ACTIONS: list[LocalizedText] = [
    LocalizedText(
        en="Do not open suspicious links or install APK files.",
        hi="संदिग्ध लिंक न खोलें और न ही अनजान APK फ़ाइल इंस्टॉल करें।",
    ),
    LocalizedText(
        en="Never share OTP, UPI PIN, CVV, or banking passwords.",
        hi="OTP, UPI PIN, CVV या बैंकिंग पासवर्ड कभी साझा न करें।",
    ),
    LocalizedText(
        en="If money is lost, call 1930 promptly and report on cybercrime.gov.in. Report scam calls/SMS proactively on Sanchar Saathi Chakshu.",
        hi="पैसे कटने पर तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर रिपोर्ट करें। संदिग्ध कॉल/SMS की शिकायत संचार साथी चक्षु पर करें।",
    ),
]


_SEVERITY_ORDER: dict[RiskLevel, int] = {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}


def _submodel_confidence(score: float) -> Literal["high", "medium", "low"]:
    # Values close to threshold boundaries (0.45 / 0.72) have lower classification margin
    if 0.35 <= score <= 0.56 or 0.66 <= score <= 0.78:
        return "low"
    if score >= 0.82 or score <= 0.20:
        return "high"
    return "medium"


def assess_rule_ml_evidence(
    rule_verdict: RiskLevel,
    risk_score: int,
    rule_hits: list[RuleHit],
    ml_status: MlClassificationStatus,
) -> EvidenceAssessment:
    """
    Compare deterministic Rule Engine evidence against URL & Message ML sub-models.
    Preserves strong deterministic DANGEROUS verdicts while surfacing honest
    'MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED' alerts whenever signals conflict
    or ML coverage is limited/unavailable.
    """
    active_models: list[tuple[str, str, MlSubModelResult]] = []
    for key, label_en, label_hi, sub in (
        ("url", "URL ML Classifier", "URL ML क्लासिफ़ायर", ml_status.urlModel),
        ("message", "Message ML Classifier", "संदेश ML क्लासिफ़ायर", ml_status.messageModel),
    ):
        if sub is not None and sub.status == "active" and sub.prediction is not None:
            active_models.append((key, f"{label_en}|{label_hi}", sub))

    # Case 1: ML unavailable globally
    if ml_status.status == "unavailable" or (
        not active_models
        and not any(
            sub is not None and sub.status == "unsupported_script"
            for sub in (ml_status.urlModel, ml_status.messageModel)
        )
    ):
        return EvidenceAssessment(
            status="ml_unavailable",
            requiresFurtherVerification=(rule_verdict != "DANGEROUS"),
            ruleSignal=rule_verdict,
            mlSignal=None,
            mlConfidenceLevel="unavailable",
            headline=LocalizedText(
                en="Rules Active · ML Unavailable (Verify Independently)",
                hi="नियम सक्रिय · ML अनुपलब्ध (स्वतंत्र पुष्टि करें)",
            ),
            explanation=LocalizedText(
                en="Deterministic rules evaluated this input cleanly, but statistical ML models did not run. Avoid treating an unverified SAFE result as complete assurance.",
                hi="नियम-आधारित इंजन ने जाँच पूरी की, लेकिन ML मॉडल उपलब्ध नहीं थे। अधूरी जाँच के SAFE परिणाम पर आँख बंद कर भरोसा न करें।",
            ),
        )

    # Extract strongest active ML verdict & sub-model conflict
    ml_predictions = [sub.prediction for _, _, sub in active_models if sub.prediction is not None]
    ml_scores = [sub.rawScore for _, _, sub in active_models if sub.rawScore is not None]
    strongest_ml: RiskLevel | None = (
        max(ml_predictions, key=lambda p: _SEVERITY_ORDER[p]) if ml_predictions else None
    )

    submodel_conflict = len(set(ml_predictions)) > 1 and any(
        abs(_SEVERITY_ORDER[a] - _SEVERITY_ORDER[b]) >= 2
        for a in ml_predictions
        for b in ml_predictions
    )

    if not ml_scores:
        confidence: Literal["high", "medium", "low", "unavailable"] = "unavailable"
    elif submodel_conflict:
        confidence = "low"
    else:
        max_score = max(ml_scores)
        confidence = _submodel_confidence(max_score)

    # Collect per-signal disagreement notes explicitly
    disagreeing_notes: list[LocalizedText] = []
    for _, labels, sub in active_models:
        label_en, label_hi = labels.split("|", 1)
        if sub.prediction != rule_verdict:
            score_str = f"{sub.rawScore:.2f}" if sub.rawScore is not None else "n/a"
            disagreeing_notes.append(
                LocalizedText(
                    en=f"Rule Engine verdict is {rule_verdict} ({risk_score}/100, {len(rule_hits)} rule(s)), while {label_en} predicted {sub.prediction} (raw score {score_str}).",
                    hi=f"नियम इंजन का निर्णय {rule_verdict} ({risk_score}/100, {len(rule_hits)} नियम) है, जबकि {label_hi} ने {sub.prediction} (स्कोर {score_str}) संकेत दिया।",
                )
            )

    # Check if Devanagari text made Message ML unsupported cleanly
    msg_sub = ml_status.messageModel
    url_sub = ml_status.urlModel
    has_unsupported_devanagari = msg_sub is not None and msg_sub.status == "unsupported_script"

    # Case 2: Strong disagreement between rule engine and active ML predictions
    has_rule_ml_disagreement = bool(disagreeing_notes) or submodel_conflict
    if has_rule_ml_disagreement:
        if rule_verdict == "DANGEROUS":
            return EvidenceAssessment(
                status="mixed_evidence",
                requiresFurtherVerification=True,
                ruleSignal=rule_verdict,
                mlSignal=strongest_ml,
                mlConfidenceLevel=confidence,
                headline=LocalizedText(
                    en="MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED (High-Risk Rules Preserved)",
                    hi="मिश्रित संकेत — आगे की पुष्टि आवश्यक है (उच्च-जोखिम नियम सुरक्षित)",
                ),
                explanation=LocalizedText(
                    en=(
                        "Deterministic phishing/scam rules triggered strong DANGEROUS indicators, so the DANGEROUS verdict is preserved even though statistical ML scored lower on training-corpus similarity."
                    ),
                    hi=(
                        "नियम इंजन को स्पष्ट और गंभीर स्कैम संकेत मिले हैं, इसलिए DANGEROUS निर्णय बरकरार रखा गया है, भले ही सांख्यिकीय ML मॉडल का स्कोर कम रहा हो।"
                    ),
                ),
                disagreeingSignals=disagreeing_notes,
            )

        if rule_verdict == "SAFE" and strongest_ml in ("SUSPICIOUS", "DANGEROUS"):
            return EvidenceAssessment(
                status="mixed_evidence",
                requiresFurtherVerification=True,
                ruleSignal=rule_verdict,
                mlSignal=strongest_ml,
                mlConfidenceLevel=confidence,
                headline=LocalizedText(
                    en="MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED",
                    hi="मिश्रित संकेत — आगे की पुष्टि आवश्यक है",
                ),
                explanation=LocalizedText(
                    en=(
                        "Deterministic rules found no triggered scam patterns, but ML detected statistical similarity to scam/spam text or links. "
                        "Do not treat mixed evidence as a verified SAFE guarantee—verify the sender or domain independently."
                    ),
                    hi=(
                        "नियम इंजन को ज्ञात स्कैम नियम नहीं मिले, लेकिन ML मॉडल ने संदेश/लिंक में संदिग्ध समानता पकड़ी है। "
                        "मिश्रित संकेतों को सुरक्षित (SAFE) न मानें—स्रोत और डोमेन की अलग से पुष्टि अवश्य करें।"
                    ),
                ),
                disagreeingSignals=disagreeing_notes,
            )

        return EvidenceAssessment(
            status="mixed_evidence",
            requiresFurtherVerification=True,
            ruleSignal=rule_verdict,
            mlSignal=strongest_ml,
            mlConfidenceLevel=confidence,
            headline=LocalizedText(
                en="MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED",
                hi="मिश्रित संकेत — आगे की पुष्टि आवश्यक है",
            ),
            explanation=LocalizedText(
                en="Rule signals and ML classifiers point to different severity levels. Inspect each section separately and verify through official channels.",
                hi="नियम-आधारित संकेत और ML क्लासिफ़ायर अलग-अलग स्तर दिखा रहे हैं। दोनों खंड ध्यान से देखें और आधिकारिक स्रोत से पुष्टि करें।",
            ),
            disagreeingSignals=disagreeing_notes,
        )

    # Case 3: Devanagari unsupported script with no active disagreeing URL ML
    if has_unsupported_devanagari and (url_sub is None or url_sub.status != "active"):
        return EvidenceAssessment(
            status="unsupported_script",
            requiresFurtherVerification=(rule_verdict != "DANGEROUS"),
            ruleSignal=rule_verdict,
            mlSignal=None,
            mlConfidenceLevel="unavailable",
            headline=LocalizedText(
                en="Hindi Rules Active · Devanagari ML Unsupported",
                hi="हिंदी नियम सक्रिय · देवनागरी ML असमर्थित",
            ),
            explanation=LocalizedText(
                en="No trained Devanagari corpus exists for the statistical ML classifier, so ML was intentionally omitted while Hindi/Hinglish rules evaluated the text.",
                hi="देवनागरी हिंदी के लिए प्रशिक्षित ML डेटासेट उपलब्ध न होने से ML स्कोर नहीं जोड़ा गया; निर्णय हिंदी नियम इंजन पर आधारित है।",
            ),
        )

    # Case 4: Partial ML (e.g. URL active while Devanagari text skipped, or one sub-model unavailable)
    has_unavailable_sub = any(
        sub is not None and sub.status == "unavailable" for sub in (url_sub, msg_sub)
    )
    if has_unsupported_devanagari or ml_status.status == "partial":
        return EvidenceAssessment(
            status="partial_ml",
            requiresFurtherVerification=(
                confidence == "low" or rule_verdict != "SAFE" or has_unavailable_sub
            ),
            ruleSignal=rule_verdict,
            mlSignal=strongest_ml,
            mlConfidenceLevel=confidence,
            headline=LocalizedText(
                en="Rules Aligned With Partial ML Signal",
                hi="नियम और आंशिक ML संकेत सहमत",
            ),
            explanation=LocalizedText(
                en="Active rules and available ML sub-model agree cleanly, while unsupported/unavailable components were transparently skipped.",
                hi="नियम इंजन और उपलब्ध ML सब-मॉडल सहमत हैं; असमर्थित भाग को पारदर्शी रूप से छोड़ दिया गया है।",
            ),
        )

    # Case 5: Aligned (with explicit note if ML confidence is borderline low)
    if confidence == "low":
        return EvidenceAssessment(
            status="aligned",
            requiresFurtherVerification=True,
            ruleSignal=rule_verdict,
            mlSignal=strongest_ml,
            mlConfidenceLevel="low",
            headline=LocalizedText(
                en="Signals Aligned (Borderline ML Confidence — Verify Sender)",
                hi="संकेत सहमत (सीमांत ML विश्वास — स्रोत जाँचें)",
            ),
            explanation=LocalizedText(
                en="Rules and ML align on verdict, though ML probability lies near a threshold boundary. Always verify unexpected requests directly.",
                hi="नियम और ML एक ही दिशा दिखाते हैं, लेकिन ML स्कोर सीमा के करीब है। अनजान संदेश की हमेशा अलग से पुष्टि करें।",
            ),
        )

    return EvidenceAssessment(
        status="aligned",
        requiresFurtherVerification=(rule_verdict != "SAFE"),
        ruleSignal=rule_verdict,
        mlSignal=strongest_ml,
        mlConfidenceLevel=confidence,
        headline=LocalizedText(
            en="Rule Engine & ML Classifiers Aligned",
            hi="नियम इंजन और ML क्लासिफ़ायर सहमत",
        ),
        explanation=LocalizedText(
            en="Deterministic rules and active statistical ML models point in the same direction.",
            hi="नियम-आधारित जाँच और सक्रिय ML मॉडल एक ही निष्कर्ष की पुष्टि करते हैं।",
        ),
    )
