from datetime import datetime, timezone
import uuid
from app.core.message_analyzer import (
    RawAnnotationSpan,
    analyze_message_phrases,
    build_utf16_offset_map,
    infer_scam_category,
)
from app.core.ml_classifier import MlEngine
from app.core.risk_scorer import (
    DEFAULT_RECOMMENDED_ACTIONS,
    assess_rule_ml_evidence,
    build_verdict_summary,
    calculate_calibrated_risk_score,
    classify_verdict,
)
from app.core.risk_severity import compute_risk_severity
from app.core.url_analyzer import (
    analyze_single_url,
    detect_input_type,
    extract_candidate_urls,
)
from app.schemas.scan import (
    LocalizedText,
    MlClassificationStatus,
    RedPenMatch,
    RuleHit,
    ScanRequest,
    ScanResult,
    UrlAnatomy,
)


def run_analysis_pipeline(request: ScanRequest, ml_engine: MlEngine | None = None) -> ScanResult:
    text = request.input
    input_type = detect_input_type(text)
    candidate_urls = extract_candidate_urls(text)

    url_anatomy_list: list[UrlAnatomy] = []
    all_rules: list[RuleHit] = []
    raw_spans: list[RawAnnotationSpan] = []

    seen_urls: set[str] = set()
    seen_url_positions: set[int] = set()

    # 1. Pure lexical & structural URL analysis (zero-fetch)
    for raw_url in candidate_urls:
        anatomy, url_rules, url_draft = analyze_single_url(raw_url)
        if raw_url not in seen_urls:
            seen_urls.add(raw_url)
            url_anatomy_list.append(anatomy)
            for rule in url_rules:
                if not any(existing.id == rule.id for existing in all_rules):
                    all_rules.append(rule)

        if url_draft is not None:
            search_from = 0
            while search_from < len(text):
                idx = text.find(raw_url, search_from)
                if idx == -1:
                    break
                if idx not in seen_url_positions:
                    seen_url_positions.add(idx)
                    raw_spans.append(
                        RawAnnotationSpan(
                            id=f"url-{raw_url}-{idx}",
                            phrase=raw_url,
                            py_start=idx,
                            py_end=idx + len(raw_url),
                            category=url_draft.category,
                            category_label=url_draft.category_label,
                            why_suspicious=url_draft.why_suspicious,
                            potential_impact=url_draft.potential_impact,
                            recommended_action=url_draft.recommended_action,
                            severity=url_draft.severity,
                        )
                    )
                search_from = idx + len(raw_url)

    # 2. English, Hinglish, and Devanagari message phrase analysis
    msg_rules, msg_spans = analyze_message_phrases(text)
    for rule in msg_rules:
        if not any(existing.id == rule.id for existing in all_rules):
            all_rules.append(rule)
    raw_spans.extend(msg_spans)

    # 3. Deterministic non-overlapping span resolution & Python -> JS UTF-16 offset mapping
    raw_spans.sort(
        key=lambda s: (
            s.py_start,
            0 if s.severity == "high" else 1,
            -(s.py_end - s.py_start),
        )
    )
    utf16_map = build_utf16_offset_map(text)

    annotations: list[RedPenMatch] = []
    cursor = 0
    for span in raw_spans:
        if span.py_start < 0 or span.py_start < cursor:
            continue
        annotations.append(
            RedPenMatch(
                id=span.id,
                indexNumber=len(annotations) + 1,
                phrase=span.phrase,
                startIndex=utf16_map[span.py_start],
                endIndex=utf16_map[span.py_end],
                category=span.category,
                categoryLabel=span.category_label,
                whySuspicious=span.why_suspicious,
                potentialImpact=span.potential_impact,
                recommendedAction=span.recommended_action,
                severity=span.severity,  # type: ignore[arg-type]
            )
        )
        cursor = span.py_end

    # 4. Calibrated heuristic scoring (never claims scam probability)
    risk_score = calculate_calibrated_risk_score(all_rules)
    verdict = classify_verdict(risk_score, all_rules)

    has_risky_url = any(len(u.notes) > 0 for u in url_anatomy_list)
    if verdict == "SAFE":
        scam_cat_key = "safe_general"
        scam_cat_label = LocalizedText(
            en="No Strong Risk Indicators",
            hi="कोई बड़ा जोखिम संकेत नहीं",
        )
    else:
        scam_cat_key, scam_cat_label = infer_scam_category(text, has_risky_url)

    supporting_signals = (
        [r.name for r in all_rules[:5]]
        if all_rules
        else [
            LocalizedText(
                en="No known urgency, OTP/PIN, or look-alike domain patterns detected",
                hi="कोई ज्ञात जल्दबाजी, OTP/PIN मांग या नकली डोमेन पैटर्न नहीं मिला",
            )
        ]
    )

    if ml_engine is not None:
        ml_status = ml_engine.predict(
            text=text,
            input_type=input_type,
            urls=[u.rawUrl for u in url_anatomy_list],
        )
    else:
        ml_status = MlClassificationStatus(
            status="unavailable",
            label=LocalizedText(
                en="ML Engine Not Attached",
                hi="ML इंजन जुड़ा नहीं है",
            ),
            note=LocalizedText(
                en="Deterministic heuristic engine active without ML engine instance.",
                hi="नियम-आधारित जाँच इंजन सक्रिय है।",
            ),
            plannedEndpoint="POST /api/v1/analyze",
        )

    evidence_assessment = assess_rule_ml_evidence(
        rule_verdict=verdict,
        risk_score=risk_score,
        rule_hits=all_rules,
        ml_status=ml_status,
    )

    severity_assessment = compute_risk_severity(
        verdict=verdict,
        risk_score=risk_score,
        scam_category_key=scam_cat_key,
        rule_hits=all_rules,
        ml_status=ml_status,
        evidence_assessment=evidence_assessment,
        is_local_fallback=False,
    )

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return ScanResult(
        id=f"scan-{uuid.uuid4().hex[:10]}",
        timestamp=now_iso,
        input=text,
        inputType=input_type,  # type: ignore[arg-type]
        sampleLabel=request.sampleId,
        scamCategoryKey=scam_cat_key,
        scamCategory=scam_cat_label,
        verdict=verdict,
        severity=severity_assessment,
        riskScore=risk_score,
        scoreType="heuristic_rule_score",
        summary=build_verdict_summary(verdict, len(all_rules), len(annotations)),
        annotations=annotations,
        urlAnatomyList=url_anatomy_list,
        ruleHits=all_rules,
        supportingSignals=supporting_signals,
        recommendedActions=DEFAULT_RECOMMENDED_ACTIONS,
        mlStatus=ml_status,
        evidenceAssessment=evidence_assessment,
        isDemoRecord=False,
    )
