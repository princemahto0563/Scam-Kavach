from __future__ import annotations

from app.schemas.scan import (
    EvidenceAssessment,
    LocalizedText,
    MlClassificationStatus,
    RiskLevel,
    RuleHit,
    SeverityAssessment,
    SeverityLevel,
)

# High-risk rule IDs whose presence reflects immediate credential theft, payment/UPI trap,
# fake KYC coercion, malware delivery, or confirmed domain impersonation/spoofing.
# Even when overall weighted rule score appears moderate (e.g. single rule 28-49), these
# patterns must never be understated as MEDIUM.
HIGH_SEVERITY_OVERRIDE_RULE_IDS: frozenset[str] = frozenset(
    {
        "upi-pin-collect-trap",
        "otp-credential-ask",
        "fee-advance-trap",
        "qr-prize-trap",
        "digital-arrest-coercion",
        "url-apk-download",
        "url-brand-impersonation",
        "url-typosquatting",
        "url-punycode",
        "url-ip-host",
        "url-internal-ssrf-target",
    }
)

SCORE_CAVEAT = LocalizedText(
    en="Heuristic score reflects weighted rule triggers (0–96), not fraud probability or a safety guarantee.",
    hi="यह नियम-आधारित अनुमानित स्कोर (0–96) है, धोखाधड़ी की संभावना प्रतिशत या सुरक्षा की गारंटी नहीं।",
)

SEVERITY_COPY: dict[SeverityLevel, dict[str, LocalizedText]] = {
    "HIGH": {
        "label": LocalizedText(en="HIGH SEVERITY", hi="उच्च जोखिम (HIGH)"),
        "explanation": LocalizedText(
            en="Strong scam indicators such as fake KYC, credential/OTP theft, UPI/fee payment traps, malware links, or domain spoofing were detected.",
            hi="नकली KYC, OTP/पिन चोरी, UPI/अग्रिम शुल्क जाल, संदिग्ध APK या नकली डोमेन जैसे गंभीर स्कैम संकेत मिले हैं।",
        ),
        "guidance": LocalizedText(
            en="Do not tap links, install files, or enter OTP, UPI PIN, or passwords. Verify only via official apps or call 1930 if money or credentials were exposed.",
            hi="किसी लिंक पर क्लिक न करें, फ़ाइल इंस्टॉल न करें और OTP, UPI PIN या पासवर्ड न डालें। केवल आधिकारिक ऐप से पुष्टि करें; नुकसान होने पर 1930 पर कॉल करें।",
        ),
    },
    "MEDIUM": {
        "label": LocalizedText(en="MEDIUM SEVERITY", hi="मध्यम जोखिम (MEDIUM)"),
        "explanation": LocalizedText(
            en="Suspicious cues or unverified patterns require independent confirmation before you trust this sender or URL.",
            hi="संदिग्ध संकेत या अपुष्ट पैटर्न मिले हैं—आगे बढ़ने से पहले प्रेषक और वेबसाइट की स्वतंत्र पुष्टि आवश्यक है।",
        ),
        "guidance": LocalizedText(
            en="Pause and verify independently using an official website typed manually or your bank's printed helpline number before responding or paying.",
            hi="रुकें और प्रतिक्रिया या भुगतान करने से पहले आधिकारिक वेबसाइट खुद टाइप करके या बैंक के आधिकारिक हेल्पलाइन नंबर से पुष्टि करें।",
        ),
    },
    "LOW": {
        "label": LocalizedText(en="LOW SEVERITY", hi="कम जोखिम संकेत (LOW)"),
        "explanation": LocalizedText(
            en="No known scam rule triggers were matched in this verified check, though scammers constantly invent unseen phrasing.",
            hi="इस सत्यापित जाँच में कोई ज्ञात स्कैम नियम नहीं मिला, फिर भी नए या अज्ञात तरीकों से सतर्क रहना आवश्यक है।",
        ),
        "guidance": LocalizedText(
            en="Low risk is not zero risk: double-check the exact sender address, domain spelling, and never share OTP, PIN, or passwords.",
            hi="कम संकेत का अर्थ पूर्ण सुरक्षा नहीं है: प्रेषक और डोमेन की वर्तनी ध्यान से जाँचें और OTP, PIN या पासवर्ड कभी साझा न करें।",
        ),
    },
    "UNKNOWN": {
        "label": LocalizedText(en="UNKNOWN SEVERITY", hi="अज्ञात जोखिम (UNKNOWN)"),
        "explanation": LocalizedText(
            en="Verification is incomplete (unsupported script, mixed rule/ML signals, or unavailable live ML verification). Cannot confirm as LOW risk.",
            hi="जाँच अधूरी है (असमर्थित लिपि, नियम व ML में मिश्रित संकेत, या लाइव ML अनुपलब्ध)। इसे कम जोखिम (LOW) नहीं माना जा सकता।",
        ),
        "guidance": LocalizedText(
            en="Treat unverified messages cautiously: confirm directly via the organization's known official app, website, or customer care before taking any action.",
            hi="असत्यापित संदेश को सुरक्षित न मानें: कोई भी कदम उठाने से पहले आधिकारिक ऐप, वेबसाइट या कस्टमर केयर से सीधी पुष्टि करें।",
        ),
    },
    "UNAVAILABLE": {
        "label": LocalizedText(en="SEVERITY UNAVAILABLE", hi="जोखिम स्तर अनुपलब्ध (UNAVAILABLE)"),
        "explanation": LocalizedText(
            en="Scan evaluation failed, timed out, or lacked readable input. No risk classification could be completed.",
            hi="स्कैन विश्लेषण पूरा नहीं हो सका या पढ़ने योग्य सामग्री नहीं मिली। सुरक्षित मानकर आगे न बढ़ें।",
        ),
        "guidance": LocalizedText(
            en="Retry verification once backend connectivity or clear readable text is restored. Never assume an unchecked link or message is safe.",
            hi="कनेक्शन या स्पष्ट पाठ उपलब्ध होने पर पुनः जाँच करें। अनदेखे लिंक या संदेश को कभी सुरक्षित न मानें।",
        ),
    },
}


def compute_risk_severity(
    *,
    verdict: RiskLevel,
    risk_score: int,
    scam_category_key: str,
    rule_hits: list[RuleHit],
    ml_status: MlClassificationStatus | None = None,
    evidence_assessment: EvidenceAssessment | None = None,
    is_local_fallback: bool = False,
    analysis_error: bool = False,
) -> SeverityAssessment:
    """
    Centralized deterministic severity mapper used across all SCAM KAVACH pipelines.

    Calibration rationale grounded in existing heuristic weights (max score 96):
    - Existing verdicts: DANGEROUS (score >= 58 or >= 2 high rules), SUSPICIOUS (score >= 18 or >= 1 rule), SAFE (0 rules).
    - Calibrated severity mapping:
      1. If `analysis_error` -> UNAVAILABLE (never falls back to LOW).
      2. If `verdict == "DANGEROUS"` or `risk_score >= 50` -> HIGH.
      3. High-risk rule overrides -> HIGH even when score is moderate (e.g., 28-49):
         - Direct credential theft (`otp-credential-ask`), UPI/fee/QR traps (`upi-pin-collect-trap`,
           `fee-advance-trap`, `qr-prize-trap`), digital-arrest coercion (`digital-arrest-coercion`),
           malware APK sideload (`url-apk-download`), confirmed brand impersonation / typosquatting /
           Punycode / raw IP / SSRF (`url-brand-impersonation`, `url-typosquatting`, `url-punycode`,
           `url-ip-host`, `url-internal-ssrf-target`), or `fake_kyc` paired with urgent/credential cues.
      4. Remaining `SUSPICIOUS` triggers (score 18..49 without high-risk overrides, unless unverified offline placeholder) -> MEDIUM.
      5. `SAFE` / zero-rule checks with incomplete/conflicting verification (`local_fallback` `unverified_offline`,
         `ml_unavailable`, `unsupported_script` on zero-rule input, or `mixed_evidence`) -> UNKNOWN (never LOW).
      6. Verified zero-rule `SAFE` with clean/compatible active inspection -> LOW.
    """
    if analysis_error:
        return _build_assessment(
            level="UNAVAILABLE",
            reason=LocalizedText(
                en="Analysis did not complete safely due to an error or unreadable input.",
                hi="त्रुटि या अस्पष्ट इनपुट के कारण जाँच सुरक्षित रूप से पूरी नहीं हो सकी।",
            ),
            override_triggered=False,
        )

    hit_ids = {hit.id for hit in rule_hits}
    is_unverified_offline_placeholder = (
        is_local_fallback and scam_category_key == "unverified_offline" and not rule_hits
    )

    if is_unverified_offline_placeholder:
        return _build_assessment(
            level="UNKNOWN",
            reason=LocalizedText(
                en="Backend unreachable: browser fallback rules found no triggers, but live ML and backend checks could not run.",
                hi="बैकएंड अनुपलब्ध है: ब्राउज़र नियमों में कोई संकेत नहीं मिला, लेकिन लाइव ML जाँच पूरी नहीं हो सकी।",
            ),
            override_triggered=False,
        )

    matched_override_ids = sorted(hit_ids & HIGH_SEVERITY_OVERRIDE_RULE_IDS)
    fake_kyc_high_combo = scam_category_key == "fake_kyc" and (
        bool(hit_ids & {"urgent-block-window", "url-credential-path"})
    )

    if verdict == "DANGEROUS":
        return _build_assessment(
            level="HIGH",
            reason=LocalizedText(
                en=f"Mapped to HIGH because overall verdict is DANGEROUS (heuristic score {risk_score}/96).",
                hi=f"समग्र निर्णय DANGEROUS (नियम स्कोर {risk_score}/96) होने के कारण इसे उच्च जोखिम (HIGH) श्रेणी में रखा गया है।",
            ),
            override_triggered=bool(risk_score < 58 and (matched_override_ids or len(rule_hits) >= 2)),
            override_rule_ids=matched_override_ids,
        )

    if matched_override_ids or fake_kyc_high_combo:
        override_labels = ", ".join(matched_override_ids) if matched_override_ids else scam_category_key
        return _build_assessment(
            level="HIGH",
            reason=LocalizedText(
                en=(
                    f"High-risk rule override applied ({override_labels}): credential, payment, KYC, malware, "
                    f"or impersonation indicators elevate severity to HIGH despite moderate rule score ({risk_score}/96)."
                ),
                hi=(
                    f"उच्च-जोखिम नियम ओवरराइड लागू ({override_labels}): मध्यम स्कोर ({risk_score}/96) होने के बावजूद "
                    "OTP/भुगतान/KYC/इंपर्सनेशन संकेतों के कारण स्तर उच्च (HIGH) रखा गया है।"
                ),
            ),
            override_triggered=True,
            override_rule_ids=matched_override_ids,
        )

    if risk_score >= 50:
        return _build_assessment(
            level="HIGH",
            reason=LocalizedText(
                en=f"Mapped to HIGH by calibrated score threshold ({risk_score}/96 >= 50).",
                hi=f"नियम स्कोर {risk_score}/96 (>= 50) होने के कारण उच्च जोखिम (HIGH) निर्धारित किया गया।",
            ),
            override_triggered=False,
        )

    if verdict == "SUSPICIOUS" or rule_hits or risk_score >= 18:
        return _build_assessment(
            level="MEDIUM",
            reason=LocalizedText(
                en=f"Mapped to MEDIUM with suspicious rule indicators (heuristic score {risk_score}/96).",
                hi=f"संदिग्ध संकेतों और स्कोर ({risk_score}/96) के आधार पर मध्यम जोखिम (MEDIUM) निर्धारित किया गया।",
            ),
            override_triggered=False,
        )

    # Zero rules & verdict == SAFE: verify completeness/agreement before emitting LOW.
    msg_sub = ml_status.messageModel if ml_status else None
    url_sub = ml_status.urlModel if ml_status else None

    if is_local_fallback or (ml_status is not None and ml_status.status in {"unavailable", "pending_backend", "pending_training"}):
        return _build_assessment(
            level="UNKNOWN",
            reason=LocalizedText(
                en="Live ML verification is unavailable; zero rule hits alone do not guarantee LOW severity.",
                hi="लाइव ML सत्यापन अनुपलब्ध है; केवल नियम न मिलने पर इसे सुरक्षित (LOW) नहीं माना जा सकता।",
            ),
            override_triggered=False,
        )

    if (
        (evidence_assessment is not None and evidence_assessment.status == "unsupported_script")
        or (msg_sub is not None and msg_sub.status == "unsupported_script")
    ):
        return _build_assessment(
            level="UNKNOWN",
            reason=LocalizedText(
                en="Devanagari script is unsupported by the English/Hinglish ML model and zero regex rules fired; remains UNKNOWN.",
                hi="देवनागरी लिपि वर्तमान ML मॉडल द्वारा जाँची नहीं जाती और कोई नियम नहीं मिला; इसलिए स्थिति अज्ञात (UNKNOWN) है।",
            ),
            override_triggered=False,
        )

    if (
        (evidence_assessment is not None and evidence_assessment.status == "mixed_evidence")
        or (url_sub is not None and url_sub.status == "active" and url_sub.prediction in {"SUSPICIOUS", "DANGEROUS"})
        or (msg_sub is not None and msg_sub.status == "active" and msg_sub.prediction in {"SUSPICIOUS", "DANGEROUS"})
    ):
        return _build_assessment(
            level="UNKNOWN",
            reason=LocalizedText(
                en="Mixed evidence: deterministic rules matched no scam trigger, but statistical ML flagged potential risk; remains UNKNOWN pending verification.",
                hi="मिश्रित संकेत: नियमों में स्पष्ट ट्रिगर नहीं मिला लेकिन ML मॉडल ने संभावित जोखिम जताया है; स्वतंत्र पुष्टि तक स्थिति अज्ञात (UNKNOWN) है।",
            ),
            override_triggered=False,
        )

    return _build_assessment(
        level="LOW",
        reason=LocalizedText(
            en="Mapped to LOW: zero rule triggers matched and active checks reported no scam signals.",
            hi="कम जोखिम (LOW): सक्रिय जाँच में कोई ज्ञात स्कैम नियम या जोखिम संकेत नहीं मिला।",
        ),
        override_triggered=False,
    )


def _build_assessment(
    *,
    level: SeverityLevel,
    reason: LocalizedText,
    override_triggered: bool,
    override_rule_ids: list[str] | None = None,
) -> SeverityAssessment:
    copy = SEVERITY_COPY[level]
    return SeverityAssessment(
        level=level,
        label=copy["label"],
        explanation=copy["explanation"],
        guidance=copy["guidance"],
        rationale=reason,
        scoreCaveat=SCORE_CAVEAT,
        overrideTriggered=override_triggered,
        overrideRuleIds=override_rule_ids or [],
    )
