from app.schemas.scan import LocalizedText, RiskLevel, RuleHit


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
