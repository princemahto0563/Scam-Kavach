from __future__ import annotations

from dataclasses import dataclass
from app.core.ml_classifier import MlEngine
from app.core.ocr_scanner import PHONE_REGEX, mask_phone_number
from app.core.pipeline import run_analysis_pipeline
from app.schemas.scan import (
    FeaturePhoneSmsResponse,
    IvrMenuOptionSummary,
    IvrMenuResponse,
    IvrOptionDetailResponse,
    Language,
    LocalizedText,
    RiskLevel,
    ScanRequest,
    ScanResult,
)


SMS_MAX_CHARS = 160

FEATURE_PHONE_SHORT_ACTIONS: dict[str, LocalizedText] = {
    "fake_kyc": LocalizedText(
        en="Do not click links or share OTP/PIN.",
        hi="लिंक न खोलें व OTP/PIN साझा न करें।",
    ),
    "lottery_scam": LocalizedText(
        en="Ignore fake prizes & pay no fee.",
        hi="नकली इनाम व फीस मांग अनदेखी करें।",
    ),
    "upi_fraud": LocalizedText(
        en="Never enter UPI PIN to get money.",
        hi="पैसे पाने के लिए UPI PIN न डालें।",
    ),
    "utility_scam": LocalizedText(
        en="Verify bill via official office only.",
        hi="केवल आधिकारिक बिजली कार्यालय से जाँचें।",
    ),
    "trai_scam": LocalizedText(
        en="Ignore threat calls; verify 1930.",
        hi="धमकी कॉल काटें; 1930 पर रिपोर्ट करें।",
    ),
    "courier_scam": LocalizedText(
        en="Do not pay fee on unknown links.",
        hi="अनजान लिंक पर कोई शुल्क न भरें।",
    ),
    "job_offer": LocalizedText(
        en="Pay zero fee for job offers.",
        hi="नौकरी के नाम पर कोई फीस न दें।",
    ),
    "phishing_url": LocalizedText(
        en="Do not open link or share OTP.",
        hi="लिंक न खोलें और OTP न दें।",
    ),
    "suspicious_general": LocalizedText(
        en="Verify via official office/family.",
        hi="बैंक या परिवार से पुष्टि करें।",
    ),
    "safe_general": LocalizedText(
        en="No known scam words, still never share OTP/PIN.",
        hi="कोई बड़ा संकेत नहीं, फिर भी OTP/PIN न बताएं।",
    ),
}


@dataclass(frozen=True)
class IvrMenuItem:
    digit: int
    key: str
    title: LocalizedText
    prompt: LocalizedText
    script: LocalizedText
    key_takeaway: LocalizedText


IVR_DISCLAIMER = LocalizedText(
    en="IVR Content Prototype Only: This screen simulates menu guidance scripts and does not place phone calls or transmit voice audio.",
    hi="केवल IVR सामग्री प्रोटोटाइप: यह स्क्रीन कॉल मेनू और स्क्रिप्ट दिखाती है—कोई वास्तविक फ़ोन कॉल या वॉइस सेवा नहीं चल रही।",
)

IVR_GREETING = LocalizedText(
    en="Welcome to SCAM KAVACH Voice Help (Simulator). Before trusting any urgent SMS or call, press a key from 1 to 5 to hear simple protection tips.",
    hi="SCAM KAVACH वॉइस सहायता (सिम्युलेटर) में स्वागत है। किसी भी संदिग्ध SMS या कॉल पर भरोसा करने से पहले सुरक्षा जानकारी सुनने के लिए 1 से 5 दबाएँ।",
)

IVR_HELPLINE_NOTE = LocalizedText(
    en="Financial fraud helpline: Dial 1930 immediately or visit cybercrime.gov.in. Emergency police helpline: 112.",
    hi="वित्तीय धोखाधड़ी हेल्पलाइन: तुरंत 1930 डायल करें या cybercrime.gov.in पर जाएं। आपातकालीन सहायता: 112।",
)

IVR_MENU_ITEMS: tuple[IvrMenuItem, ...] = (
    IvrMenuItem(
        digit=1,
        key="fake_kyc",
        title=LocalizedText(
            en="Fake KYC & Account Block Scams",
            hi="नकली KYC और खाता बंद होने की धमकी",
        ),
        prompt=LocalizedText(
            en="Press 1 for Fake KYC Scams",
            hi="नकली KYC धोखाधड़ी की जानकारी के लिए 1 दबाएँ",
        ),
        script=LocalizedText(
            en=(
                "Option 1: Fake KYC Scams. Treat unexpected SMS messages warning that your bank account or SIM will be blocked unless you act immediately with caution. "
                "Do not tap unfamiliar links asking for KYC updates, do not call private mobile numbers sent inside such alerts, and do not share your PAN, Aadhaar, or OTP. "
                "Always verify directly at your bank branch, inside your official banking app, or through an independently verified helpline printed on your passbook or ATM card."
            ),
            hi=(
                "विकल्प 1: नकली KYC धोखाधड़ी। यदि कोई अप्रत्याशित SMS तुरंत खाता या सिम बंद होने की चेतावनी देकर KYC अपडेट करने को कहे, तो सावधानी बरतें। "
                "ऐसे अनजान लिंक न खोलें, संदेश में दिए निजी मोबाइल नंबर पर कॉल न करें और PAN, आधार या OTP बिल्कुल साझा न करें। "
                "हमेशा सीधे अपने बैंक के आधिकारिक ऐप, बैंक शाखा या पासबुक व ATM कार्ड के पीछे छपे सत्यापित हेल्पलाइन नंबर से पुष्टि करें।"
            ),
        ),
        key_takeaway=LocalizedText(
            en="Treat urgent KYC links cautiously—verify via your bank's official app, branch, or independently verified helpline.",
            hi="जल्दबाजी वाले KYC लिंक पर भरोसा न करें—केवल बैंक के आधिकारिक ऐप, शाखा या सत्यापित हेल्पलाइन से जांचें।",
        ),
    ),
    IvrMenuItem(
        digit=2,
        key="lottery_scam",
        title=LocalizedText(
            en="Lottery, KBC & Prize Money Scams",
            hi="लॉटरी, KBC और इनाम मिलने का लालच",
        ),
        prompt=LocalizedText(
            en="Press 2 for Lottery and Prize Scams",
            hi="लॉटरी और इनाम स्कैम से बचने के लिए 2 दबाएँ",
        ),
        script=LocalizedText(
            en=(
                "Option 2: Lottery and Prize Scams. Be very careful if an unknown call or SMS claims you won 25 lakh rupees in KBC or a lucky draw, especially from a contest you do not recall joining. "
                "Scammers commonly ask victims to send processing charges, file fees, or deposits to personal phone numbers or UPI IDs—do not pay fees or share identity details to collect unexpected prizes."
            ),
            hi=(
                "विकल्प 2: लॉटरी और इनाम स्कैम। यदि कोई अनजान कॉल या SMS कहे कि आपने KBC या लकी ड्रॉ में 25 लाख रुपये जीते हैं—खासकर तब जब आपको किसी प्रतियोगिता में भाग लेना याद न हो—तो बेहद सावधान रहें। "
                "ठग अक्सर इनाम देने के नाम पर फाइल चार्ज, प्रोसेसिंग शुल्क या जमा राशि किसी निजी नंबर या UPI आईडी पर भेजने को कहते हैं; ऐसे अनजान इनाम के लिए पैसे या दस्तावेज़ न भेजें।"
            ),
        ),
        key_takeaway=LocalizedText(
            en="Be skeptical of unexpected prize wins and do not transfer fees or deposits to personal accounts or UPI IDs.",
            hi="अचानक मिले इनाम के दावों से सावधान रहें और निजी खातों या UPI पर कोई शुल्क या जमा राशि न भेजें।",
        ),
    ),
    IvrMenuItem(
        digit=3,
        key="otp_banking_fraud",
        title=LocalizedText(
            en="OTP, ATM PIN & Banking Fraud",
            hi="OTP, ATM PIN और बैंकिंग धोखाधड़ी",
        ),
        prompt=LocalizedText(
            en="Press 3 for OTP and Banking Fraud",
            hi="OTP और बैंकिंग सुरक्षा के लिए 3 दबाएँ",
        ),
        script=LocalizedText(
            en=(
                "Option 3: OTP and Banking Fraud. Never disclose OTP codes received by SMS to callers or unknown messages, because OTPs protect logins, account actions, and payments. "
                "Also never share your UPI PIN or ATM PIN with anyone. Entering your UPI PIN authorizes outgoing payments—you do not enter a UPI PIN to receive money."
            ),
            hi=(
                "विकल्प 3: OTP और बैंकिंग सुरक्षा। किसी भी कॉलर या अनजान संदेश को SMS में आया OTP कभी न बताएं, क्योंकि OTP आपके लॉगिन, खाते की सुरक्षा और भुगतान की रक्षा करता है। "
                "इसी तरह अपना UPI PIN या ATM PIN किसी के साथ साझा न करें। UPI PIN पैसे भेजने की अनुमति देता है—पैसे प्राप्त करने के लिए UPI PIN नहीं डालना होता।"
            ),
        ),
        key_takeaway=LocalizedText(
            en="Never disclose OTPs to callers or messages, and never share your UPI PIN—UPI PIN authorizes payments, not receiving money.",
            hi="कॉलर या अनजान संदेश को OTP कभी न बताएं और अपना UPI PIN साझा न करें—UPI PIN भुगतान करने के लिए होता है, पैसे पाने के लिए नहीं।",
        ),
    ),
    IvrMenuItem(
        digit=4,
        key="electricity_disconnection",
        title=LocalizedText(
            en="Electricity Disconnection Threat SMS",
            hi="बिजली कनेक्शन काटने की धमकी वाले SMS",
        ),
        prompt=LocalizedText(
            en="Press 4 for Electricity Disconnection Scams",
            hi="बिजली कनेक्शन कटने वाले स्कैम के लिए 4 दबाएँ",
        ),
        script=LocalizedText(
            en=(
                "Option 4: Electricity Disconnection Scams. Be cautious if an unexpected SMS warns that your electricity will be disconnected tonight unless you call a private 10-digit mobile number or pay through an unfamiliar link right away. "
                "Pause and verify your bill status directly at your local electricity office, through its official website or app, or on the verified customer helpline printed on your electricity bill."
            ),
            hi=(
                "विकल्प 4: बिजली कनेक्शन कटने के स्कैम। यदि कोई अप्रत्याशित SMS चेतावनी दे कि तुरंत किसी निजी मोबाइल नंबर पर कॉल या अनजान लिंक से भुगतान न करने पर आज रात बिजली कट जाएगी, तो सतर्क रहें। "
                "रुकें और अपने स्थानीय बिजली कार्यालय जाकर, आधिकारिक ऐप या वेबसाइट पर, या बिजली बिल पर छपे सत्यापित हेल्पलाइन नंबर से बिल की स्थिति अवश्य जांचें।"
            ),
        ),
        key_takeaway=LocalizedText(
            en="Verify urgent power-cut warnings via your local electricity office, official app, or printed bill helpline instead of unknown mobile numbers.",
            hi="अचानक बिजली कटने की चेतावनी मिलने पर अनजान मोबाइल नंबर पर कॉल करने के बजाय अपने बिजली कार्यालय, आधिकारिक ऐप या बिल पर छपे नंबर से जांचें।",
        ),
    ),
    IvrMenuItem(
        digit=5,
        key="family_guidance",
        title=LocalizedText(
            en="Speak to a Trusted Family Member & Report",
            hi="परिवार के सदस्य से सलाह और शिकायत सहायता",
        ),
        prompt=LocalizedText(
            en="Press 5 for Family Help & Safety Guidance",
            hi="परिवार से सलाह और सुरक्षा मार्गदर्शन के लिए 5 दबाएँ",
        ),
        script=LocalizedText(
            en=(
                "Option 5: Family Help and Safety Guidance. Whenever an unknown SMS or caller pressures you to act fast, pause and show or read the alert to a trusted family member before calling back or paying. "
                "If money was debited or someone tricked you, dial 1930 right away or ask a family smartphone user to report at cybercrime.gov.in."
            ),
            hi=(
                "विकल्प 5: परिवार सहायता और सुरक्षा मार्गदर्शन। जब भी कोई अनजान SMS या कॉलर तुरंत पैसे या जानकारी देने का दबाव डाले, तो रुकें और पहले परिवार के किसी भरोसेमंद सदस्य से सलाह लें। "
                "यदि पैसे कट गए हों या धोखाधड़ी हो जाए, तो तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज कराएं।"
            ),
        ),
        key_takeaway=LocalizedText(
            en="Pause, verify with a trusted family member, and dial 1930 for cyber financial fraud.",
            hi="रुकें, परिवार के सदस्य से जांच कराएं और धोखाधड़ी पर तुरंत 1930 डायल करें।",
        ),
    ),
)


def _redact_raw_phones(text: str) -> str:
    return PHONE_REGEX.sub(lambda m: mask_phone_number(m.group(0)), text)


def _trim_to_sms_limit(text: str, limit: int = SMS_MAX_CHARS) -> str:
    compact = " ".join(text.split()).strip()
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3].rstrip(" ,.;:-") + "..."


def _build_concise_reason(result: ScanResult) -> LocalizedText:
    if result.ruleHits:
        top_names_en = ", ".join(h.name.en for h in result.ruleHits[:2])
        top_names_hi = ", ".join(h.name.hi for h in result.ruleHits[:2])
        return LocalizedText(
            en=f"Matched risk indicators: {top_names_en}.",
            hi=f"मिले हुए जोखिम संकेत: {top_names_hi}।",
        )
    return LocalizedText(
        en="No known urgent threat, OTP demand, or look-alike URL rules were triggered.",
        hi="कोई ज्ञात जल्दबाजी, OTP मांग या संदिग्ध लिंक नियम सक्रिय नहीं हुआ।",
    )


def _build_recommended_action(result: ScanResult) -> LocalizedText:
    if result.ruleHits and result.verdict != "SAFE":
        first_action = FEATURE_PHONE_SHORT_ACTIONS.get(
            result.scamCategoryKey, FEATURE_PHONE_SHORT_ACTIONS["suspicious_general"]
        )
        if result.verdict == "DANGEROUS":
            return LocalizedText(
                en=f"{first_action.en} Verify only via an official office or trusted family member; dial 1930 if money is lost.",
                hi=f"{first_action.hi} केवल आधिकारिक कार्यालय या परिवार से पुष्टि करें; पैसे कटने पर 1930 पर कॉल करें।",
            )
        return LocalizedText(
            en=f"{first_action.en} Confirm directly through official channels before replying.",
            hi=f"{first_action.hi} जवाब देने से पहले आधिकारिक माध्यम से पुष्टि करें।",
        )
    return LocalizedText(
        en="Stay cautious: never share OTP, UPI PIN, or Aadhaar on unexpected calls or messages.",
        hi="सावधान रहें: किसी भी अनजान कॉल या SMS पर OTP, UPI PIN या आधार साझा न करें।",
    )


def _build_sms_reply_text(result: ScanResult, language: Language) -> str:
    short_act = FEATURE_PHONE_SHORT_ACTIONS.get(
        result.scamCategoryKey,
        FEATURE_PHONE_SHORT_ACTIONS["safe_general" if result.verdict == "SAFE" else "suspicious_general"],
    )

    if language == "hi":
        if result.verdict == "DANGEROUS":
            raw = f"SCAM KAVACH: उच्च जोखिम ({result.riskScore}/96) - {result.scamCategory.hi}। {short_act.hi}"
        elif result.verdict == "SUSPICIOUS":
            raw = f"SCAM KAVACH: सावधान ({result.riskScore}/96) - {result.scamCategory.hi}। {short_act.hi}"
        else:
            raw = f"SCAM KAVACH: कम नियम जोखिम ({result.riskScore}/96)। {short_act.hi}"
    else:
        if result.verdict == "DANGEROUS":
            raw = f"SCAM KAVACH: HIGH RISK ({result.riskScore}/96) - {result.scamCategory.en}. {short_act.en}"
        elif result.verdict == "SUSPICIOUS":
            raw = f"SCAM KAVACH: CAUTION ({result.riskScore}/96) - {result.scamCategory.en}. {short_act.en}"
        else:
            raw = f"SCAM KAVACH: LOW RULE RISK ({result.riskScore}/96). {short_act.en}"

    return _trim_to_sms_limit(raw, SMS_MAX_CHARS)


def analyze_feature_phone_sms(
    message: str,
    language: Language,
    ml_engine: MlEngine | None = None,
) -> FeaturePhoneSmsResponse:
    """
    Analyze a keypad-phone SMS strictly using SCAM KAVACH's authoritative detection pipeline,
    without persisting raw SMS text or sending real SMS replies.
    """
    # Force saveToHistory=False so raw feature-phone SMS messages/numbers are never stored in SQLite
    scan_res = run_analysis_pipeline(
        ScanRequest(input=message, language=language, saveToHistory=False),
        ml_engine=ml_engine,
    )

    masked_phones: list[str] = []
    seen_phones: set[str] = set()
    for m in PHONE_REGEX.finditer(message):
        masked = mask_phone_number(m.group(0))
        if masked not in seen_phones:
            seen_phones.add(masked)
            masked_phones.append(masked)

    # Mask phones in returned scanResult copy so no raw sender/target numbers linger in client UI objects
    redacted_result = scan_res.model_copy(update={"input": _redact_raw_phones(scan_res.input)})
    sms_reply = _build_sms_reply_text(scan_res, language)

    return FeaturePhoneSmsResponse(
        isPrototypeSimulation=True,
        smsSent=False,
        language=language,
        verdict=scan_res.verdict,
        severity=scan_res.severity,
        riskScore=scan_res.riskScore,
        scamCategoryKey=scan_res.scamCategoryKey,
        scamCategory=scan_res.scamCategory,
        smsReplyText=sms_reply,
        smsCharCount=len(sms_reply),
        reason=_build_concise_reason(scan_res),
        recommendedAction=_build_recommended_action(scan_res),
        maskedPhonesDetected=masked_phones[:10],
        mlStatus=scan_res.mlStatus,
        scanResult=redacted_result,
    )


def get_ivr_menu(language: Language = "en") -> IvrMenuResponse:
    return IvrMenuResponse(
        isPrototypeSimulation=True,
        voiceCallsActive=False,
        language=language,
        greeting=IVR_GREETING,
        disclaimer=IVR_DISCLAIMER,
        options=[
            IvrMenuOptionSummary(
                digit=item.digit,
                key=item.key,
                title=item.title,
                prompt=item.prompt,
            )
            for item in IVR_MENU_ITEMS
        ],
    )


def get_ivr_option_detail(digit: int, language: Language = "en") -> IvrOptionDetailResponse | None:
    for item in IVR_MENU_ITEMS:
        if item.digit == digit:
            return IvrOptionDetailResponse(
                isPrototypeSimulation=True,
                voiceCallsActive=False,
                language=language,
                digit=item.digit,
                key=item.key,
                title=item.title,
                prompt=item.prompt,
                script=item.script,
                keyTakeaway=item.key_takeaway,
                helplineNote=IVR_HELPLINE_NOTE,
                disclaimer=IVR_DISCLAIMER,
            )
    return None
