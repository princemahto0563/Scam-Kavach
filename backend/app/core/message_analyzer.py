import re
from dataclasses import dataclass
from app.schemas.scan import LocalizedText, RedPenCategory, RuleHit


@dataclass(frozen=True)
class PhraseRule:
    id: str
    pattern: re.Pattern[str]
    category: RedPenCategory
    category_label: LocalizedText
    severity: str
    points: int
    why_suspicious: LocalizedText
    potential_impact: LocalizedText
    recommended_action: LocalizedText


PHRASE_RULES: tuple[PhraseRule, ...] = (
    PhraseRule(
        id="urgent-block-window",
        pattern=re.compile(
            r"\b(?:blocked in \d+ hours?|blocked today|disconn?ected?(?: within \d+ hours?)?|within \d+ hours?|before \d+\s?(?:pm|am)|avoid suspension|suspended today|account band ho jayega|sim band ho jayega|turant update karein)\b"
            r"|(?:खाता|अकाउंट|सिम|नंबर)\s*(?:\d+\s*घंटे|आज|24\s*घंटे)?\s*(?:में\s*)?(?:बंद\s*हो\s*जाएगा|ब्लॉक\s*हो\s*जाएगा|बंद\s*कर\s*दिया\s*जाएगा|निलंबित\s*होगा)"
            r"|(?:2\s*घंटे\s*में\s*(?:बंद|ब्लॉक)|आज\s*रात\s*(?:बंद|कटेगी)|बिजली\s*काट\s*दी\s*जाएगी)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="urgent_threat",
        category_label=LocalizedText(en="Urgent Threat", hi="तत्काल धमकी"),
        severity="high",
        points=26,
        why_suspicious=LocalizedText(
            en="Creates artificial panic and an impossible deadline so you act without verifying.",
            hi="यह वाक्यांश कृत्रिम डर और जल्दबाजी पैदा करता है ताकि आप बिना सोचे-समझे लिंक खोल लें।",
        ),
        potential_impact=LocalizedText(
            en="Pressures victims into entering credentials or paying on a fraudulent page.",
            hi="घबराहट में व्यक्ति नकली वेबसाइट पर अपनी निजी या बैंकिंग जानकारी दर्ज कर सकता है।",
        ),
        recommended_action=LocalizedText(
            en="Pause and check your account status directly inside the official mobile app.",
            hi="रुकें और सीधे बैंक या सेवा प्रदाता के आधिकारिक ऐप में जाकर स्थिति की जांच करें।",
        ),
    ),
    PhraseRule(
        id="upi-pin-collect-trap",
        pattern=re.compile(
            r"(?<!never )(?<!do not )(?<!don't )\b(?:approve (?:the )?(?:upi )?collect request|collect request accept[^.]{0,30}pin|enter (?:the |your )?upi pin|upi pin enter karo|upi pin[^.]{0,30}(?:receive money|paise lene)|to receive money|upi pin daalein|paise (?:paane|lene) ke liye(?: upi)? pin)\b"
            r"|(?:UPI\s*पिन|यूपीआई\s*पिन)\s*(?:डालें|दर्ज\s*करें|दबाएं)"
            r"|(?:कलेक्ट\s*रिक्वेस्ट\s*(?:स्वीकार|अप्रूव)\s*करें)"
            r"|(?:रिफंड|कैशबैक|पैसे)\s*(?:पाने|प्राप्त\s*करने)\s*के\s*लिए\s*(?:पिन|QR)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="payment_trap",
        category_label=LocalizedText(en="Suspicious Payment Request", hi="संदिग्ध भुगतान जाल"),
        severity="high",
        points=38,
        why_suspicious=LocalizedText(
            en="A UPI PIN is ONLY needed to send money out of your bank account—never to receive refunds or cashback.",
            hi="UPI PIN केवल खाते से पैसे भेजने के लिए डाला जाता है; रिफंड या कैशबैक प्राप्त करने के लिए कभी PIN नहीं लगता।",
        ),
        potential_impact=LocalizedText(
            en="Entering your UPI PIN authorizes an immediate debit from your bank account.",
            hi="PIN डालते ही आपके बैंक खाते से तुरंत पैसे कट जाएंगे।",
        ),
        recommended_action=LocalizedText(
            en="Decline any collect request immediately and never enter a UPI PIN to receive money.",
            hi="किसी भी कलेक्ट रिक्वेस्ट को तुरंत अस्वीकार करें और पैसे पाने के लिए कभी PIN न डालें।",
        ),
    ),
    PhraseRule(
        id="otp-credential-ask",
        pattern=re.compile(
            r"(?<!never )(?<!do not )(?<!don't )(?<!not )\b(?:(?:verify|share|enter|send) (?:the |your )?(?:\d{1,2}[- ]digit )?otp(?:\s+code)?|otp bhejo|otp share karo)\b"
            r"|\b(?:pan kyc|expired pan kyc|aadhaar(?: card)?|cvv|kyc update karo)\b"
            r"|(?:OTP|ओटीपी|पैन|PAN|आधार|केवाईसी|KYC)\s*(?:साझा\s*करें|बताएं|दर्ज\s*करें|भेजें|अपडेट\s*करें|सत्यापित\s*करें)"
            r"|(?:आधार\s*कॉपी\s*भेजें|केवाईसी\s*अधूरी\s*है)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="otp_request",
        category_label=LocalizedText(en="OTP / KYC Credential Request", hi="OTP / KYC जानकारी की मांग"),
        severity="high",
        points=28,
        why_suspicious=LocalizedText(
            en="Banks and legitimate platforms never ask you to verify OTP, PAN KYC, or Aadhaar through random SMS links.",
            hi="कोई भी बैंक या संस्था अनजान SMS लिंक के ज़रिए OTP, PAN KYC या आधार अपडेट करने को नहीं कहती।",
        ),
        potential_impact=LocalizedText(
            en="Enables account takeover, identity theft, or unauthorized card/netbanking transactions.",
            hi="इससे आपका बैंक खाता हैक हो सकता है या आपकी पहचान का दुरुपयोग हो सकता है।",
        ),
        recommended_action=LocalizedText(
            en="Never submit OTP, PAN, or Aadhaar details on links received via SMS or WhatsApp.",
            hi="SMS या व्हाट्सऐप पर आए किसी भी लिंक पर OTP, PAN या आधार विवरण बिल्कुल न भरें।",
        ),
    ),
    PhraseRule(
        id="fee-advance-trap",
        pattern=re.compile(
            r"\b(?:pay rs\.?\s?\d+[^.]{0,35}(?:fee|charge)|refundable registration fee|redelivery fee|processing fee|registration fee|lottery\s*manager|prize\s*(?:claim|tax|clearance)\s*(?:fee|charge)|file\s*charge|processing\s*charge)\b"
            r"|(?:रजिस्ट्रेशन\s*(?:फीस|शुल्क)|प्रोसेसिंग\s*(?:फीस|शुल्क)|रिडिलीवरी\s*शुल्क|कस्टम\s*शुल्क|फाइल\s*चार्ज|लॉटरी\s*(?:फीस|टैक्स|चार्ज)|इनाम\s*शुल्क)\s*(?:जमा\s*करें|चुकाएं|भरें|देना\s*होगा)?"
            r"|(?:₹\s*\d+\s*(?:शुल्क|फीस)\s*(?:भरें|जमा\s*करें))",
            re.IGNORECASE | re.UNICODE,
        ),
        category="payment_trap",
        category_label=LocalizedText(en="Advance Fee / Card Trap", hi="अग्रिम शुल्क / कार्ड जाल"),
        severity="high",
        points=28,
        why_suspicious=LocalizedText(
            en='Fraudsters ask for small "redelivery", "processing", "file charge", or "refundable registration" fees to harvest card details or steal advance payments.',
            hi="ठग छोटे रिडिलीवरी, प्रोसेसिंग, फाइल चार्ज या रिफंडेबल रजिस्ट्रेशन शुल्क के बहाने कार्ड की जानकारी चुराते हैं या अग्रिम पैसे ठगते हैं।",
        ),
        potential_impact=LocalizedText(
            en="Direct financial loss and theft of debit/credit card CVV and OTP.",
            hi="सीधा आर्थिक नुकसान और डेबिट/क्रेडिट कार्ड की संवेदनशील जानकारी चोरी होने का खतरा।",
        ),
        recommended_action=LocalizedText(
            en="Never pay upfront fees for jobs, prizes, or courier re-delivery through unverified links.",
            hi="नौकरी, इनाम या कूरियर डिलीवरी के लिए अनजान लिंक पर कोई भी शुल्क न चुकाएं।",
        ),
    ),
    PhraseRule(
        id="reward-lottery-lure",
        pattern=re.compile(
            r"\b(?:mega jackpot alert|won\s+(?:the\s+)?prize(?:\s+of)?|(?:have|heve)\s+won|won\s+(?:rs\.?|inr)?\s*[\d,.]+|lucky\s*draw|collect\s*(?:your\s*)?prize|claim\s*(?:your\s*)?prize(?:\s*money)?|earn\s+(?:rs\.?|inr)?\s*[\d,]+\s*daily|congratulations!|congratulations(?=\s+(?:you|on\s+(?:winning|your\s+win)|kbc|kaun\s*banega|lottery|winner|win))|lottery\s*winner[s']?|you\s*(?:could\s*be|are)\s*the\s*winner|free\s+iphone|win\s+(?:an?\s+)?iphone(?:\s*\d+)?|iphone\s*\d+[^.\n]{0,35}(?:winner|win|prize|claim|free|gift)|aap\s*(?:j|i)eet\s*(?:chuke|gaye)\s*(?:hain|ho)|(?:rs\.?|inr|rupay[ae]?)\s*25[,. ]?00[,. ]?000|25[,. ]00[,. ]?000(?:/-)?|25\s*(?:lakh|lacs)\s*(?:lottery|prize|winner)?|lottery\s*jeeti|inam\s*claim\s*karo)\b"
            r"|(?:₹\s*25[,. ]?00[,. ]?000|रुपया\s*25[,. ]?00[,. ]?000(?:/-)?|25\s*लाख\s*(?:रुपये|₹|का\s*इनाम|की\s*लॉटरी)?|आप\s*जीते\s*हैं|लॉटरी\s*(?:जीती|विजेता|से\s*जीते|का\s*लॉटरी)?|करोड़पति\s*(?:विजेता|लॉटरी)|लकी\s*ड्रॉ\s*(?:में\s*)?(?:जीते|विजेता)|इनाम\s*(?:की\s*राशि|क्लेम\s*करें)|बधाई\s*हो[^.\n]{0,45}(?:केबीसी|कौन\s*बनेगा|लॉटरी|इनाम|विजेता|जीता|जीते|करोड़पति)|रोज़\s*[\d,]+\s*(?:रुपये|₹)\s*कमाएं|घर\s*बैठे\s*(?:हजारों|लाखों)\s*कमाएं)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="reward_lure",
        category_label=LocalizedText(en="Reward / Lottery Manipulation", hi="इनाम / लॉटरी का लालच"),
        severity="high",
        points=32,
        why_suspicious=LocalizedText(
            en="Unrealistic daily earnings, ₹25,00,000 KBC lottery jackpots, or iPhone/prize wins from contests you never entered are classic social-engineering lures.",
            hi="बिना हिस्सा लिए ₹25,00,000 की KBC लॉटरी, iPhone उपहार या रोज़ हजारों कमाने का वादा एक आम ठगी का तरीका है।",
        ),
        potential_impact=LocalizedText(
            en='Tricks victims into paying repeated "tax/processing/file" charges or handing over identity documents.',
            hi="व्यक्ति टैक्स, फाइल चार्ज या प्रोसेसिंग शुल्क के नाम पर बार-बार पैसे भेजकर ठगी का शिकार बन सकता है।",
        ),
        recommended_action=LocalizedText(
            en="Ignore unsolicited prize, lottery, or giveaway messages and block the sender.",
            hi="बिना मांगे आए इनाम, लॉटरी या मुफ्त उपहार के संदेशों को अनदेखा करें और भेजने वाले को ब्लॉक करें।",
        ),
    ),
    PhraseRule(
        id="digital-arrest-coercion",
        pattern=re.compile(
            r"\b(?:digital arrest|cyber cell warrant|arrest warrant issued|police verification call)\b"
            r"|(?:डिजिटल\s*अरेस्ट|साइबर\s*सेल\s*वारंट|गिरफ्तारी\s*वारंट|वीडियो\s*कॉल\s*पर\s*जांच)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="urgent_threat",
        category_label=LocalizedText(
            en="Coercion / Digital Arrest Threat",
            hi="डिजिटल अरेस्ट / गिरफ्तारी की धमकी",
        ),
        severity="high",
        points=34,
        why_suspicious=LocalizedText(
            en='Indian police, cyber cell, and TRAI never conduct "digital arrests" or demand video-call compliance.',
            hi='भारतीय पुलिस, साइबर सेल या TRAI कभी भी "डिजिटल अरेस्ट" नहीं करते और न ही वीडियो कॉल पर जांच करते हैं।',
        ),
        potential_impact=LocalizedText(
            en='Victims are isolated via video calls and coerced into transferring large sums to "safe" fraud accounts.',
            hi="ठग वीडियो कॉल पर डराकर पीड़ित से लाखों रुपये नकली खातों में ट्रांसफर करवा लेते हैं।",
        ),
        recommended_action=LocalizedText(
            en="Disconnect immediately and verify with your local police station or call 1930.",
            hi="तुरंत कॉल काटें और नजदीकी पुलिस थाने या 1930 पर संपर्क करें।",
        ),
    ),
    PhraseRule(
        id="impersonation-cues",
        pattern=re.compile(
            r"\b(?:dear sbi customer|india post notice|trai notice|amazon/tcs|electricity\s*(?:officer|office|department|board)|bill\s*(?:was\s*)?not\s*updated|kbc\s*(?:lucky draw|lottery|winner[s']?|head\s*office|department|official|manager|prize)|kaun\s*banega\s*cror(?:e)?pati|kon\s*banega\s*cror(?:e)?pati|all\s*(?:india\s*)?sim\s*card(?:\s*lucky\s*draw)?|(?:state\s*bank\s*of\s*ind(?:ia|iq|a)|sbi)[^.\n]{0,80}(?:congratulations|lottery|winner|prize|kbc|cror(?:e)?pati|whatsapp)|(?:congratulations|lottery|winner|prize|kbc|cror(?:e)?pati|whatsapp)[^.\n]{0,80}(?:state\s*bank\s*of\s*ind(?:ia|iq|a)|sbi)|held at customs|incomplete address)\b"
            r"|(?:TRAI\s*सूचना|दूरसंचार\s*विभाग\s*सूचना|इंडिया\s*पोस्ट\s*सूचना|बिजली\s*(?:अधिकारी|विभाग|बिल\s*अपडेट)|कौन\s*बनेगा\s*करोड़पति|केबीसी\s*(?:लॉटरी|ऑफिस|इनाम|डिपार्टमेंट)?|स्टेट\s*बैंक\s*ऑफ\s*इंडिया[^.\n]{0,50}(?:लॉटरी|इनाम|व्हाट्सऐप)|कस्टम\s*(?:विभाग\s*)?द्वारा\s*रोका|अधूरा\s*पता)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="impersonation",
        category_label=LocalizedText(en="Institutional Impersonation", hi="सरकारी / बैंक / शो प्रतिरूपण"),
        severity="medium",
        points=24,
        why_suspicious=LocalizedText(
            en="Uses trusted public banks, TV shows (like KBC), or agencies to borrow false authority without official verification.",
            hi="भरोसा जीतने के लिए बैंक (SBI), प्रसिद्ध टीवी शो (KBC), इंडिया पोस्ट या TRAI के नाम का नकली इस्तेमाल किया गया है।",
        ),
        potential_impact=LocalizedText(
            en="Lowers user skepticism so they trust a malicious link, QR code, or phone instruction.",
            hi="लोग असली संस्था या शो समझकर धोखे से फर्जी लिंक, QR कोड या फ़ोन निर्देश पर भरोसा कर लेते हैं।",
        ),
        recommended_action=LocalizedText(
            en="Verify directly on the organization’s official .gov.in / official app portal rather than trusting the message or poster.",
            hi="संदेश या पोस्टर पर भरोसा करने के बजाय संस्था की आधिकारिक वेबसाइट या ऐप पर स्वयं पुष्टि करें।",
        ),
    ),
    PhraseRule(
        id="whatsapp-contact-trap",
        pattern=re.compile(
            r"\b(?:whatsapp\s*(?:call\s*only|only|no\.?|number|helpline|manager|chat\s*only)|only\s*whatsapp(?:\s*(?:call|contact|chat|message|no\.?|number))?|only\s*(?:call|contact)\s*(?:on\s*)?whatsapp|contact\s*(?:us\s*)?(?:on\s*)?whatsapp\s*(?:only|number)|(?:kbc|lottery|winner[s']?|prize)[^.\n]{0,40}\bwhatsapp\s*(?:call|no\.?|number|helpline))\b"
            r"|(?:केवल\s*व्हाट्सऐप(?:\s*कॉल)?|व्हाट्सऐप\s*(?:नंबर|कॉल|मैसेज\s*करें|पर\s*संपर्क))",
            re.IGNORECASE | re.UNICODE,
        ),
        category="account_verification",
        category_label=LocalizedText(en="WhatsApp-Only Contact Pressure", hi="केवल व्हाट्सऐप संपर्क दबाव"),
        severity="medium",
        points=24,
        why_suspicious=LocalizedText(
            en="Genuine banks, TV shows, and government bodies never handle prize claims or official support exclusively over unofficial WhatsApp numbers.",
            hi="असली बैंक, टीवी शो या सरकारी विभाग कभी भी केवल निजी व्हाट्सऐप कॉल/नंबर के जरिए इनाम या खाता सहायता नहीं करते।",
        ),
        potential_impact=LocalizedText(
            en="Shifts victims onto unmonitored WhatsApp calls where scammers demand fees, OTPs, or QR scans.",
            hi="पीड़ित को निजी व्हाट्सऐप कॉल पर ले जाकर ठग फाइल चार्ज, OTP या QR स्कैन की मांग करते हैं।",
        ),
        recommended_action=LocalizedText(
            en="Never call unverified WhatsApp numbers from forwarded posters; verify through official websites only.",
            hi="फॉरवर्ड पोस्टर पर दिए किसी भी अनजान व्हाट्सऐप नंबर पर कॉल न करें; केवल आधिकारिक वेबसाइट से पुष्टि करें।",
        ),
    ),
    PhraseRule(
        id="qr-prize-trap",
        pattern=re.compile(
            r"\b(?:scan\s*(?:the|this)?\s*qr(?:\s*code)?\s*(?:to|and)?\s*(?:claim|win|get|receive|unlock)|(?:prize|reward|gift|iphone|winner|lottery|cashback|money|bonus)\b[^.\n]{0,55}\bqr(?:\s*code)?\b|\bqr(?:\s*code)?\b[^.\n]{0,55}\b(?:claim|win|winner|prize|reward|iphone|gift|lottery|cashback|bonus))\b"
            r"|(?:(?:QR|क्यूआर)\s*(?:कोड)?[^.\n]{0,45}(?:इनाम|जीतें|क्लेम|स्कैन\s*करके\s*जीतें|गिफ्ट))",
            re.IGNORECASE | re.UNICODE,
        ),
        category="payment_trap",
        category_label=LocalizedText(en="QR Code Prize / Claim Lure", hi="QR कोड इनाम / क्लेम जाल"),
        severity="high",
        points=28,
        why_suspicious=LocalizedText(
            en="Scam posters and giveaway popups embed QR codes promising phones, cashbacks, or prizes to redirect to phishing sites or trigger UPI debit authorizations.",
            hi="नकली इनाम पोस्टर और विज्ञापन QR कोड दिखाकर उपयोगकर्ता को फ़िशिंग वेबसाइट पर ले जाते हैं या UPI से पैसे कटवा लेते हैं।",
        ),
        potential_impact=LocalizedText(
            en="Can route victims to credential-stealing web pages or trick them into paying scammers while expecting a reward.",
            hi="इससे उपयोगकर्ता फर्जी वेबसाइट पर जा सकता है या इनाम पाने के भ्रम में खुद पैसे गंवा बैठता है।",
        ),
        recommended_action=LocalizedText(
            en="Never scan an unverified QR code to win or receive money; remember QR scans only authorize outgoing payments or unknown URLs.",
            hi="इनाम या पैसे पाने के लिए कभी भी अनजान QR कोड स्कैन न करें।",
        ),
    ),
    PhraseRule(
        id="unusual-verification-cta",
        pattern=re.compile(
            r"\b(?:update immediately|cashback alert|shortlisted for|press 9|call cyber cell|click link below|verify your details|contact\s*(?:on\s*)?whatsapp|call\s*(?:on\s*)?whatsapp|please\s*collect\s*your\s*prize|urgent\s*follow\s*the\s*company\s*rules(?:\s*and\s*regulations)?|send\s*(?:your\s*)?(?:lottery\s*number|bank\s*details|aadhaar))\b"
            r"|(?:तुरंत\s*अपडेट\s*करें|नीचे\s*दिए\s*लिंक\s*पर\s*क्लिक\s*करें|9\s*दबाएं|अभी\s*सत्यापित\s*करें|लॉटरी\s*नंबर\s*भेजें)",
            re.IGNORECASE | re.UNICODE,
        ),
        category="account_verification",
        category_label=LocalizedText(en="Unusual Action Prompt", hi="संदिग्ध कार्यवाही निर्देश"),
        severity="medium",
        points=18,
        why_suspicious=LocalizedText(
            en="Pushes the recipient to click or call immediately outside normal verified customer support workflows.",
            hi="ग्राहक को सामान्य सुरक्षित प्रक्रिया के बाहर तुरंत क्लिक या कॉल करने के लिए उकसाता है।",
        ),
        potential_impact=LocalizedText(
            en="Redirects you into a scammer-controlled website or call center.",
            hi="यह आपको ठगों द्वारा नियंत्रित वेबसाइट या फर्जी कॉल सेंटर तक ले जा सकता है।",
        ),
        recommended_action=LocalizedText(
            en="Use only official customer-care numbers printed on your card or official website.",
            hi="केवल बैंक कार्ड के पीछे या आधिकारिक वेबसाइट पर दिए गए नंबर का ही उपयोग करें।",
        ),
    ),
)


@dataclass
class RawAnnotationSpan:
    id: str
    phrase: str
    py_start: int
    py_end: int
    category: RedPenCategory
    category_label: LocalizedText
    why_suspicious: LocalizedText
    potential_impact: LocalizedText
    recommended_action: LocalizedText
    severity: str


def build_utf16_offset_map(text: str) -> list[int]:
    """
    Map Python str code-point indices [0..len(text)] to JavaScript UTF-16 code-unit indices.
    Characters outside the BMP (e.g., emojis > U+FFFF) occupy 1 Python index and 2 JS UTF-16 units.
    """
    offsets = [0] * (len(text) + 1)
    acc = 0
    for idx, ch in enumerate(text):
        offsets[idx] = acc
        acc += 2 if ord(ch) > 0xFFFF else 1
    offsets[len(text)] = acc
    return offsets


def analyze_message_phrases(text: str) -> tuple[list[RuleHit], list[RawAnnotationSpan]]:
    rule_hits: list[RuleHit] = []
    spans: list[RawAnnotationSpan] = []

    for rule in PHRASE_RULES:
        added_rule = False
        for match in rule.pattern.finditer(text):
            py_start, py_end = match.span()
            phrase = match.group(0)
            if not added_rule:
                rule_hits.append(
                    RuleHit(
                        id=rule.id,
                        name=rule.category_label,
                        source="language",
                        severity=rule.severity,  # type: ignore[arg-type]
                        points=rule.points,
                        explanation=rule.why_suspicious,
                    )
                )
                added_rule = True

            spans.append(
                RawAnnotationSpan(
                    id=f"{rule.id}-{py_start}",
                    phrase=phrase,
                    py_start=py_start,
                    py_end=py_end,
                    category=rule.category,
                    category_label=rule.category_label,
                    why_suspicious=rule.why_suspicious,
                    potential_impact=rule.potential_impact,
                    recommended_action=rule.recommended_action,
                    severity=rule.severity,
                )
            )

    return rule_hits, spans


def infer_scam_category(text: str, has_risky_url: bool) -> tuple[str, LocalizedText]:
    lower = text.lower()
    if re.search(
        r"lottery|jackpot|\bkbc\b|kaun\s*banega\s*crorepati|crorepati|lucky\s*draw|won\s*(?:rs|inr|₹)|you\s*(?:could\s*be|are)\s*the\s*winner|iphone[^.\n]{0,30}(?:winner|win|prize|claim)|लॉटरी|लकी\s*ड्रॉ|कौन\s*बनेगा\s*करोड़पति|करोड़पति|केबीसी|इनाम|जैकपॉट",
        lower,
    ):
        return "lottery_scam", LocalizedText(en="Lottery Scam", hi="लॉटरी स्कैम")
    if re.search(r"upi|cashback|collect request|npci|bhim|यूपीआई|कलेक्ट\s*रिक्वेस्ट|कैशबैक", lower):
        return "upi_fraud", LocalizedText(en="UPI Fraud", hi="UPI धोखाधड़ी")
    if re.search(r"kyc|pan|yono|sbi|hdfc|icici|account will be blocked|केवाईसी|पैन|खाता\s*(?:\d+\s*घंटे\s*में\s*)?बंद", lower):
        return "fake_kyc", LocalizedText(en="Fake KYC", hi="नकली KYC")
    if re.search(r"parcel|courier|india post|customs|redelivery|पार्सल|कूरियर|इंडिया\s*पोस्ट|कस्टम", lower):
        return "courier_scam", LocalizedText(en="Courier Scam", hi="कूरियर स्कैम")
    if re.search(r"job|wfh|shortlisted|earn rs|registration fee|नौकरी|घर\s*बैठे|रजिस्ट्रेशन\s*फीस", lower):
        return "job_offer", LocalizedText(en="Fake Job Offer", hi="नकली नौकरी ऑफर")
    if re.search(r"electricity|power\s*(?:supply|cut|disconn?ect)|बिजली", lower):
        return "utility_scam", LocalizedText(en="Electricity Cutoff Scam", hi="बिजली कनेक्शन स्कैम")
    if re.search(r"trai|sim|disconn?ected|cyber cell|दूरसंचार|सिम\s*बंद|डिजिटल\s*अरेस्ट", lower):
        return "trai_scam", LocalizedText(en="TRAI Threat", hi="TRAI धमकी")
    if has_risky_url:
        return "phishing_url", LocalizedText(en="Phishing Link", hi="फ़िशिंग लिंक")
    return "suspicious_general", LocalizedText(en="Suspicious Message", hi="संदिग्ध संदेश")
