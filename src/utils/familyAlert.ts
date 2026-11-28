import type { Language, ScanResult, SeverityLevel } from '../types/scan.ts';
import { pickText } from '../data/translations.ts';
import { resolveScanSeverity } from './riskSeverity.ts';

export interface FamilyAlertData {
  language: Language;
  headerBrand: string;
  tagline: string;
  verdict: ScanResult['verdict'];
  verdictLabel: string;
  severity: SeverityLevel;
  severityLabel: string;
  riskScore: number;
  heuristicScoreLine: string;
  categoryLabel: string;
  mainReason: string;
  safetyAction: string;
  warningParagraph: string;
  shareMessageText: string;
  privacyNotice: string;
}

const CATEGORY_WARNINGS: Record<
  string,
  {
    en: string;
    hi: string;
    actionEn: string;
    actionHi: string;
  }
> = {
  fake_kyc: {
    en: 'WARNING: This message may be a fake KYC scam. Do not click the link or share your OTP or UPI PIN. Verify through the official bank channel.',
    hi: 'चेतावनी: यह संदेश नकली KYC धोखाधड़ी हो सकता है। लिंक पर क्लिक न करें और अपना OTP या UPI PIN साझा न करें। बैंक के आधिकारिक माध्यम से पुष्टि करें।',
    actionEn: 'Open your bank’s official app or visit the nearest branch—never update KYC through SMS/WhatsApp links.',
    actionHi: 'केवल बैंक के आधिकारिक ऐप या नज़दीकी शाखा से ही KYC जांचें—SMS या व्हाट्सऐप लिंक पर कभी जानकारी न भरें।',
  },
  upi_fraud: {
    en: 'WARNING: This message shows signs of a UPI refund or collect-request fraud. Never enter your UPI PIN to receive money, cashback, or refunds.',
    hi: 'चेतावनी: यह संदेश UPI रिफंड या कलेक्ट-रिक्वेस्ट धोखाधड़ी हो सकता है। पैसे या रिफंड पाने के लिए कभी भी अपना UPI PIN न डालें।',
    actionEn: 'Decline any unexpected UPI collect request immediately. A UPI PIN is only for sending money out.',
    actionHi: 'किसी भी अनजान UPI कलेक्ट रिक्वेस्ट को तुरंत अस्वीकार करें। UPI PIN केवल पैसे भेजने के लिए होता है, पाने के लिए नहीं।',
  },
  courier_scam: {
    en: 'WARNING: This message may be a fake courier or parcel-fee scam. Do not pay small redelivery fees or enter card details on unknown tracking links.',
    hi: 'चेतावनी: यह संदेश नकली कूरियर या पार्सल शुल्क धोखाधड़ी हो सकता है। अनजान लिंक पर ₹25–₹50 जैसा कोई शुल्क न भरें और कार्ड विवरण न डालें।',
    actionEn: 'Check delivery status directly on the official courier website or shopping app where you placed the order.',
    actionHi: 'ऑर्डर की स्थिति हमेशा सीधे आधिकारिक वेबसाइट (जैसे indiapost.gov.in) या शॉपिंग ऐप में जाकर जांचें।',
  },
  job_offer: {
    en: 'WARNING: This message looks like a fake work-from-home or job scam. Do not pay any registration, onboarding, or deposit fee.',
    hi: 'चेतावनी: यह संदेश नकली नौकरी या घर बैठे कमाई का जाल हो सकता है। किसी भी रजिस्ट्रेशन या सुरक्षा शुल्क का भुगतान न करें।',
    actionEn: 'Genuine employers never charge candidates to start a job. Verify roles only on official company career sites.',
    actionHi: 'असली कंपनियाँ नौकरी देने के लिए कभी फीस नहीं लेतीं। केवल कंपनी की आधिकारिक वेबसाइट पर पुष्टि करें।',
  },
  lottery_scam: {
    en: 'WARNING: This message may be a fake lottery or prize-claim scam. Do not pay processing fees or share Aadhaar/bank details for prizes you never entered.',
    hi: 'चेतावनी: यह संदेश नकली लॉटरी या इनाम धोखाधड़ी हो सकता है। बिना हिस्सा लिए मिले इनाम के लिए कोई फीस या आधार विवरण न भेजें।',
    actionEn: 'Ignore and delete unsolicited prize messages and block the sender.',
    actionHi: 'ऐसे बिना मांगे आए इनाम संदेशों को अनदेखा करें और भेजने वाले को ब्लॉक करें।',
  },
  trai_scam: {
    en: 'WARNING: This alert shows signs of a fake TRAI / police / "digital arrest" scam. Real authorities never threaten instant SIM cutoff or conduct video-call arrests.',
    hi: 'चेतावनी: यह संदेश नकली TRAI / पुलिस या "डिजिटल अरेस्ट" की धमकी जैसा लगता है। असली पुलिस या TRAI कभी वीडियो कॉल पर जांच या तुरंत सिम बंद की धमकी नहीं देते।',
    actionEn: 'Do not call unknown personal numbers or stay on intimidating video calls; report suspicious alerts on Sanchar Saathi Chakshu.',
    actionHi: 'किसी अनजान निजी नंबर या डराने वाली वीडियो कॉल पर बात न करें; संदिग्ध सूचना संचार साथी चक्षु पर रिपोर्ट करें।',
  },
  utility_scam: {
    en: 'WARNING: This message resembles a fake electricity disconnection scam. Utility boards never demand instant calls to personal mobile numbers or night bill updates.',
    hi: 'चेतावनी: यह संदेश नकली बिजली कनेक्शन काटने की धमकी जैसा है। बिजली विभाग कभी रात में किसी निजी मोबाइल नंबर पर कॉल या तुरंत भुगतान की मांग नहीं करता।',
    actionEn: 'Check your consumer bill directly on the official state electricity board website or consumer helpline.',
    actionHi: 'अपने बिजली बिल की स्थिति केवल आधिकारिक राज्य बिजली बोर्ड ऐप, वेबसाइट या रसीद पर दिए नंबर से जांचें।',
  },
  phishing_url: {
    en: 'WARNING: This message contains a suspicious link pattern that may lead to a fake login or payment page. Do not tap the link or enter credentials.',
    hi: 'चेतावनी: इस संदेश में संदिग्ध लिंक संकेत मिले हैं जो नकली वेबसाइट पर ले जा सकते हैं। लिंक पर क्लिक न करें और कोई पासवर्ड या OTP न डालें।',
    actionEn: 'Type official websites manually in your browser instead of opening forwarded links.',
    actionHi: 'फॉरवर्ड किए गए लिंक खोलने के बजाय ब्राउज़र में स्वयं आधिकारिक वेबसाइट का पता लिखकर खोलें।',
  },
  suspicious_general: {
    en: 'CAUTION: This message triggered suspicious scam indicators. Pause before acting and verify independently through trusted official contacts.',
    hi: 'सावधानी: इस संदेश में कुछ संदिग्ध संकेत मिले हैं। कोई भी कदम उठाने से पहले आधिकारिक माध्यम से स्वतंत्र पुष्टि करें।',
    actionEn: 'Never share OTP, UPI PIN, or passwords, and confirm requests with a trusted official channel.',
    actionHi: 'OTP, UPI PIN या पासवर्ड कभी साझा न करें और किसी भी अनुरोध की आधिकारिक चैनल से पुष्टि करें।',
  },
  unverified_offline: {
    en: 'CAUTION: Automated backend verification was unavailable or timed out. Never assume an unverified message or link is safe before confirming through official channels.',
    hi: 'सावधानी: बैकएंड जाँच उपलब्ध नहीं हो सकी या समय-सीमा समाप्त हुई। आधिकारिक माध्यम से पुष्टि किए बिना किसी भी असत्यापित संदेश या लिंक को सुरक्षित न मानें।',
    actionEn: 'Wait for live verification or check independently through the organization’s official website or helpline.',
    actionHi: 'लाइव जाँच की प्रतीक्षा करें या संबंधित संस्था की आधिकारिक वेबसाइट व हेल्पलाइन से स्वतंत्र पुष्टि करें।',
  },
  safe_general: {
    en: 'REMINDER: Local automated rules found no strong scam markers in this text, yet unexpected money or OTP requests should always be verified independently.',
    hi: 'सूचना: प्रारंभिक नियम जाँच में कोई बड़ा स्कैम संकेत नहीं मिला, फिर भी पैसे या OTP से जुड़े किसी भी अनजान अनुरोध की अलग से पुष्टि अवश्य करें।',
    actionEn: 'Always protect your OTP, PIN, and Aadhaar details, and use official bank apps directly.',
    actionHi: 'हमेशा अपना OTP, PIN और निजी जानकारी सुरक्षित रखें और सीधे आधिकारिक बैंक ऐप का ही उपयोग करें।',
  },
};

/**
 * Strips phone numbers, UPI IDs, OTP/PIN codes, bank/Aadhaar digit runs, and raw suspicious URLs
 * so family alerts never accidentally expose personal info or clickable phishing links.
 */
export function stripSensitiveEntitiesFromAlertText(text: string): string {
  return text
    .replace(/https?:\/\/[^\s]+/gi, '[link removed]')
    .replace(/\bwww\.[^\s]+/gi, '[link removed]')
    .replace(/\b[a-z0-9._-]{2,}@[a-z0-9.-]{2,}\b/gi, '[id removed]')
    .replace(/\b(?:otp|upi\s*pin|mpin|cvv|pin|code)\b(?:\s*(?:is|no\.?|:|=|-))?\s*\d{4,8}\b/gi, '[code removed]')
    .replace(/\b\d{4,8}\s+(?:is\s+(?:the\s+|your\s+)?)?(?:otp|upi\s*pin|mpin|cvv|pin|code)\b/gi, '[code removed]')
    .replace(/(?:\+?\d[\d\s-]{8,}\d)/g, '[number removed]')
    .trim();
}

export function buildFamilyAlertData(result: ScanResult, language: Language): FamilyAlertData {
  const isOfflineUnverifiedSafe =
    result.analysisSource === 'local_fallback' && result.verdict === 'SAFE';
  const effectiveVerdict: ScanResult['verdict'] = isOfflineUnverifiedSafe
    ? 'SUSPICIOUS'
    : result.verdict;
  const category = isOfflineUnverifiedSafe
    ? language === 'hi'
      ? 'असत्यापित · बैकएंड अनुपलब्ध'
      : 'Unverified · Backend Unavailable'
    : pickText(result.scamCategory, language);
  const verdictLabel =
    isOfflineUnverifiedSafe || result.scamCategoryKey === 'unverified_offline'
      ? language === 'hi'
        ? 'असत्यापित · ऑफ़लाइन'
        : 'UNVERIFIED · OFFLINE'
      : effectiveVerdict === 'DANGEROUS'
        ? language === 'hi'
          ? 'खतरनाक (DANGEROUS)'
          : 'DANGEROUS'
        : effectiveVerdict === 'SUSPICIOUS'
          ? language === 'hi'
            ? 'संदिग्ध (SUSPICIOUS)'
            : 'SUSPICIOUS'
          : language === 'hi'
            ? 'कम जोखिम (SAFE — सतर्क रहें)'
            : 'SAFE (Stay Alert)';

  const template = isOfflineUnverifiedSafe
    ? CATEGORY_WARNINGS.unverified_offline
    : (CATEGORY_WARNINGS[result.scamCategoryKey] ??
      (effectiveVerdict === 'SAFE'
        ? CATEGORY_WARNINGS.safe_general
        : CATEGORY_WARNINGS.suspicious_general));

  const sanitizedSignalTitles = result.ruleHits
    .slice(0, 2)
    .map((hit) => stripSensitiveEntitiesFromAlertText(pickText(hit.name, language)))
    .filter(Boolean);

  const mainReason =
    sanitizedSignalTitles.length > 0
      ? language === 'hi'
        ? `मुख्य संकेत: ${sanitizedSignalTitles.join(', ')}`
        : `Key warning signs: ${sanitizedSignalTitles.join(', ')}`
      : language === 'hi'
        ? 'मुख्य संकेत: कोई उच्च-जोखिम नियम सक्रिय नहीं हुआ (सावधानी हमेशा रखें)'
        : 'Key warning signs: No strong automated scam rule triggered (still verify requests)';

  const heuristicScoreLine =
    language === 'hi'
      ? `नियम-आधारित अनुमानित स्कोर: ${result.riskScore}/100 (संभावना प्रतिशत नहीं)`
      : `Heuristic Risk Score: ${result.riskScore}/100 (rule-based score, not % probability)`;

  const warningParagraph = pickText(template, language);
  const safetyAction = language === 'hi' ? template.actionHi : template.actionEn;
  const tagline =
    language === 'hi' ? 'पहले जाँच। फिर विश्वास।' : 'Pehle Jaanch. Phir Vishwas.';

  const helplineLine =
    language === 'hi'
      ? 'धोखाधड़ी होने पर तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।'
      : 'If money is lost or targeted, call 1930 promptly or report on cybercrime.gov.in.';

  const severityAssessment = resolveScanSeverity(result);
  const severityLabel = pickText(severityAssessment.label, language);

  const shareMessageText =
    language === 'hi'
      ? [
          `[SCAM KAVACH परिवार चेतावनी — ${tagline}]`,
          '',
          warningParagraph,
          '',
          `• गंभीरता स्तर: ${severityLabel}`,
          `• श्रेणी: ${category}`,
          `• निर्णय: ${verdictLabel}`,
          `• ${heuristicScoreLine}`,
          `• ${mainReason}`,
          `• सुरक्षा सलाह: ${safetyAction}`,
          `• सहायता: ${helplineLine}`,
        ].join('\n')
      : [
          `[SCAM KAVACH Family Alert — ${tagline}]`,
          '',
          warningParagraph,
          '',
          `• Severity Level: ${severityLabel}`,
          `• Category: ${category}`,
          `• Verdict: ${verdictLabel}`,
          `• ${heuristicScoreLine}`,
          `• ${mainReason}`,
          `• What to do: ${safetyAction}`,
          `• Help: ${helplineLine}`,
        ].join('\n');

  const privacyNotice =
    language === 'hi'
      ? 'गोपनीयता सुरक्षित: इस चेतावनी में आपका मूल संदेश, फ़ोन नंबर, लिंक या स्क्रीनशॉट शामिल नहीं है।'
      : 'Privacy Protected: Raw pasted text, phone numbers, suspicious URLs, and screenshots are excluded from this alert.';

  return {
    language,
    headerBrand: 'SCAM KAVACH',
    tagline,
    verdict: effectiveVerdict,
    verdictLabel,
    severity: severityAssessment.level,
    severityLabel,
    riskScore: result.riskScore,
    heuristicScoreLine,
    categoryLabel: category,
    mainReason,
    safetyAction,
    warningParagraph,
    shareMessageText,
    privacyNotice,
  };
}

export function buildWhatsAppShareUrl(messageText: string): string {
  const safeTrimmed = messageText.slice(0, 3500);
  return `https://api.whatsapp.com/send?text=${encodeURIComponent(safeTrimmed)}`;
}
