import type {
  EvidenceAssessment,
  LocalizedText,
  MlClassificationStatus,
  OcrScanResponse,
  RiskLevel,
  RuleHit,
  ScanResult,
  SeverityAssessment,
  SeverityLevel,
} from '../types/scan.ts';

/**
 * Centralized high-risk rule IDs whose presence elevates severity to HIGH
 * even when aggregate heuristic score appears moderate (e.g., 28-49).
 * Matches backend/app/core/risk_severity.py identically.
 */
export const HIGH_SEVERITY_OVERRIDE_RULE_IDS: ReadonlySet<string> = new Set([
  'upi-pin-collect-trap',
  'otp-credential-ask',
  'fee-advance-trap',
  'qr-prize-trap',
  'digital-arrest-coercion',
  'url-apk-download',
  'url-brand-impersonation',
  'url-typosquatting',
  'url-punycode',
  'url-ip-host',
  'url-internal-ssrf-target',
]);

export const HEURISTIC_SCORE_CAVEAT: LocalizedText = {
  en: 'Heuristic score reflects weighted rule triggers (0–96), not fraud probability or a safety guarantee.',
  hi: 'यह नियम-आधारित अनुमानित स्कोर (0–96) है, धोखाधड़ी की संभावना प्रतिशत या सुरक्षा की गारंटी नहीं।',
};

export const SEVERITY_COPY: Record<
  SeverityLevel,
  {
    label: LocalizedText;
    explanation: LocalizedText;
    guidance: LocalizedText;
  }
> = {
  HIGH: {
    label: { en: 'HIGH SEVERITY', hi: 'उच्च जोखिम (HIGH)' },
    explanation: {
      en: 'Strong scam indicators such as fake KYC, credential/OTP theft, UPI/fee payment traps, malware links, or domain spoofing were detected.',
      hi: 'नकली KYC, OTP/पिन चोरी, UPI/अग्रिम शुल्क जाल, संदिग्ध APK या नकली डोमेन जैसे गंभीर स्कैम संकेत मिले हैं।',
    },
    guidance: {
      en: 'Do not tap links, install files, or enter OTP, UPI PIN, or passwords. Verify only via official apps or call 1930 if money or credentials were exposed.',
      hi: 'किसी लिंक पर क्लिक न करें, फ़ाइल इंस्टॉल न करें और OTP, UPI PIN या पासवर्ड न डालें। केवल आधिकारिक ऐप से पुष्टि करें; नुकसान होने पर 1930 पर कॉल करें।',
    },
  },
  MEDIUM: {
    label: { en: 'MEDIUM SEVERITY', hi: 'मध्यम जोखिम (MEDIUM)' },
    explanation: {
      en: 'Suspicious cues or unverified patterns require independent confirmation before you trust this sender or URL.',
      hi: 'संदिग्ध संकेत या अपुष्ट पैटर्न मिले हैं—आगे बढ़ने से पहले प्रेषक और वेबसाइट की स्वतंत्र पुष्टि आवश्यक है।',
    },
    guidance: {
      en: "Pause and verify independently using an official website typed manually or your bank's printed helpline number before responding or paying.",
      hi: 'रुकें और प्रतिक्रिया या भुगतान करने से पहले आधिकारिक वेबसाइट खुद टाइप करके या बैंक के आधिकारिक हेल्पलाइन नंबर से पुष्टि करें।',
    },
  },
  LOW: {
    label: { en: 'LOW SEVERITY', hi: 'कम जोखिम संकेत (LOW)' },
    explanation: {
      en: 'No known scam rule triggers were matched in this verified check, though scammers constantly invent unseen phrasing.',
      hi: 'इस सत्यापित जाँच में कोई ज्ञात स्कैम नियम नहीं मिला, फिर भी नए या अज्ञात तरीकों से सतर्क रहना आवश्यक है।',
    },
    guidance: {
      en: 'Low risk is not zero risk: double-check the exact sender address, domain spelling, and never share OTP, PIN, or passwords.',
      hi: 'कम संकेत का अर्थ पूर्ण सुरक्षा नहीं है: प्रेषक और डोमेन की वर्तनी ध्यान से जाँचें और OTP, PIN या पासवर्ड कभी साझा न करें।',
    },
  },
  UNKNOWN: {
    label: { en: 'UNKNOWN SEVERITY', hi: 'अज्ञात जोखिम (UNKNOWN)' },
    explanation: {
      en: 'Verification is incomplete (unsupported script, mixed rule/ML signals, or unavailable live ML verification). Cannot confirm as LOW risk.',
      hi: 'जाँच अधूरी है (असमर्थित लिपि, नियम व ML में मिश्रित संकेत, या लाइव ML अनुपलब्ध)। इसे कम जोखिम (LOW) नहीं माना जा सकता।',
    },
    guidance: {
      en: "Treat unverified messages cautiously: confirm directly via the organization's known official app, website, or customer care before taking any action.",
      hi: 'असत्यापित संदेश को सुरक्षित न मानें: कोई भी कदम उठाने से पहले आधिकारिक ऐप, वेबसाइट या कस्टमर केयर से सीधी पुष्टि करें।',
    },
  },
  UNAVAILABLE: {
    label: { en: 'SEVERITY UNAVAILABLE', hi: 'जोखिम स्तर अनुपलब्ध (UNAVAILABLE)' },
    explanation: {
      en: 'Scan evaluation failed, timed out, or lacked readable input. No risk classification could be completed.',
      hi: 'स्कैन विश्लेषण पूरा नहीं हो सका या पढ़ने योग्य सामग्री नहीं मिली। सुरक्षित मानकर आगे न बढ़ें।',
    },
    guidance: {
      en: 'Retry verification once backend connectivity or clear readable text is restored. Never assume an unchecked link or message is safe.',
      hi: 'कनेक्शन या स्पष्ट पाठ उपलब्ध होने पर पुनः जाँच करें। अनदेखे लिंक या संदेश को कभी सुरक्षित न मानें।',
    },
  },
};

function buildSeverityAssessment(params: {
  level: SeverityLevel;
  rationale: LocalizedText;
  overrideTriggered: boolean;
  overrideRuleIds?: string[];
}): SeverityAssessment {
  const copy = SEVERITY_COPY[params.level];
  return {
    level: params.level,
    label: copy.label,
    explanation: copy.explanation,
    guidance: copy.guidance,
    rationale: params.rationale,
    scoreCaveat: HEURISTIC_SCORE_CAVEAT,
    overrideTriggered: params.overrideTriggered,
    overrideRuleIds: params.overrideRuleIds ?? [],
  };
}

export function computeRiskSeverity(params: {
  verdict: RiskLevel;
  riskScore: number;
  scamCategoryKey: string;
  ruleHits: RuleHit[];
  mlStatus?: MlClassificationStatus | null;
  evidenceAssessment?: EvidenceAssessment | null;
  isLocalFallback?: boolean;
  analysisError?: boolean;
}): SeverityAssessment {
  const {
    verdict,
    riskScore,
    scamCategoryKey,
    ruleHits,
    mlStatus = null,
    evidenceAssessment = null,
    isLocalFallback = false,
    analysisError = false,
  } = params;

  if (analysisError) {
    return buildSeverityAssessment({
      level: 'UNAVAILABLE',
      rationale: {
        en: 'Analysis did not complete safely due to an error or unreadable input.',
        hi: 'त्रुटि या अस्पष्ट इनपुट के कारण जाँच सुरक्षित रूप से पूरी नहीं हो सकी।',
      },
      overrideTriggered: false,
    });
  }

  const isUnverifiedOfflinePlaceholder =
    isLocalFallback && scamCategoryKey === 'unverified_offline' && ruleHits.length === 0;

  if (isUnverifiedOfflinePlaceholder) {
    return buildSeverityAssessment({
      level: 'UNKNOWN',
      rationale: {
        en: 'Backend unreachable: browser fallback rules found no triggers, but live ML and backend checks could not run.',
        hi: 'बैकएंड अनुपलब्ध है: ब्राउज़र नियमों में कोई संकेत नहीं मिला, लेकिन लाइव ML जाँच पूरी नहीं हो सकी।',
      },
      overrideTriggered: false,
    });
  }

  const hitIds = new Set(ruleHits.map((r) => r.id));
  const matchedOverrideIds = Array.from(hitIds)
    .filter((id) => HIGH_SEVERITY_OVERRIDE_RULE_IDS.has(id))
    .sort();
  const fakeKycHighCombo =
    scamCategoryKey === 'fake_kyc' &&
    (hitIds.has('urgent-block-window') || hitIds.has('url-credential-path'));

  if (verdict === 'DANGEROUS') {
    return buildSeverityAssessment({
      level: 'HIGH',
      rationale: {
        en: `Mapped to HIGH because overall verdict is DANGEROUS (heuristic score ${riskScore}/96).`,
        hi: `समग्र निर्णय DANGEROUS (नियम स्कोर ${riskScore}/96) होने के कारण इसे उच्च जोखिम (HIGH) श्रेणी में रखा गया है।`,
      },
      overrideTriggered:
        riskScore < 58 && (matchedOverrideIds.length > 0 || ruleHits.length >= 2),
      overrideRuleIds: matchedOverrideIds,
    });
  }

  if (matchedOverrideIds.length > 0 || fakeKycHighCombo) {
    const overrideLabels =
      matchedOverrideIds.length > 0 ? matchedOverrideIds.join(', ') : scamCategoryKey;
    return buildSeverityAssessment({
      level: 'HIGH',
      rationale: {
        en: `High-risk rule override applied (${overrideLabels}): credential, payment, KYC, malware, or impersonation indicators elevate severity to HIGH despite moderate rule score (${riskScore}/96).`,
        hi: `उच्च-जोखिम नियम ओवरराइड लागू (${overrideLabels}): मध्यम स्कोर (${riskScore}/96) होने के बावजूद OTP/भुगतान/KYC/इंपर्सनेशन संकेतों के कारण स्तर उच्च (HIGH) रखा गया है।`,
      },
      overrideTriggered: true,
      overrideRuleIds: matchedOverrideIds,
    });
  }

  if (riskScore >= 50) {
    return buildSeverityAssessment({
      level: 'HIGH',
      rationale: {
        en: `Mapped to HIGH by calibrated score threshold (${riskScore}/96 >= 50).`,
        hi: `नियम स्कोर ${riskScore}/96 (>= 50) होने के कारण उच्च जोखिम (HIGH) निर्धारित किया गया।`,
      },
      overrideTriggered: false,
    });
  }

  if (verdict === 'SUSPICIOUS' || ruleHits.length > 0 || riskScore >= 18) {
    return buildSeverityAssessment({
      level: 'MEDIUM',
      rationale: {
        en: `Mapped to MEDIUM with suspicious rule indicators (heuristic score ${riskScore}/96).`,
        hi: `संदिग्ध संकेतों और स्कोर (${riskScore}/96) के आधार पर मध्यम जोखिम (MEDIUM) निर्धारित किया गया।`,
      },
      overrideTriggered: false,
    });
  }

  const msgSub = mlStatus?.messageModel ?? null;
  const urlSub = mlStatus?.urlModel ?? null;

  if (
    isLocalFallback ||
    (mlStatus !== null &&
      (mlStatus.status === 'unavailable' || mlStatus.status === 'pending_training'))
  ) {
    return buildSeverityAssessment({
      level: 'UNKNOWN',
      rationale: {
        en: 'Live ML verification is unavailable; zero rule hits alone do not guarantee LOW severity.',
        hi: 'लाइव ML सत्यापन अनुपलब्ध है; केवल नियम न मिलने पर इसे सुरक्षित (LOW) नहीं माना जा सकता।',
      },
      overrideTriggered: false,
    });
  }

  if (
    evidenceAssessment?.status === 'unsupported_script' ||
    msgSub?.status === 'unsupported_script'
  ) {
    return buildSeverityAssessment({
      level: 'UNKNOWN',
      rationale: {
        en: 'Devanagari script is unsupported by the English/Hinglish ML model and zero regex rules fired; remains UNKNOWN.',
        hi: 'देवनागरी लिपि वर्तमान ML मॉडल द्वारा जाँची नहीं जाती और कोई नियम नहीं मिला; इसलिए स्थिति अज्ञात (UNKNOWN) है।',
      },
      overrideTriggered: false,
    });
  }

  if (
    evidenceAssessment?.status === 'mixed_evidence' ||
    (urlSub?.status === 'active' &&
      (urlSub.prediction === 'SUSPICIOUS' || urlSub.prediction === 'DANGEROUS')) ||
    (msgSub?.status === 'active' &&
      (msgSub.prediction === 'SUSPICIOUS' || msgSub.prediction === 'DANGEROUS'))
  ) {
    return buildSeverityAssessment({
      level: 'UNKNOWN',
      rationale: {
        en: 'Mixed evidence: deterministic rules matched no scam trigger, but statistical ML flagged potential risk; remains UNKNOWN pending verification.',
        hi: 'मिश्रित संकेत: नियमों में स्पष्ट ट्रिगर नहीं मिला लेकिन ML मॉडल ने संभावित जोखिम जताया है; स्वतंत्र पुष्टि तक स्थिति अज्ञात (UNKNOWN) है।',
      },
      overrideTriggered: false,
    });
  }

  return buildSeverityAssessment({
    level: 'LOW',
    rationale: {
      en: 'Mapped to LOW: zero rule triggers matched and active checks reported no scam signals.',
      hi: 'कम जोखिम (LOW): सक्रिय जाँच में कोई ज्ञात स्कैम नियम या जोखिम संकेत नहीं मिला।',
    },
    overrideTriggered: false,
  });
}

export function resolveScanSeverity(result: ScanResult): SeverityAssessment {
  if (result.severity) {
    return result.severity;
  }
  return computeRiskSeverity({
    verdict: result.verdict,
    riskScore: result.riskScore,
    scamCategoryKey: result.scamCategoryKey,
    ruleHits: result.ruleHits,
    mlStatus: result.mlStatus,
    evidenceAssessment: result.evidenceAssessment ?? null,
    isLocalFallback: result.analysisSource === 'local_fallback',
  });
}

export function deriveErrorSeverityAssessment(reason?: LocalizedText): SeverityAssessment {
  return buildSeverityAssessment({
    level: 'UNAVAILABLE',
    rationale: reason ?? {
      en: 'Verification request could not complete. Status stays UNAVAILABLE rather than defaulting to LOW.',
      hi: 'सत्यापन अनुरोध पूरा नहीं हो सका। सुरक्षा के लिए स्थिति UNAVAILABLE रखी गई है।',
    },
    overrideTriggered: false,
  });
}

export function deriveOcrPreScanSeverityAssessment(ocr: OcrScanResponse): SeverityAssessment {
  const hasAnySignal =
    ocr.containsPaymentQr || ocr.detectedUrls.length > 0 || ocr.detectedUpiIds.length > 0;
  if (!ocr.extractedText.trim() && ocr.qrDecodeStatus === 'unreadable') {
    return buildSeverityAssessment({
      level: 'UNAVAILABLE',
      rationale: {
        en: 'No readable text extracted and QR code appeared blurry or unreadable; run manual text scan.',
        hi: 'छवि से स्पष्ट पाठ या QR पढ़ा नहीं जा सका; कृपया दिखाई देने वाला पाठ टाइप करके जाँचें।',
      },
      overrideTriggered: false,
    });
  }
  if (!ocr.extractedText.trim() && !hasAnySignal) {
    return buildSeverityAssessment({
      level: 'UNKNOWN',
      rationale: {
        en: 'No readable text or QR payload detected yet. Type visible details below before assessing risk.',
        hi: 'छवि में कोई स्पष्ट टेक्स्ट या QR डेटा नहीं मिला। जोखिम जानने के लिए नीचे विवरण दर्ज करें।',
      },
      overrideTriggered: false,
    });
  }
  return buildSeverityAssessment({
    level: 'UNKNOWN',
    rationale: {
      en: 'OCR / QR extraction complete — click Scan to evaluate scam severity across rules and ML.',
      hi: 'OCR / QR पाठ निकाला गया — नियम और ML से जोखिम स्तर तय करने के लिए स्कैन चलाएँ।',
    },
    overrideTriggered: false,
  });
}
