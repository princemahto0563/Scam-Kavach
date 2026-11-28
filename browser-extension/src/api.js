export const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000';
export const DEFAULT_WEB_APP_URL = 'http://localhost:5173';

export const EXTENSION_COPY = {
  en: {
    tagline: 'Pehle Jaanch. Phir Vishwas.',
    privacyNote: 'Manual check only: reads the active tab URL only after you click.',
    checkBtn: 'Check Current Website',
    checkingBtn: 'Checking...',
    idleHint: 'Click above to inspect the current browser tab URL using SCAM KAVACH without saving your browsing history.',
    openReportBtn: 'Open Full Investigation Report',
    unableTitle: 'Unable to check right now',
    unableBody:
      'Could not reach the configured SCAM KAVACH backend. Verify your backend server or Settings URL. Never treat an unchecked website as SAFE.',
    invalidTabTitle: 'This tab cannot be checked',
    invalidTabBody: 'Only standard http:// or https:// web pages within 2000 characters can be inspected.',
    dangerousWarning:
      'Warning: Risk signals detected. Do not enter OTP, UPI PIN, passwords, card details, or personal information on this page.',
    suspiciousWarning:
      'Caution: Suspicious patterns found. Verify through the organization’s official website or helpline before acting.',
    safeNote:
      'No known rule triggers fired for this URL, but always verify the domain spelling and sender before transacting.',
    scoreLabel: 'Rule Risk Score',
    categoryLabel: 'Category',
    rulesLabel: 'Signals matched',
    severityLabels: {
      HIGH: 'HIGH SEVERITY',
      MEDIUM: 'MEDIUM SEVERITY',
      LOW: 'LOW SEVERITY',
      UNKNOWN: 'UNKNOWN SEVERITY',
      UNAVAILABLE: 'UNAVAILABLE',
    },
    scoreCaveat: 'Heuristic rule score (not fraud probability or guarantee)',
    settingsSummary: 'Backend & App URL Settings',
    apiLabel: 'Backend API Base URL',
    webLabel: 'SCAM KAVACH Web App URL',
    saveSettings: 'Save Settings',
    resetSettings: 'Reset Defaults',
    settingsSaved: 'Settings saved locally in Chrome storage.',
    settingsInvalid: 'Enter a valid http:// (localhost) or https:// URL.',
    httpProdWarning:
      'Non-local HTTP URLs are insecure outside local development. Use HTTPS for hosted backends.',
    localDevNotice:
      'Connected to local dev URLs (localhost/127.0.0.1). Set HTTPS backend & web URLs in Settings for production.',
  },
  hi: {
    tagline: 'पहले जाँच। फिर विश्वास।',
    privacyNote: 'केवल आपकी अनुमति से: बटन दबाने के बाद ही वर्तमान टैब का URL जाँचा जाता है।',
    checkBtn: 'वर्तमान वेबसाइट जाँचें',
    checkingBtn: 'जाँच जारी है...',
    idleHint: 'बिना ब्राउज़िंग इतिहास सहेजे, वर्तमान वेबसाइट के लिंक की सुरक्षा जाँचने के लिए ऊपर क्लिक करें।',
    openReportBtn: 'पूरी जाँच रिपोर्ट खोलें',
    unableTitle: 'अभी जाँच नहीं हो सकी',
    unableBody:
      'कॉन्फ़िगर किया गया SCAM KAVACH बैकएंड उपलब्ध नहीं है। कृपया बैकएंड या Settings में URL जाँचें। अनदेखी साइट को कभी सुरक्षित न मानें।',
    invalidTabTitle: 'यह टैब जाँचा नहीं जा सकता',
    invalidTabBody: 'केवल 2000 अक्षरों तक के सामान्य http:// या https:// वेब पेज ही जाँचे जा सकते हैं।',
    dangerousWarning:
      'चेतावनी: गंभीर जोखिम संकेत मिले हैं। इस पेज पर OTP, UPI PIN, पासवर्ड या बैंक विवरण बिल्कुल न डालें।',
    suspiciousWarning:
      'सावधानी: संदिग्ध संकेत मिले हैं। आगे बढ़ने से पहले आधिकारिक वेबसाइट या हेल्पलाइन से पुष्टि करें।',
    safeNote:
      'इस लिंक में ज्ञात स्कैम नियम नहीं मिले, फिर भी भुगतान या लॉगिन से पहले डोमेन नाम ध्यान से जाँचें।',
    scoreLabel: 'जोखिम स्कोर',
    categoryLabel: 'श्रेणी',
    rulesLabel: 'पहचाने गए संकेत',
    severityLabels: {
      HIGH: 'उच्च जोखिम (HIGH)',
      MEDIUM: 'मध्यम जोखिम (MEDIUM)',
      LOW: 'कम जोखिम (LOW)',
      UNKNOWN: 'अज्ञात (UNKNOWN)',
      UNAVAILABLE: 'अनुपलब्ध (UNAVAILABLE)',
    },
    scoreCaveat: 'नियम-आधारित अनुमानित स्कोर (संभावना प्रतिशत या सुरक्षा गारंटी नहीं)',
    settingsSummary: 'बैकएंड और ऐप URL सेटिंग्स',
    apiLabel: 'बैकएंड API बेस URL',
    webLabel: 'SCAM KAVACH वेब ऐप URL',
    saveSettings: 'सेटिंग्स सहेजें',
    resetSettings: 'डिफ़ॉल्ट रीसेट करें',
    settingsSaved: 'सेटिंग्स Chrome में स्थानीय रूप से सहेजी गईं।',
    settingsInvalid: 'मान्य http:// (localhost) या https:// URL दर्ज करें।',
    httpProdWarning:
      'लोकल डेवलपमेंट के बाहर बिना HTTPS का URL असुरक्षित है। लाइव बैकएंड के लिए HTTPS का उपयोग करें।',
    localDevNotice:
      'अभी लोकल डेवलपमेंट URL (localhost/127.0.0.1) सेट है। लाइव उपयोग के लिए Settings में HTTPS URL दर्ज करें।',
  },
};

export function normalizeEndpointUrl(rawUrl, fallbackUrl = '') {
  if (typeof rawUrl !== 'string') {
    return fallbackUrl;
  }
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return fallbackUrl;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return fallbackUrl;
    }
    if (parsed.username || parsed.password) {
      return fallbackUrl;
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return fallbackUrl;
  }
}

export function isInsecureNonLocalHttp(urlString) {
  try {
    const parsed = new URL(urlString);
    return (
      parsed.protocol === 'http:' &&
      parsed.hostname !== 'localhost' &&
      parsed.hostname !== '127.0.0.1'
    );
  } catch {
    return false;
  }
}

export function isLocalDevEndpoint(urlString) {
  try {
    const parsed = new URL(urlString);
    return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

export function validateInspectableTabUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, reason: 'empty' };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2000) {
    return { ok: false, reason: 'too_long' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: 'unsupported_scheme' };
    }
    return { ok: true, url: trimmed };
  } catch {
    return { ok: false, reason: 'malformed' };
  }
}

export function buildReportDeepLink(webAppBaseUrl, checkedUrl, language = 'en') {
  const base = normalizeEndpointUrl(webAppBaseUrl, DEFAULT_WEB_APP_URL);
  const lang = language === 'hi' ? 'hi' : 'en';
  return `${base}/?inspect=${encodeURIComponent(checkedUrl)}&lang=${lang}#analyze`;
}

const EXTENSION_HIGH_OVERRIDE_RULES = new Set([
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

const VALID_SEVERITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN', 'UNAVAILABLE']);

export function resolveExtensionSeverity(payload, isMixedEvidence, lang = 'en') {
  const safeLang = lang === 'hi' ? 'hi' : 'en';
  const copy = EXTENSION_COPY[safeLang];
  const backendLevel = payload && payload.severity && payload.severity.level;
  if (typeof backendLevel === 'string' && VALID_SEVERITIES.has(backendLevel)) {
    return {
      level: backendLevel,
      label:
        (payload.severity.label && payload.severity.label[safeLang]) ||
        copy.severityLabels[backendLevel],
      guidance:
        (payload.severity.guidance && payload.severity.guidance[safeLang]) || '',
    };
  }

  const hits = Array.isArray(payload && payload.ruleHits) ? payload.ruleHits : [];
  const hitIds = new Set(hits.map((h) => h && h.id).filter(Boolean));
  const hasOverride = hits.some((h) => h && EXTENSION_HIGH_OVERRIDE_RULES.has(h.id));
  const fakeKycHighCombo =
    payload &&
    payload.scamCategoryKey === 'fake_kyc' &&
    (hitIds.has('urgent-block-window') || hitIds.has('url-credential-path'));
  const score = typeof (payload && payload.riskScore) === 'number' ? payload.riskScore : 0;
  const verdict = payload && payload.verdict;
  const mlStatusVal = payload && payload.mlStatus && payload.mlStatus.status;
  const msgStatusVal =
    payload && payload.mlStatus && payload.mlStatus.messageModel && payload.mlStatus.messageModel.status;

  let level = 'LOW';
  if (verdict === 'DANGEROUS' || hasOverride || fakeKycHighCombo || score >= 50) {
    level = 'HIGH';
  } else if (verdict === 'SUSPICIOUS' || hits.length > 0 || score >= 18) {
    level = 'MEDIUM';
  } else if (
    isMixedEvidence ||
    mlStatusVal === 'unavailable' ||
    mlStatusVal === 'pending_training' ||
    msgStatusVal === 'unsupported_script'
  ) {
    level = 'UNKNOWN';
  }

  return {
    level,
    label: copy.severityLabels[level],
    guidance: '',
  };
}

export async function checkWebsiteUrl({
  tabUrl,
  apiBaseUrl = DEFAULT_API_BASE_URL,
  language = 'en',
  fetchImpl = fetch,
  timeoutMs = 65000,
}) {
  const lang = language === 'hi' ? 'hi' : 'en';
  const copy = EXTENSION_COPY[lang];
  const validated = validateInspectableTabUrl(tabUrl);
  if (!validated.ok) {
    return {
      ok: false,
      errorKind: 'invalid_tab',
      severityLevel: 'UNAVAILABLE',
      severityLabel: copy.severityLabels.UNAVAILABLE,
      title: copy.invalidTabTitle,
      message: copy.invalidTabBody,
    };
  }

  const base = normalizeEndpointUrl(apiBaseUrl, '');
  if (!base) {
    return {
      ok: false,
      errorKind: 'invalid_config',
      severityLevel: 'UNAVAILABLE',
      severityLabel: copy.severityLabels.UNAVAILABLE,
      title: copy.unableTitle,
      message: copy.unableBody,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(`${base}/api/v1/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        input: validated.url,
        language: lang,
        saveToHistory: false,
      }),
      signal: controller.signal,
    });

    if (!response.ok) {
      return {
        ok: false,
        errorKind: 'http',
        status: response.status,
        severityLevel: 'UNAVAILABLE',
        severityLabel: copy.severityLabels.UNAVAILABLE,
        title: copy.unableTitle,
        message: copy.unableBody,
      };
    }

    const payload = await response.json();
    const verdict = payload && payload.verdict;
    const validVerdict = verdict === 'SAFE' || verdict === 'SUSPICIOUS' || verdict === 'DANGEROUS';
    if (
      !validVerdict ||
      typeof payload.riskScore !== 'number' ||
      !Number.isFinite(payload.riskScore) ||
      !payload.summary ||
      typeof payload.summary[lang] !== 'string'
    ) {
      return {
        ok: false,
        errorKind: 'invalid_response',
        severityLevel: 'UNAVAILABLE',
        severityLabel: copy.severityLabels.UNAVAILABLE,
        title: copy.unableTitle,
        message: copy.unableBody,
      };
    }

    const firstAction =
      Array.isArray(payload.recommendedActions) && payload.recommendedActions.length > 0
        ? payload.recommendedActions[0][lang] || payload.recommendedActions[0].en || ''
        : '';

    const evidence = payload.evidenceAssessment;
    const isMixedEvidence =
      evidence &&
      typeof evidence.status === 'string' &&
      evidence.status === 'mixed_evidence';
    const mixedNote =
      isMixedEvidence && evidence.headline && typeof evidence.headline[lang] === 'string'
        ? `${evidence.headline[lang]} — ${(evidence.explanation && evidence.explanation[lang]) || ''}`.trim()
        : '';

    const severity = resolveExtensionSeverity(payload, Boolean(isMixedEvidence), lang);

    return {
      ok: true,
      url: validated.url,
      verdict,
      severityLevel: severity.level,
      severityLabel: severity.label,
      severityGuidance: severity.guidance,
      scoreCaveat: copy.scoreCaveat,
      isMixedEvidence: Boolean(isMixedEvidence),
      mixedEvidenceNote: mixedNote,
      riskScore: Math.round(payload.riskScore),
      category:
        payload.scamCategory && typeof payload.scamCategory[lang] === 'string'
          ? payload.scamCategory[lang]
          : payload.scamCategoryKey || 'URL Inspection',
      summary: payload.summary[lang],
      ruleCount: Array.isArray(payload.ruleHits) ? payload.ruleHits.length : 0,
      recommendedAction: firstAction,
    };
  } catch {
    return {
      ok: false,
      errorKind: 'unavailable',
      severityLevel: 'UNAVAILABLE',
      severityLabel: copy.severityLabels.UNAVAILABLE,
      title: copy.unableTitle,
      message: copy.unableBody,
    };
  } finally {
    clearTimeout(timer);
  }
}
