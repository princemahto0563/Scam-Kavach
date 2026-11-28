import type {
  DomainIntelResponse,
  Language,
  OcrScanResponse,
  QrDecodedItem,
  RiskLevel,
  ScanResult,
  SeverityLevel,
} from '../types/scan.ts';
import { getEffectiveDisplayVerdict, isUnverifiedFallbackResult } from './historyState.ts';
import { pickText } from '../data/translations.ts';
import { resolveScanSeverity } from './riskSeverity.ts';

export interface OcrEvidenceContext {
  sourceText: string;
  ocrResult: OcrScanResponse;
}

export type DomainIntelLookupMap = Record<string, DomainIntelResponse>;

export interface ReportExtractedEntities {
  urls: string[];
  phonesRaw: string[];
  phonesMasked: string[];
  upiIdsRaw: string[];
  upiIdsMasked: string[];
  qrPayloads: QrDecodedItem[];
}

export interface ReportFindingItem {
  phrase: string;
  categoryLabel: string;
  whySuspicious: string;
  severity: 'high' | 'medium';
}

export interface ReportDomainIntelItem {
  domain: string;
  statusNote: string;
  ageDays: number | null;
  createdAt: string | null;
  registrar: string | null;
  isLookalike: boolean;
  officialDomain: string | null;
  hasPunycode: boolean;
  hasUnicodeHomograph: boolean;
  punycodeDecoded: string | null;
  explanation: string;
}

export interface ScamReportData {
  language: Language;
  headerBrand: string;
  headerTagline: string;
  generatedAtFormatted: string;
  scanTimestampFormatted: string;
  scanTimestampIso: string;
  verdict: RiskLevel;
  verdictLabel: string;
  severity: SeverityLevel;
  severityLabel: string;
  severityExplanation: string;
  severityGuidance: string;
  isUnverifiedFallback: boolean;
  riskScore: number;
  scamCategory: string;
  assessmentDisclaimer: string;
  privacyMode: 'masked' | 'unmasked_confirmed';
  privacyNotice: string;
  submittedMessage: string | null;
  submittedUrls: string[];
  extractedUrls: string[];
  extractedPhones: string[];
  extractedUpiIds: string[];
  ocrTranscript: string | null;
  ocrUsed: boolean;
  findings: ReportFindingItem[];
  domainFindings: ReportDomainIntelItem[];
  qrPayloads: Array<{
    format: string;
    content: string;
    isPaymentUri: boolean;
  }>;
  reportingGuidance: {
    portalUrl: string;
    helpline: string;
    immediateAdvice: string;
    preserveChecklist: string[];
    notSubmittedNotice: string;
  };
  complaintDraft: string;
}

const PHONE_MATCH_RE =
  /(?<!\d)(?:\+?91[\s.-]?|0)?[6-9](?:\d{9}|\d{4}[\s.-]\d{5}|\d{2}[\s.-]\d{3}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{3})(?!\d)/g;

const UPI_MATCH_RE =
  /\b([a-z0-9][a-z0-9._-]{1,62}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|fbl|kotak|indus|barodampay|sbi|icici|hdfc|axis|idfcbank|aubank|yesbank|airtel|jio|waicici|wahdfcbank|wasbi|postbank))\b/gi;

const LABELED_SECRET_CODE_RE =
  /\b(?:otp|upi\s*pin|mpin|cvv|pin|code)\b(?:\s*(?:is|no\.?|:|=|-))?\s*\d{4,8}\b/gi;

const CODE_BEFORE_LABEL_RE =
  /\b\d{4,8}\s+(?:is\s+(?:the\s+|your\s+)?)?(?:otp|upi\s*pin|mpin|cvv|pin|code)\b/gi;

const PASSWORD_ASSIGN_RE =
  /\b(?:password|passcode|passphrase|passwd|pwd|netbanking\s*(?:pin|id|password))\b\s*(?:is|no\.?|:|=|-)\s*\S{2,64}/gi;

const PASSWORD_INLINE_SECRET_RE =
  /\b(?:password|passcode|passphrase|passwd|pwd)\b\s+(?=[^\s]*(?:\d|[@#$%^&*_!]))\S{3,64}/gi;

const HINDI_SECRET_CODE_RE = /(?:ओटीपी|पिन|एमपिन|पासवर्ड)\s*(?:है|:|=|-)?\s*\S{3,48}/gi;

const LONG_DIGIT_ID_RE = /(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?(?!\d)/g;

export function maskPhoneValue(raw: string): string {
  const trimmed = raw.trim();
  if (/^\*+/.test(trimmed) || trimmed.includes('******')) {
    return trimmed;
  }
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 6) {
    return '******';
  }
  if (digits.length >= 12 && digits.startsWith('91')) {
    return `+91******${digits.slice(-4)}`;
  }
  return `******${digits.slice(-4)}`;
}

export function maskUpiValue(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0) {
    return '***@***';
  }
  const handle = trimmed.slice(0, atIdx);
  const psp = trimmed.slice(atIdx + 1);
  if (handle.includes('***')) {
    return `${handle}@${psp}`;
  }
  const prefix = handle.slice(0, Math.min(2, handle.length));
  return `${prefix}****@${psp}`;
}

/**
 * Masks phones, UPI IDs, OTP/PIN codes, and long digit sequences (Aadhaar/account/card-like runs)
 * while leaving structural URL text non-clickable and readable for evidence triage.
 */
export function maskSensitiveEvidenceText(text: string): string {
  return text
    .replace(UPI_MATCH_RE, (m) => maskUpiValue(m))
    .replace(PASSWORD_ASSIGN_RE, '[PASSWORD/SECRET MASKED]')
    .replace(PASSWORD_INLINE_SECRET_RE, '[PASSWORD/SECRET MASKED]')
    .replace(HINDI_SECRET_CODE_RE, '[SECRET MASKED]')
    .replace(LABELED_SECRET_CODE_RE, '[OTP/PIN MASKED]')
    .replace(CODE_BEFORE_LABEL_RE, '[OTP/PIN MASKED]')
    .replace(PHONE_MATCH_RE, (m) => maskPhoneValue(m))
    .replace(LONG_DIGIT_ID_RE, (m) => {
      const digits = m.replace(/\D/g, '');
      return digits.length >= 12 ? `XXXX-XXXX-${digits.slice(-4)}` : '[ID MASKED]';
    });
}

function dedupeStrings(items: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const clean = item.trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

export function extractReportEntities(
  result: ScanResult,
  ocrEvidence?: OcrEvidenceContext | null
): ReportExtractedEntities {
  const combinedSource = [result.input, ocrEvidence?.ocrResult.extractedText ?? '']
    .filter(Boolean)
    .join('\n');

  const urlCandidates = [
    ...result.urlAnatomyList.map((u) => u.rawUrl),
    ...(ocrEvidence?.ocrResult.detectedUrls ?? []),
    ...(ocrEvidence?.ocrResult.qrPayloads.flatMap((q) => q.extractedUrls) ?? []),
  ];
  const urls = dedupeStrings(urlCandidates);

  const rawPhones = dedupeStrings(combinedSource.match(PHONE_MATCH_RE) ?? []);
  const maskedPhonesFromOcr = ocrEvidence?.ocrResult.detectedPhonesMasked ?? [];
  const phonesMasked = dedupeStrings([
    ...rawPhones.map(maskPhoneValue),
    ...maskedPhonesFromOcr.map(maskPhoneValue),
  ]);

  const rawUpis = dedupeStrings([
    ...(combinedSource.match(UPI_MATCH_RE) ?? []).map((u) => u.toLowerCase()),
    ...(ocrEvidence?.ocrResult.detectedUpiIds ?? []).map((u) => u.toLowerCase()),
  ]);
  const upiIdsMasked = dedupeStrings(rawUpis.map(maskUpiValue));

  const qrPayloads = ocrEvidence?.ocrResult.qrPayloads ?? [];

  return {
    urls,
    phonesRaw: rawPhones,
    phonesMasked,
    upiIdsRaw: rawUpis,
    upiIdsMasked,
    qrPayloads,
  };
}

const MONTH_SHORT_EN = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

function buildReadableManualTimestamp(date: Date, timeZone?: string): string {
  // Always produce a readable fallback if Intl.DateTimeFormat is unavailable
  const isIstZone = timeZone === 'Asia/Kolkata' || timeZone === 'Asia/Calcutta';
  const shiftMinutes = isIstZone ? 330 : -date.getTimezoneOffset();
  const shifted = new Date(date.getTime() + shiftMinutes * 60_000);
  const dd = String(shifted.getUTCDate()).padStart(2, '0');
  const mon = MONTH_SHORT_EN[shifted.getUTCMonth()] ?? 'Jan';
  const yyyy = shifted.getUTCFullYear();
  const h24 = shifted.getUTCHours();
  const ampm = h24 >= 12 ? 'pm' : 'am';
  const h12 = String(h24 % 12 || 12).padStart(2, '0');
  const min = String(shifted.getUTCMinutes()).padStart(2, '0');
  const sec = String(shifted.getUTCSeconds()).padStart(2, '0');

  let tzAbbr = 'UTC';
  if (shiftMinutes === 330) {
    tzAbbr = 'IST';
  } else if (shiftMinutes !== 0) {
    const sign = shiftMinutes > 0 ? '+' : '-';
    const absM = Math.abs(shiftMinutes);
    const oh = String(Math.floor(absM / 60)).padStart(2, '0');
    const om = String(absM % 60).padStart(2, '0');
    tzAbbr = `UTC${sign}${oh}:${om}`;
  }
  return `${dd} ${mon} ${yyyy}, ${h12}:${min}:${sec} ${ampm} ${tzAbbr}`;
}

export function formatScanTimestampWithTimezone(
  iso: string | null | undefined,
  language: Language,
  timeZone?: string
): string {
  const raw = (iso ?? '').trim();
  if (!raw) {
    return language === 'hi' ? 'दिनांक उपलब्ध नहीं' : 'Timestamp unavailable';
  }

  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) {
    return language === 'hi'
      ? 'समय उपलब्ध नहीं (अमान्य दिनांक)'
      : 'Timestamp unavailable (invalid date)';
  }

  try {
    const resolvedTz =
      timeZone ?? Intl.DateTimeFormat().resolvedOptions().timeZone;
    const localized = new Intl.DateTimeFormat(language === 'hi' ? 'hi-IN' : 'en-IN', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true,
      timeZoneName: 'short',
      ...(timeZone ? { timeZone } : {}),
    }).format(date);

    if (
      (resolvedTz === 'Asia/Kolkata' || resolvedTz === 'Asia/Calcutta') &&
      /GMT\+5:30/i.test(localized)
    ) {
      return localized.replace(/GMT\+5:30/gi, 'IST');
    }
    return localized;
  } catch {
    return buildReadableManualTimestamp(date, timeZone);
  }
}

function normalizeHostKey(rawUrl: string): string {
  try {
    const withScheme = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return new URL(withScheme).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return rawUrl.toLowerCase();
  }
}

export function buildComplaintDraft(params: {
  language: Language;
  scanTimestampFormatted: string;
  verdictLabel: string;
  riskScore: number;
  scamCategory: string;
  submittedMessage: string | null;
  submittedUrls: string[];
  extractedPhones: string[];
  extractedUpiIds: string[];
  ocrUsed: boolean;
  ocrTranscript: string | null;
  domainFindings: ReportDomainIntelItem[];
}): string {
  const {
    language,
    scanTimestampFormatted,
    verdictLabel,
    riskScore,
    scamCategory,
    submittedMessage,
    submittedUrls,
    extractedPhones,
    extractedUpiIds,
    ocrUsed,
    ocrTranscript,
    domainFindings,
  } = params;

  const urlText = submittedUrls.length > 0 ? submittedUrls.join(', ') : null;
  const phoneText = extractedPhones.length > 0 ? extractedPhones.join(', ') : null;
  const upiText = extractedUpiIds.length > 0 ? extractedUpiIds.join(', ') : null;

  const domainNoteLine = domainFindings
    .map((d) => {
      if (d.ageDays !== null) {
        return language === 'hi'
          ? `${d.domain} (पंजीकरण आयु: ${d.ageDays} दिन${d.registrar ? `, रजिस्ट्रार: ${d.registrar}` : ''})`
          : `${d.domain} (Domain age: ${d.ageDays} days${d.registrar ? `, Registrar: ${d.registrar}` : ''})`;
      }
      return d.domain;
    })
    .join('; ');

  if (language === 'hi') {
    return [
      'सेवा में,',
      'साइबर अपराध रिपोर्टिंग प्रकोष्ठ / संबंधित बैंक सहायता टीम,',
      '',
      'विषय: संदिग्ध डिजिटल संदेश / लिंक से संबंधित सूचना एवं जांच अनुरोध',
      '',
      'महोदय/महोदया,',
      'मैं एक संदिग्ध संदेश / लिंक की जांच हेतु विवरण प्रस्तुत कर रहा/रही हूँ (यह प्रारंभिक स्वचालित जोखिम आकलन पर आधारित है, अंतिम कानूनी प्रमाण नहीं):',
      '',
      `- SCAM KAVACH जांच समय: ${scanTimestampFormatted}`,
      `- आकलन श्रेणी व जोखिम स्तर: ${scamCategory} | ${verdictLabel} (${riskScore}/100 नियम स्कोर)`,
      `- प्राप्त संदेश सामग्री: ${submittedMessage ?? '[उपलब्ध नहीं — केवल URL जांचा गया]'}`,
      `- संदिग्ध URL (खोला नहीं गया): ${urlText ?? '[कोई URL उपलब्ध नहीं]'}`,
      `- निकाले गए फ़ोन नंबर: ${phoneText ?? '[कोई फ़ोन नंबर नहीं मिला]'}`,
      `- निकाली गई UPI आईडी: ${upiText ?? '[कोई UPI आईडी नहीं मिली]'}`,
      ...(ocrUsed && ocrTranscript ? [`- स्क्रीनशॉट OCR पाठ: ${ocrTranscript}`] : []),
      ...(domainNoteLine ? [`- डोमेन विवरण: ${domainNoteLine}`] : []),
      '',
      'घटना से जुड़े अतिरिक्त विवरण (यदि लागू हो तो कृपया स्वयं भरें):',
      '- शिकायतकर्ता का नाम व संपर्क नंबर: [नहीं दिया गया — स्वयं भरें]',
      '- संदेश/कॉल प्राप्त होने की तिथि व समय: [नहीं दिया गया — स्वयं भरें]',
      '- प्रेषक का हेडर / व्हाट्सऐप खाता विवरण: [नहीं दिया गया — स्वयं भरें]',
      '- क्या लिंक खोला गया या OTP/PIN साझा किया गया: [नहीं दिया गया — हाँ/नहीं लिखें]',
      '- लेनदेन UTR / रेफरेंस नंबर व राशि (यदि पैसे कटे हों): [नहीं दिया गया / लागू नहीं]',
      '- संलग्न मूल साक्ष्य: [स्क्रीनशॉट, बैंक SMS अलर्ट व स्टेटमेंट स्वयं संलग्न करें]',
      '',
      'निवेदन है कि कृपया उपरोक्त विवरण की स्वतंत्र रूप से जांच कर आवश्यक कार्रवाई करें।',
      '',
      'भवदीय,',
      '[आपका नाम — स्वयं भरें]',
    ].join('\n');
  }

  return [
    'To,',
    'Cyber Crime Reporting Cell / Concerned Bank Fraud Desk,',
    '',
    'Subject: Request to review a suspected scam / phishing message or URL',
    '',
    'Respected Sir/Madam,',
    'I am submitting the details below regarding a suspicious message/URL for independent verification and necessary action (automated scan scores are preliminary risk indicators, not proof of fraud):',
    '',
    `- SCAM KAVACH Scan Timestamp: ${scanTimestampFormatted}`,
    `- Assessment Category & Signal: ${scamCategory} | ${verdictLabel} (${riskScore}/100 heuristic score)`,
    `- Submitted Message Text: ${submittedMessage ?? '[Not provided — URL-only inspection]'}`,
    `- Submitted / Extracted URLs (not opened): ${urlText ?? '[Not provided / none detected]'}`,
    `- Extracted Phone Numbers: ${phoneText ?? '[Not provided / none detected]'}`,
    `- Extracted UPI IDs: ${upiText ?? '[Not provided / none detected]'}`,
    ...(ocrUsed && ocrTranscript ? [`- Screenshot OCR Transcript: ${ocrTranscript}`] : []),
    ...(domainNoteLine ? [`- Domain Intelligence Observed: ${domainNoteLine}`] : []),
    '',
    'Additional Incident Details (please fill in only facts known to you; leave blank if N/A):',
    '- Complainant Name & Contact Details: [Not provided — enter manually]',
    '- Date & Time Received / Observed: [Not provided — enter manually]',
    '- Sender Number / SMS Header / Handle: [Not provided — enter manually]',
    '- Link Opened / Credentials Shared (Yes/No): [Not provided — specify]',
    '- Transaction UTR / Reference ID & Amount (if any): [Not provided / Not applicable]',
    '- Supporting Attachments: [Attach original screenshots, bank alerts, and statements manually]',
    '',
    'Kindly examine this submission independently and guide on appropriate preventive or investigative steps.',
    '',
    'Sincerely,',
    '[Your Name — enter manually]',
  ].join('\n');
}

export function buildScamReportData(params: {
  result: ScanResult;
  language: Language;
  includeUnmasked?: boolean;
  unmaskedConfirmed?: boolean;
  ocrEvidence?: OcrEvidenceContext | null;
  domainIntelByUrl?: DomainIntelLookupMap;
}): ScamReportData {
  const {
    result,
    language,
    includeUnmasked = false,
    unmaskedConfirmed = false,
    ocrEvidence = null,
    domainIntelByUrl = {},
  } = params;

  const allowUnmasked = includeUnmasked && unmaskedConfirmed;
  const unverifiedOffline = isUnverifiedFallbackResult(result);
  const effectiveVerdict = getEffectiveDisplayVerdict(result);

  const verdictLabel = unverifiedOffline
    ? language === 'hi'
      ? 'असत्यापित · ऑफ़लाइन फ़ॉलबैक'
      : 'UNVERIFIED · OFFLINE FALLBACK'
    : effectiveVerdict === 'DANGEROUS'
      ? language === 'hi'
        ? 'खतरनाक (DANGEROUS)'
        : 'DANGEROUS'
      : effectiveVerdict === 'SUSPICIOUS'
        ? language === 'hi'
          ? 'संदिग्ध (SUSPICIOUS)'
          : 'SUSPICIOUS'
        : language === 'hi'
          ? 'कम संकेत (SAFE — सतर्क रहें)'
          : 'SAFE (Low Risk Indicators)';

  const scamCategory = unverifiedOffline
    ? language === 'hi'
      ? 'असत्यापित · बैकएंड अनुपलब्ध'
      : 'Unverified · Backend Unavailable'
    : pickText(result.scamCategory, language);

  const scanTimestampFormatted = formatScanTimestampWithTimezone(result.timestamp, language);
  const generatedAtFormatted = formatScanTimestampWithTimezone(new Date().toISOString(), language);

  const entities = extractReportEntities(result, ocrEvidence);

  const maskOrRaw = (text: string): string =>
    allowUnmasked ? text : maskSensitiveEvidenceText(text);

  const submittedMessage =
    result.inputType === 'url'
      ? null
      : maskOrRaw(result.input);

  const ocrUsed = Boolean(
    ocrEvidence && ocrEvidence.sourceText.trim() === result.input.trim()
  );

  const ocrTranscript =
    ocrUsed && ocrEvidence?.ocrResult.extractedText
      ? maskOrRaw(ocrEvidence.ocrResult.extractedText)
      : null;

  const extractedPhones = allowUnmasked ? entities.phonesRaw : entities.phonesMasked;
  const extractedUpiIds = allowUnmasked ? entities.upiIdsRaw : entities.upiIdsMasked;

  const qrPayloads = ocrUsed
    ? entities.qrPayloads.map((q) => ({
        format: q.format,
        content: allowUnmasked ? q.rawContent : maskSensitiveEvidenceText(q.rawContent),
        isPaymentUri: q.isPaymentUri,
      }))
    : [];

  const findings: ReportFindingItem[] =
    result.annotations.length > 0
      ? result.annotations.map((ann) => ({
          phrase: maskOrRaw(ann.phrase),
          categoryLabel: pickText(ann.categoryLabel, language),
          whySuspicious: pickText(ann.whySuspicious, language),
          severity: ann.severity,
        }))
      : result.ruleHits.map((rule) => ({
          phrase: pickText(rule.name, language),
          categoryLabel: rule.source.toUpperCase(),
          whySuspicious: pickText(rule.explanation, language),
          severity: rule.severity === 'high' ? 'high' : 'medium',
        }));

  const domainFindings: ReportDomainIntelItem[] = result.urlAnatomyList.map((u) => {
    const host = u.subdomain
      ? `${u.subdomain}.${u.registeredDomain}.${u.tld}`
      : u.tld && !u.isIpHost
        ? `${u.registeredDomain}.${u.tld}`
        : u.registeredDomain;
    const intel =
      domainIntelByUrl[u.rawUrl] ??
      domainIntelByUrl[host] ??
      domainIntelByUrl[normalizeHostKey(u.rawUrl)];

    const rdapAvailable = intel?.rdap.status === 'available';

    const statusNote = rdapAvailable
      ? pickText(intel.rdap.note, language)
      : intel
        ? pickText(intel.rdap.note, language)
        : language === 'hi'
          ? 'डोमेन आयु/रजिस्ट्रार जाँच नहीं की गई या उपलब्ध नहीं है (कभी सुरक्षित न मानें)।'
          : 'Domain age/registrar was not queried or is unavailable (never treat missing data as safe).';

    const explanation = intel
      ? pickText(intel.lookalike.explanation, language)
      : u.legitimateDomain
        ? language === 'hi'
          ? `ब्रांड नकल संकेत (${u.impersonatedBrand ?? ''}); आधिकारिक साइट ${u.legitimateDomain} है।`
          : `Impersonation pattern (${u.impersonatedBrand ?? 'brand'}); official domain is ${u.legitimateDomain}.`
        : u.isPunycode
          ? language === 'hi'
            ? 'प्यूनीकोड (xn--) अक्षर एन्कोडिंग मिली — मिलते-जुलते नकली अक्षरों का जोखिम।'
            : 'Contains xn-- Punycode encoding commonly abused in homograph spoofing.'
          : language === 'hi'
            ? 'कोई ज्ञात ब्रांड प्रतिरूपण नहीं दिखा, फिर भी अपरिचित डोमेन स्वयं सत्यापित करें।'
            : 'No monitored brand look-alike matched automatically; still verify unfamiliar domains independently.';

    return {
      domain: host,
      statusNote,
      ageDays: rdapAvailable ? (intel.rdap.ageDays ?? null) : null,
      createdAt: rdapAvailable ? (intel.rdap.createdAt ?? null) : null,
      registrar: rdapAvailable ? (intel.rdap.registrar ?? null) : null,
      isLookalike: intel ? intel.lookalike.isLookalike : Boolean(u.legitimateDomain),
      officialDomain: intel?.lookalike.officialDomain ?? u.legitimateDomain ?? null,
      hasPunycode: intel?.lookalike.hasPunycode ?? u.isPunycode,
      hasUnicodeHomograph: intel?.lookalike.hasUnicodeHomograph ?? false,
      punycodeDecoded: intel?.lookalike.punycodeDecoded ?? null,
      explanation,
    };
  });

  const assessmentDisclaimer =
    language === 'hi'
      ? 'अस्वीकरण: यह SCAM KAVACH रिपोर्ट नियम और सांख्यिकीय संकेतों पर आधारित एक स्वचालित जोखिम आकलन है—यह धोखाधड़ी या अपराध का कानूनी प्रमाण नहीं है।'
      : 'Disclaimer: This SCAM KAVACH report is an automated risk assessment based on rule and statistical indicators—it is not standalone proof of fraud.';

  const privacyNotice = allowUnmasked
    ? language === 'hi'
      ? 'चेतावनी: आपकी स्पष्ट पुष्टि के बाद बिना मास्क किए फ़ोन नंबर, UPI आईडी और मूल पाठ शामिल किए गए हैं। यह रिपोर्ट केवल आपके ब्राउज़र में बनती है और सर्वर पर अपलोड या सहेजी नहीं जाती।'
      : 'Privacy Warning Active: Unmasked phone numbers, UPI IDs, and raw evidence are included per your explicit confirmation. Generated locally in your browser—never uploaded or saved to any server.'
    : language === 'hi'
      ? 'गोपनीयता सुरक्षा सक्रिय: डिफ़ॉल्ट रूप से फ़ोन नंबर, UPI आईडी और OTP/PIN कोड मास्क किए गए हैं। रिपोर्ट केवल आपके ब्राउज़र में बनती है और किसी सर्वर पर नहीं भेजी जाती।'
      : 'Privacy Masking Active: Phone numbers, UPI IDs, and OTP/PIN codes are masked by default. Reports are generated strictly in your browser and never uploaded or stored automatically.';

  const reportingGuidance = {
    portalUrl: 'https://cybercrime.gov.in',
    helpline: '1930',
    immediateAdvice:
      language === 'hi'
        ? 'वित्तीय साइबर धोखाधड़ी की स्थिति में तुरंत 1930 पर कॉल करें और https://cybercrime.gov.in पर रिपोर्ट दर्ज करें ताकि संदिग्ध लेनदेन को रोकने की संभावना बढ़े।'
        : 'For financial cyber fraud, call 1930 immediately and report on https://cybercrime.gov.in as soon as possible to maximize the chance of freezing disputed transfers.',
    preserveChecklist:
      language === 'hi'
        ? [
            'प्राप्त संदेश, चैट, कॉल लॉग या वेबसाइट के मूल स्क्रीनशॉट सुरक्षित रखें।',
            'बैंक लेनदेन संख्या (UTR / Reference ID), तारीख, समय और काटी गई राशि का रिकॉर्ड रखें।',
            'बैंक से आए SMS, ईमेल अलर्ट और खाता विवरण (statement) सहेज कर रखें।',
          ]
        : [
            'Preserve original screenshots of the message, chat thread, caller ID, or website.',
            'Keep exact transaction IDs (UTR / reference numbers), bank SMS/email notifications, and amounts.',
            'Record exact timestamps of when the message arrived, any link was opened, or payment occurred.',
          ],
    notSubmittedNotice:
      language === 'hi'
        ? 'महत्वपूर्ण: SCAM KAVACH ने यह रिपोर्ट आपकी ओर से कहीं सबमिट या दर्ज नहीं की है। आपको स्वयं आधिकारिक पोर्टल या बैंक माध्यम से शिकायत दर्ज करनी होगी।'
        : 'Important: SCAM KAVACH has NOT submitted this complaint to police, cybercrime.gov.in, or your bank. Submit manually through official channels after reviewing.',
  };

  const complaintDraft = buildComplaintDraft({
    language,
    scanTimestampFormatted,
    verdictLabel,
    riskScore: result.riskScore,
    scamCategory,
    submittedMessage,
    submittedUrls: entities.urls,
    extractedPhones,
    extractedUpiIds,
    ocrUsed,
    ocrTranscript,
    domainFindings,
  });

  const severityInfo = resolveScanSeverity(result);
  const severityLabel = pickText(severityInfo.label, language);
  const severityExplanation = pickText(severityInfo.explanation, language);
  const severityGuidance = pickText(severityInfo.guidance, language);

  return {
    language,
    headerBrand: 'SCAM KAVACH',
    headerTagline:
      language === 'hi' ? 'पहले जाँच। फिर विश्वास।' : 'Pehle Jaanch. Phir Vishwas.',
    generatedAtFormatted,
    scanTimestampFormatted,
    scanTimestampIso: result.timestamp,
    verdict: effectiveVerdict,
    verdictLabel,
    severity: severityInfo.level,
    severityLabel,
    severityExplanation,
    severityGuidance,
    isUnverifiedFallback: unverifiedOffline,
    riskScore: result.riskScore,
    scamCategory,
    assessmentDisclaimer,
    privacyMode: allowUnmasked ? 'unmasked_confirmed' : 'masked',
    privacyNotice,
    submittedMessage,
    submittedUrls: entities.urls,
    extractedUrls: entities.urls,
    extractedPhones,
    extractedUpiIds,
    ocrTranscript,
    ocrUsed,
    findings,
    domainFindings,
    qrPayloads,
    reportingGuidance,
    complaintDraft,
  };
}

export function buildPlainTextReportSummary(
  report: ScamReportData,
  editedComplaintDraft?: string
): string {
  const draft = editedComplaintDraft ?? report.complaintDraft;
  return [
    `${report.headerBrand} — ${report.headerTagline}`,
    `Scan Time: ${report.scanTimestampFormatted}`,
    `Severity: ${report.severityLabel} | Verdict: ${report.verdictLabel} (${report.riskScore}/100) | Category: ${report.scamCategory}`,
    `Guidance: ${report.severityGuidance}`,
    report.assessmentDisclaimer,
    `Privacy Mode: ${report.privacyMode}`,
    `Submitted Message: ${report.submittedMessage ?? 'N/A'}`,
    `Extracted URLs: ${report.extractedUrls.join(', ') || 'None'}`,
    `Extracted Phones: ${report.extractedPhones.join(', ') || 'None'}`,
    `Extracted UPI IDs: ${report.extractedUpiIds.join(', ') || 'None'}`,
    report.ocrUsed && report.ocrTranscript ? `OCR Transcript: ${report.ocrTranscript}` : '',
    `Portal: ${report.reportingGuidance.portalUrl} | Helpline: ${report.reportingGuidance.helpline}`,
    report.reportingGuidance.notSubmittedNotice,
    '',
    '--- COMPLAINT DRAFT ---',
    draft,
  ]
    .filter((line) => line !== undefined && line !== '')
    .join('\n');
}

export interface PdfJpegPage {
  widthPx: number;
  heightPx: number;
  jpegBytes: Uint8Array;
}

/**
 * Pure TypeScript multi-page A4 %PDF-1.4 binary builder with zero external dependencies.
 * Embeds rendered canvas JPEG pages directly into /DCTDecode XObjects strictly inside browser RAM.
 */
export function buildPdfFromJpegPages(pages: PdfJpegPage[]): Uint8Array {
  if (pages.length === 0) {
    throw new Error('Cannot generate PDF without at least one rendered page.');
  }

  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const offsets: number[] = [];
  let cursor = 0;

  const pushStr = (s: string): void => {
    const b = enc.encode(s);
    chunks.push(b);
    cursor += b.length;
  };
  const pushBytes = (b: Uint8Array): void => {
    chunks.push(b);
    cursor += b.length;
  };

  pushStr('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n');

  // Object allocation:
  // 1 = Catalog, 2 = Pages, then for each page i:
  // pageObjId = 3 + i*3, contentObjId = 4 + i*3, imgObjId = 5 + i*3
  const pageIds = pages.map((_, i) => 3 + i * 3);

  const beginObj = (id: number): void => {
    offsets[id] = cursor;
    pushStr(`${id} 0 obj\n`);
  };

  beginObj(1);
  pushStr('<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

  beginObj(2);
  pushStr(`<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>\nendobj\n`);

  const a4WidthPt = 595.28;
  const a4HeightPt = 841.89;

  pages.forEach((pg, idx) => {
    const pageId = 3 + idx * 3;
    const contentId = 4 + idx * 3;
    const imgId = 5 + idx * 3;
    const imgName = `/Im${idx}`;

    beginObj(pageId);
    pushStr(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${a4WidthPt} ${a4HeightPt}] ` +
        `/Resources << /XObject << ${imgName} ${imgId} 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`
    );

    const streamCmd = `q\n${a4WidthPt} 0 0 ${a4HeightPt} 0 0 cm\n${imgName} Do\nQ\n`;
    const streamCmdBytes = enc.encode(streamCmd);
    beginObj(contentId);
    pushStr(`<< /Length ${streamCmdBytes.length} >>\nstream\n`);
    pushBytes(streamCmdBytes);
    pushStr('\nendstream\nendobj\n');

    beginObj(imgId);
    pushStr(
      `<< /Type /XObject /Subtype /Image /Width ${pg.widthPx} /Height ${pg.heightPx} ` +
        `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${pg.jpegBytes.length} >>\nstream\n`
    );
    pushBytes(pg.jpegBytes);
    pushStr('\nendstream\nendobj\n');
  });

  const totalObjects = 2 + pages.length * 3;
  const xrefOffset = cursor;
  pushStr(`xref\n0 ${totalObjects + 1}\n`);
  pushStr('0000000000 65535 f \n');
  for (let id = 1; id <= totalObjects; id++) {
    const off = String(offsets[id] ?? 0).padStart(10, '0');
    pushStr(`${off} 00000 n \n`);
  }
  pushStr(`trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);

  const finalBuf = new Uint8Array(cursor);
  let writePos = 0;
  for (const part of chunks) {
    finalBuf.set(part, writePos);
    writePos += part.length;
  }
  return finalBuf;
}

function splitOversizedToken(
  ctx: CanvasRenderingContext2D,
  token: string,
  maxWidth: number
): string[] {
  // Prefer natural URL delimiter boundaries (/, ?, &, =, -) before falling back to character chunks
  const segments = token.split(/(?<=[/?&=_-])/).filter(Boolean);
  const lines: string[] = [];
  let current = '';

  const pushCharBalanced = (piece: string): void => {
    const chars = Array.from(piece);
    let idx = 0;
    while (idx < chars.length) {
      let end = idx + 1;
      while (end <= chars.length && ctx.measureText(chars.slice(idx, end).join('')).width <= maxWidth) {
        end += 1;
      }
      end -= 1;
      if (end <= idx) end = idx + 1;
      // Avoid leaving a tiny 1-3 character orphan on the final line
      const remaining = chars.length - end;
      if (remaining > 0 && remaining <= 3 && end - idx > 5) {
        end -= 4 - remaining;
      }
      lines.push(chars.slice(idx, end).join(''));
      idx = end;
    }
  };

  for (const seg of segments) {
    if (ctx.measureText(current + seg).width <= maxWidth) {
      current += seg;
    } else {
      if (current) {
        lines.push(current);
        current = '';
      }
      if (ctx.measureText(seg).width <= maxWidth) {
        current = seg;
      } else {
        pushCharBalanced(seg);
      }
    }
  }
  if (current) lines.push(current);
  return lines;
}

export function wrapCanvasLines(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number
): string[] {
  const out: string[] = [];
  for (const paragraph of text.split('\n')) {
    if (!paragraph.trim()) {
      out.push('');
      continue;
    }
    const words = paragraph.split(/\s+/);
    let current = '';
    for (const word of words) {
      const candidate = current ? `${current} ${word}` : word;
      if (ctx.measureText(candidate).width <= maxWidth) {
        current = candidate;
      } else {
        if (current) out.push(current);
        if (ctx.measureText(word).width <= maxWidth) {
          current = word;
        } else {
          const splitLines = splitOversizedToken(ctx, word, maxWidth);
          if (splitLines.length > 1) {
            out.push(...splitLines.slice(0, -1));
            current = splitLines[splitLines.length - 1] ?? '';
          } else {
            current = splitLines[0] ?? '';
          }
        }
      }
    }
    if (current) out.push(current);
  }
  return out;
}

function dataUrlToBytes(dataUrl: string): Uint8Array {
  const base64 = dataUrl.split(',')[1] ?? '';
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Renders the full English or Hindi Scam Report & editable Complaint Draft to a multi-page A4 PDF Blob
 * strictly locally inside the browser using HTML5 Canvas + native PDF binary wrapping.
 */
export async function renderReportToPdfBlob(
  report: ScamReportData,
  editedComplaintDraft: string
): Promise<Blob> {
  const pageW = 1240;
  const pageH = 1754;
  const marginX = 76;
  const contentW = pageW - marginX * 2;
  const footerReservedY = pageH - 72;

  const canvases: HTMLCanvasElement[] = [];
  let canvas = document.createElement('canvas');
  canvas.width = pageW;
  canvas.height = pageH;
  const initialCtx = canvas.getContext('2d');
  if (!initialCtx) {
    throw new Error('Canvas 2D context is unavailable for local PDF generation.');
  }
  let ctx: CanvasRenderingContext2D = initialCtx;

  const initPage = (isFirst: boolean): number => {
    canvas = document.createElement('canvas');
    canvas.width = pageW;
    canvas.height = pageH;
    const nextCtx = canvas.getContext('2d');
    if (!nextCtx) {
      throw new Error('Canvas 2D context is unavailable.');
    }
    ctx = nextCtx;
    canvases.push(canvas);

    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, pageW, pageH);

    // Top paper-and-ink header band
    ctx.fillStyle = '#14213D';
    ctx.fillRect(0, 0, pageW, isFirst ? 128 : 74);
    ctx.fillStyle = '#D97706';
    ctx.fillRect(0, isFirst ? 128 : 74, pageW, 6);

    ctx.fillStyle = '#FFFFFF';
    ctx.font = 'bold 34px "Noto Sans Devanagari", system-ui, sans-serif';
    ctx.fillText(
      isFirst ? `${report.headerBrand} — EVIDENCE REPORT` : `${report.headerBrand} (Continued)`,
      marginX,
      isFirst ? 56 : 48
    );

    if (isFirst) {
      ctx.fillStyle = '#FCD34D';
      ctx.font = '600 20px "Noto Sans Devanagari", system-ui, sans-serif';
      ctx.fillText(`${report.headerTagline}  |  ${report.privacyMode === 'unmasked_confirmed' ? 'UNMASKED (CONFIRMED)' : 'PRIVACY-MASKED DEFAULT'}`, marginX, 96);
    }

    // Footer disclaimer line
    ctx.fillStyle = '#475569';
    ctx.font = '500 17px "Noto Sans Devanagari", system-ui, sans-serif';
    ctx.fillText(
      'Generated locally in browser by SCAM KAVACH (No server upload / Not auto-submitted)  |  Helpline: 1930  |  cybercrime.gov.in',
      marginX,
      pageH - 34
    );

    return isFirst ? 174 : 118;
  };

  let y = initPage(true);

  const ensureSpace = (neededPx: number): void => {
    if (y + neededPx > footerReservedY) {
      y = initPage(false);
    }
  };

  const drawHeading = (title: string): void => {
    ensureSpace(56);
    y += 10;
    ctx.fillStyle = '#14213D';
    ctx.fillRect(marginX, y, 8, 30);
    ctx.font = 'bold 26px "Noto Sans Devanagari", system-ui, sans-serif';
    ctx.fillText(title, marginX + 20, y + 24);
    ctx.strokeStyle = '#D6CFC2';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(marginX, y + 38);
    ctx.lineTo(pageW - marginX, y + 38);
    ctx.stroke();
    y += 58;
  };

  const drawParagraph = (text: string, opts?: { bold?: boolean; color?: string; fontSize?: number; indent?: number }): void => {
    const fontSize = opts?.fontSize ?? 21;
    const indent = opts?.indent ?? 0;
    ctx.fillStyle = opts?.color ?? '#14213D';
    ctx.font = `${opts?.bold ? 'bold' : 'normal'} ${fontSize}px "Noto Sans Devanagari", system-ui, sans-serif`;
    const lines = wrapCanvasLines(ctx, text, contentW - indent);
    const lineH = Math.round(fontSize * 1.45);
    for (const line of lines) {
      ensureSpace(lineH);
      if (line) {
        ctx.fillStyle = opts?.color ?? '#14213D';
        ctx.font = `${opts?.bold ? 'bold' : 'normal'} ${fontSize}px "Noto Sans Devanagari", system-ui, sans-serif`;
        ctx.fillText(line, marginX + indent, y);
      }
      y += lineH;
    }
    y += 6;
  };

  const isHi = report.language === 'hi';

  drawHeading(isHi ? '1. घटना सारांश (Incident Summary)' : '1. Incident Summary');
  drawParagraph(`${isHi ? 'जाँच दिनांक व समय:' : 'Scan Timestamp:'} ${report.scanTimestampFormatted}`);
  drawParagraph(
    `${isHi ? 'जोखिम निर्णय व स्कोर:' : 'Risk Verdict & Score:'} ${report.verdictLabel} (${report.riskScore}/100)`,
    { bold: true, color: report.verdict === 'DANGEROUS' ? '#B91C1C' : report.verdict === 'SUSPICIOUS' ? '#B45309' : '#15803D' }
  );
  drawParagraph(`${isHi ? 'श्रेणी:' : 'Scam Category:'} ${report.scamCategory}`);
  drawParagraph(report.assessmentDisclaimer, { color: '#475569', fontSize: 19 });
  drawParagraph(report.privacyNotice, { color: '#B45309', fontSize: 19 });

  drawHeading(isHi ? '2. साक्ष्य विवरण (Evidence)' : '2. Evidence');
  drawParagraph(
    `${isHi ? 'मूल संदेश:' : 'Submitted Message:'} ${report.submittedMessage ?? (isHi ? 'उपलब्ध नहीं (केवल URL जाँच)' : 'Not provided (URL-only inspection)')}`
  );
  drawParagraph(
    `${isHi ? 'संलग्न / निकाले गए URL (क्लिक न करें):' : 'Submitted / Extracted URLs (non-clickable):'} ${report.extractedUrls.join(', ') || (isHi ? 'कोई नहीं' : 'None detected')}`
  );
  drawParagraph(
    `${isHi ? 'निकाले गए फ़ोन नंबर:' : 'Extracted Phone Numbers:'} ${report.extractedPhones.join(', ') || (isHi ? 'कोई नहीं' : 'None detected')}`
  );
  drawParagraph(
    `${isHi ? 'निकाली गई UPI आईडी:' : 'Extracted UPI IDs:'} ${report.extractedUpiIds.join(', ') || (isHi ? 'कोई नहीं' : 'None detected')}`
  );
  if (report.ocrUsed && report.ocrTranscript) {
    drawParagraph(`${isHi ? 'स्क्रीनशॉट OCR पाठ:' : 'Screenshot OCR Transcript:'} ${report.ocrTranscript}`);
  }

  drawHeading(isHi ? '3. जाँच निष्कर्ष (Investigation Findings)' : '3. Investigation Findings');
  if (report.findings.length === 0) {
    drawParagraph(isHi ? 'कोई लाल-कलम नियम चिह्नित नहीं हुआ।' : 'No suspicious red-pen phrases flagged.');
  } else {
    report.findings.forEach((f, idx) => {
      drawParagraph(`${idx + 1}. "${f.phrase}" [${f.categoryLabel}] — ${f.whySuspicious}`, { indent: 12 });
    });
  }
  report.domainFindings.forEach((d) => {
    const ageSummary =
      d.ageDays !== null
        ? `${isHi ? 'डोमेन आयु:' : 'Domain Age:'} ${d.ageDays} ${isHi ? 'दिन' : 'days'}${d.createdAt ? ` (${d.createdAt.slice(0, 10)})` : ''}${d.registrar ? ` | ${isHi ? 'रजिस्ट्रार:' : 'Registrar:'} ${d.registrar}` : ''}`
        : isHi
          ? 'डोमेन आयु व रजिस्ट्रार: उपलब्ध नहीं / जाँच नहीं हुई'
          : 'Domain Age & Registrar: Unavailable / Not checked';
    drawParagraph(`URL ${d.domain}: ${ageSummary} — ${d.explanation}`, { indent: 12 });
  });
  if (report.qrPayloads.length > 0) {
    report.qrPayloads.forEach((q, qIdx) => {
      drawParagraph(`QR #${qIdx + 1} (${q.format}${q.isPaymentUri ? ' · UPI PAYMENT URI' : ''}): ${q.content}`, { indent: 12 });
    });
  }

  drawHeading(isHi ? '4. आधिकारिक रिपोर्टिंग मार्गदर्शन' : '4. Reporting Guidance');
  drawParagraph(`${isHi ? 'राष्ट्रीय साइबर अपराध पोर्टल:' : 'National Cyber Crime Reporting Portal:'} ${report.reportingGuidance.portalUrl}  |  ${isHi ? 'हेल्पलाइन:' : 'Helpline:'} 1930`, { bold: true });
  drawParagraph(report.reportingGuidance.immediateAdvice);
  report.reportingGuidance.preserveChecklist.forEach((tip) => {
    drawParagraph(`• ${tip}`, { indent: 12 });
  });
  drawParagraph(report.reportingGuidance.notSubmittedNotice, { bold: true, color: '#B91C1C' });

  // Keep Complaint Draft intact at top of the next page when remaining page space is insufficient
  ctx.font = 'normal 19px "Noto Sans Devanagari", system-ui, sans-serif';
  const draftLinesCount = wrapCanvasLines(ctx, editedComplaintDraft, contentW).length;
  const estimatedDraftHeight = 76 + draftLinesCount * Math.round(19 * 1.45);
  const remainingPageSpace = footerReservedY - y;
  if (remainingPageSpace < estimatedDraftHeight && y > 300) {
    y = initPage(false);
  }

  drawHeading(isHi ? '5. शिकायत मसौदा (Complaint Draft)' : '5. Complaint Draft');
  drawParagraph(editedComplaintDraft, { fontSize: 19 });

  const jpegPages: PdfJpegPage[] = canvases.map((c) => ({
    widthPx: pageW,
    heightPx: pageH,
    jpegBytes: dataUrlToBytes(c.toDataURL('image/jpeg', 0.9)),
  }));

  const pdfBytes = buildPdfFromJpegPages(jpegPages);
  const copyBuffer = new ArrayBuffer(pdfBytes.byteLength);
  new Uint8Array(copyBuffer).set(pdfBytes);
  return new Blob([copyBuffer], { type: 'application/pdf' });
}
