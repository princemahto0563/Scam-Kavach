import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Lock,
  Printer,
  RotateCcw,
  ShieldAlert,
  Siren,
} from 'lucide-react';
import type { Language, ScanResult } from '../../types/scan';
import {
  buildPlainTextReportSummary,
  buildScamReportData,
  renderReportToPdfBlob,
  type DomainIntelLookupMap,
  type OcrEvidenceContext,
} from '../../utils/reportKit';
import { SeverityBadge } from '../common/SeverityBadge';

interface ReportKitPanelProps {
  result: ScanResult;
  language: Language;
  ocrEvidence?: OcrEvidenceContext | null;
  domainIntelByUrl?: DomainIntelLookupMap;
  onOpenEmergencyMode?: () => void;
  onComplaintDraftChange?: (draft: string) => void;
}

export function ReportKitPanel({
  result,
  language,
  ocrEvidence = null,
  domainIntelByUrl = {},
  onOpenEmergencyMode,
  onComplaintDraftChange,
}: ReportKitPanelProps) {
  const [reportLangOverride, setReportLangOverride] = useState<Language | null>(null);
  const [includeUnmasked, setIncludeUnmasked] = useState(false);
  const [unmaskedConfirmed, setUnmaskedConfirmed] = useState(false);
  const [showUnmaskConfirmBox, setShowUnmaskConfirmBox] = useState(false);
  const [customDraftByLang, setCustomDraftByLang] = useState<Partial<Record<Language, string>>>({});
  const [previewApproved, setPreviewApproved] = useState(false);
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<'pdf' | 'draft' | 'summary' | null>(null);
  const feedbackTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        window.clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  const activeLang: Language = reportLangOverride ?? language;
  const isHi = activeLang === 'hi';
  const isUnmaskedActive = includeUnmasked && unmaskedConfirmed;

  const report = useMemo(
    () =>
      buildScamReportData({
        result,
        language: activeLang,
        includeUnmasked,
        unmaskedConfirmed,
        ocrEvidence,
        domainIntelByUrl,
      }),
    [result, activeLang, includeUnmasked, unmaskedConfirmed, ocrEvidence, domainIntelByUrl]
  );

  const editedDraft = customDraftByLang[activeLang] ?? report.complaintDraft;

  useEffect(() => {
    onComplaintDraftChange?.(editedDraft);
  }, [editedDraft, onComplaintDraftChange]);

  const setTransientFeedback = (kind: 'pdf' | 'draft' | 'summary') => {
    setFeedback(kind);
    if (feedbackTimerRef.current !== null) {
      window.clearTimeout(feedbackTimerRef.current);
    }
    feedbackTimerRef.current = window.setTimeout(() => {
      setFeedback(null);
    }, 3000);
  };

  const handleConfirmUnmasked = () => {
    setIncludeUnmasked(true);
    setUnmaskedConfirmed(true);
    setShowUnmaskConfirmBox(false);
    setCustomDraftByLang({});
    setPreviewApproved(false);
  };

  const handleRestoreMasking = () => {
    setIncludeUnmasked(false);
    setUnmaskedConfirmed(false);
    setShowUnmaskConfirmBox(false);
    setCustomDraftByLang({});
    setPreviewApproved(false);
  };

  const handleCopyText = async (text: string, kind: 'draft' | 'summary') => {
    if (!previewApproved) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const helper = document.createElement('textarea');
      helper.value = text;
      helper.setAttribute('readonly', 'true');
      helper.style.position = 'fixed';
      helper.style.opacity = '0';
      document.body.appendChild(helper);
      helper.select();
      document.execCommand('copy');
      document.body.removeChild(helper);
    }
    setTransientFeedback(kind);
  };

  const handleDownloadPdf = async () => {
    if (!previewApproved) return;
    setPdfError(null);
    setIsGeneratingPdf(true);
    try {
      const pdfBlob = await renderReportToPdfBlob(report, editedDraft);
      const blobUrl = URL.createObjectURL(pdfBlob);
      const safeStamp = result.timestamp.slice(0, 19).replace(/[:T]/g, '-');
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = `scam-kavach-report-${safeStamp || 'evidence'}.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 2500);
      setTransientFeedback('pdf');
    } catch (err) {
      setPdfError(
        err instanceof Error
          ? err.message
          : isHi
            ? 'PDF तैयार करने में समस्या आई। कृपया प्रिंट / Save as PDF विकल्प का उपयोग करें।'
            : 'Unable to build PDF locally. Please use the Print / Save as PDF option below.'
      );
    } finally {
      setIsGeneratingPdf(false);
    }
  };

  const verdictBadgeClass = report.isUnverifiedFallback
    ? 'border-[#14213D]/30 bg-slate-100 text-[#14213D]'
    : report.verdict === 'DANGEROUS'
      ? 'border-[#B91C1C]/40 bg-[#B91C1C]/10 text-[#B91C1C]'
      : report.verdict === 'SUSPICIOUS'
        ? 'border-[#B45309]/40 bg-[#B45309]/10 text-[#B45309]'
        : 'border-[#15803D]/40 bg-[#15803D]/10 text-[#15803D]';

  return (
    <section
      id="scam-report-kit"
      aria-label={isHi ? 'स्कैम रिपोर्ट और साक्ष्य पैक' : 'Scam Report Kit and Evidence Pack'}
      className="dossier-card overflow-hidden bg-[#FFFDF9]"
    >
      {/* Top Paper-and-Ink Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b-2 border-[#D97706] bg-[#14213D] px-5 py-4 text-white">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-[#FCD34D]/40 bg-white/10 text-[#FCD34D]">
            <FileText className="h-5 w-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold tracking-tight">
                {isHi ? 'रिपोर्ट किट व साक्ष्य पैक (Report Kit)' : 'Scam Report Kit & Evidence Pack'}
              </h3>
              <span className="inline-flex items-center gap-1 rounded bg-white/15 px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide text-[#FCD34D]">
                <Lock className="h-3 w-3" />
                {isHi ? 'केवल ब्राउज़र में · कोई सर्वर अपलोड नहीं' : 'Browser-Only · Zero Upload'}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-300">
              {isHi
                ? '1930 / cybercrime.gov.in / बैंक शिकायत के लिए प्रीव्यू के बाद स्थानीय PDF और शिकायत मसौदा तैयार करें।'
                : 'Preview evidence, verify privacy masking, and download a local PDF or copy-ready complaint draft.'}
            </p>
          </div>
        </div>

        {/* Language Toggle & Print Shortcut */}
        <div className="no-print flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label={isHi ? 'रिपोर्ट भाषा' : 'Report Language'}
            className="inline-flex rounded-md border border-white/25 bg-white/10 p-0.5 text-xs font-bold"
          >
            <button
              type="button"
              onClick={() => {
                setReportLangOverride('en');
                setPreviewApproved(false);
              }}
              className={`rounded px-2.5 py-1 transition-colors ${
                activeLang === 'en'
                  ? 'bg-[#D97706] text-white'
                  : 'text-slate-200 hover:bg-white/10'
              }`}
            >
              English
            </button>
            <button
              type="button"
              onClick={() => {
                setReportLangOverride('hi');
                setPreviewApproved(false);
              }}
              className={`rounded px-2.5 py-1 transition-colors ${
                activeLang === 'hi'
                  ? 'bg-[#D97706] text-white'
                  : 'text-slate-200 hover:bg-white/10'
              }`}
            >
              हिन्दी
            </button>
          </div>
        </div>
      </div>

      {/* Privacy Control Bar */}
      <div className="no-print border-b border-[#D6CFC2] bg-[#FAF6EE] px-5 py-3.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            {isUnmaskedActive ? (
              <Eye className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
            ) : (
              <EyeOff className="mt-0.5 h-4 w-4 shrink-0 text-[#15803D]" />
            )}
            <div className="min-w-0">
              <p className="text-xs font-bold text-[#14213D]">
                {isUnmaskedActive
                  ? isHi
                    ? 'अति-संवेदनशील मोड: बिना मास्क किए साक्ष्य सक्रिय'
                    : 'Unmasked Evidence Included (User Confirmed)'
                  : isHi
                    ? 'डिफ़ॉल्ट गोपनीयता सुरक्षा: फ़ोन नंबर, UPI ID और OTP/PIN मास्क किए गए हैं'
                    : 'Privacy-Masked Default: Phone numbers, UPI IDs & OTP/PINs are masked'}
              </p>
              <p className="mt-0.5 text-xs text-[#475569]">{report.privacyNotice}</p>
            </div>
          </div>

          {isUnmaskedActive ? (
            <button
              type="button"
              onClick={handleRestoreMasking}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-[#15803D]/40 bg-[#15803D]/10 px-3 py-1.5 text-xs font-bold text-[#15803D] transition-colors hover:bg-[#15803D]/20 sm:min-h-[34px]"
            >
              <EyeOff className="h-3.5 w-3.5" />
              {isHi ? 'पुनः गोपनीयता मास्किंग चालू करें' : 'Restore Privacy Masking'}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setShowUnmaskConfirmBox((prev) => !prev)}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-[#D97706]/50 bg-[#D97706]/10 px-3 py-1.5 text-xs font-bold text-[#92400E] transition-colors hover:bg-[#D97706]/20 sm:min-h-[34px]"
            >
              <Eye className="h-3.5 w-3.5" />
              {isHi ? 'बिना मास्क किए विवरण शामिल करें' : 'Include Unmasked Evidence'}
            </button>
          )}
        </div>

        {/* Explicit Unmask Confirmation Gate */}
        {showUnmaskConfirmBox && !isUnmaskedActive && (
          <div className="mt-3 rounded-md border-2 border-[#B91C1C]/40 bg-[#FEF2F2] p-3.5">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
              <div className="min-w-0 space-y-2 text-xs text-[#7F1D1D]">
                <p className="font-bold">
                  {isHi
                    ? 'गोपनीयता चेतावनी — पुष्टि आवश्यक'
                    : 'Privacy Warning — Explicit Confirmation Required'}
                </p>
                <p className="leading-relaxed">
                  {isHi
                    ? 'फ़ोन नंबर, UPI ID या मूल संदेश बिना मास्क किए शामिल करने से फ़ाइल साझा करते समय व्यक्तिगत या वित्तीय जानकारी उजागर हो सकती है। केवल आधिकारिक बैंक या cybercrime.gov.in शिकायत हेतु ही इसे सक्षम करें।'
                    : 'Including unmasked phone numbers, UPI IDs, and message details may expose sensitive personal or financial information if you share this file. Enable only for verified bank or cybercrime.gov.in reporting.'}
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    onClick={handleConfirmUnmasked}
                    className="inline-flex min-h-[40px] items-center rounded-md bg-[#B91C1C] px-3 py-1.5 text-xs font-bold text-white hover:bg-[#991B1B] sm:min-h-[34px]"
                  >
                    {isHi ? 'मैं समझता/समझती हूँ — बिना मास्क दिखाएँ' : 'Confirm Unmasked Export'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowUnmaskConfirmBox(false)}
                    className="inline-flex min-h-[40px] items-center rounded-md border border-[#D6CFC2] bg-white px-3 py-1.5 text-xs font-semibold text-[#14213D] hover:bg-[#F3EEE4] sm:min-h-[34px]"
                  >
                    {isHi ? 'रद्द करें (मास्क रखें)' : 'Cancel (Keep Masked)'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Preview Body: Sections 1 to 5 */}
      <div className="space-y-5 p-5">
        {/* SECTION 1: Incident Summary */}
        <div className="rounded-md border border-[#D6CFC2] bg-white p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#EFEAE0] pb-2">
            <div className="min-w-0">
              <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
                {isHi ? 'खंड 1 · घटना सारांश (Incident Summary)' : 'Section 1 · Incident Summary'}
              </p>
              <p className="text-sm font-bold text-[#14213D]">
                {report.headerBrand} — {report.headerTagline}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge level={report.severity} language={activeLang} compact />
              <span
                className={`inline-flex items-center rounded border px-2.5 py-1 text-xs font-bold ${verdictBadgeClass}`}
              >
                {report.verdictLabel} ({report.riskScore}/96)
              </span>
            </div>
          </div>

          <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
            <div className="rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5">
              <dt className="font-semibold text-[#475569]">
                {isHi ? 'जाँच दिनांक व समय (Timezone सहित)' : 'Scan Date & Time (with Timezone)'}
              </dt>
              <dd className="mt-1 font-mono text-[11.5px] font-semibold text-[#14213D]">
                {report.scanTimestampFormatted}
              </dd>
            </div>
            <div className="rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5">
              <dt className="font-semibold text-[#475569]">
                {isHi ? 'आकलन श्रेणी' : 'Assessment Category'}
              </dt>
              <dd className="mt-1 font-semibold text-[#14213D]">{report.scamCategory}</dd>
            </div>
            <div className="rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5 sm:col-span-2">
              <dt className="font-semibold text-[#475569]">
                {isHi ? 'केंद्रीकृत गंभीरता व सुरक्षा मार्गदर्शन' : 'Centralized Risk Severity & Action Guidance'}
              </dt>
              <dd className="mt-1 text-[#14213D]">
                <strong>{report.severityLabel}:</strong> {report.severityGuidance}
              </dd>
            </div>
          </dl>

          <p className="mt-3 rounded border border-[#D6CFC2] bg-[#FAF8F3] px-3 py-2 text-xs leading-relaxed text-[#475569]">
            {report.assessmentDisclaimer}
          </p>
          <div className="no-print mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded border border-[#14213D]/20 bg-[#FAF6EE] px-3 py-2 text-xs">
            <span className="font-semibold text-[#14213D]">
              {isHi
                ? 'ब्लॉकचेन साक्ष्य अखंडता: नीचे इस रिपोर्ट का केवल SHA-256 डाइजेस्ट Amoy पर एंकर या सत्यापित करें।'
                : 'Cryptographic Integrity Proof: Anchor or verify this report digest on Polygon Amoy below.'}
            </span>
            <button
              type="button"
              onClick={() =>
                document
                  .getElementById('blockchain-evidence-verification')
                  ?.scrollIntoView({ behavior: 'smooth' })
              }
              className="rounded border border-[#14213D] bg-white px-2.5 py-1 text-[11px] font-bold text-[#14213D] hover:bg-[#F1ECE3]"
            >
              {isHi ? 'ब्लॉकचेन सत्यापन खोलें' : 'Go to Blockchain Verification'}
            </button>
          </div>
        </div>

        {/* SECTION 2: Evidence */}
        <div className="rounded-md border border-[#D6CFC2] bg-white p-4">
          <p className="mb-3 border-b border-[#EFEAE0] pb-2 font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
            {isHi ? 'खंड 2 · संकलित साक्ष्य (Evidence)' : 'Section 2 · Evidence'}
          </p>

          <div className="space-y-3 text-xs">
            <div>
              <p className="font-bold text-[#14213D]">
                {isHi ? 'प्रस्तुत संदेश सामग्री:' : 'Submitted Message Text:'}
              </p>
              <div className="mt-1 rounded border border-[#D6CFC2] bg-[#FAF8F3] p-2.5 font-mono text-[12px] leading-relaxed text-[#14213D] whitespace-pre-wrap break-words">
                {report.submittedMessage ??
                  (isHi ? 'उपलब्ध नहीं (केवल URL जाँच की गई)' : 'Not provided (URL-only inspection)')}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0 rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5 sm:col-span-2">
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'URL (गैर-क्लिकेबल):' : 'URLs (Non-Clickable):'}
                </p>
                {report.extractedUrls.length > 0 ? (
                  <ul className="mt-1 space-y-1">
                    {report.extractedUrls.map((u) => {
                      const parts = u.split(/(?<=[/?&=])/);
                      return (
                        <li key={u} className="min-w-0">
                          <code className="block break-words [overflow-wrap:anywhere] rounded bg-white px-2 py-1 font-mono text-[11px] text-[#B91C1C]">
                            {parts.map((part, idx) => (
                              <span key={`${idx}-${part}`}>
                                {part}
                                {idx < parts.length - 1 ? <wbr /> : null}
                              </span>
                            ))}
                          </code>
                        </li>
                      );
                    })}
                  </ul>
                ) : (
                  <p className="mt-1 text-[#475569]">{isHi ? 'कोई नहीं' : 'None detected'}</p>
                )}
              </div>

              <div className="min-w-0 rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5">
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'निकाले गए फ़ोन नंबर:' : 'Extracted Phone Numbers:'}
                </p>
                {report.extractedPhones.length > 0 ? (
                  <ul className="mt-1 space-y-1 font-mono text-[11.5px] break-all text-[#14213D]">
                    {report.extractedPhones.map((p) => (
                      <li key={p}>{p}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-1 text-[#475569]">{isHi ? 'कोई नहीं' : 'None detected'}</p>
                )}
              </div>

              <div className="min-w-0 rounded border border-[#EFEAE0] bg-[#FAF8F3] p-2.5">
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'निकाली गई UPI ID:' : 'Extracted UPI IDs:'}
                </p>
                {report.extractedUpiIds.length > 0 ? (
                  <ul className="mt-1 space-y-1 font-mono text-[11.5px] break-all text-[#14213D]">
                    {report.extractedUpiIds.map((upi) => (
                      <li key={upi}>{upi}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-1 text-[#475569]">{isHi ? 'कोई नहीं' : 'None detected'}</p>
                )}
              </div>
            </div>

            {report.ocrUsed && report.ocrTranscript && (
              <div>
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'स्क्रीनशॉट OCR पाठ:' : 'Screenshot OCR Transcript:'}
                </p>
                <div className="mt-1 rounded border border-[#D6CFC2] bg-[#FAF8F3] p-2.5 font-mono text-[11.5px] leading-relaxed text-[#14213D] whitespace-pre-wrap break-words">
                  {report.ocrTranscript}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* SECTION 3: Investigation Findings */}
        <div className="rounded-md border border-[#D6CFC2] bg-white p-4">
          <p className="mb-3 border-b border-[#EFEAE0] pb-2 font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
            {isHi ? 'खंड 3 · जाँच निष्कर्ष (Investigation Findings)' : 'Section 3 · Investigation Findings'}
          </p>

          <div className="space-y-3 text-xs">
            <div>
              <p className="font-bold text-[#14213D]">
                {isHi ? 'चिह्नित लाल-कलम संकेत व कारण:' : 'Flagged Red-Pen Phrases & Reasons:'}
              </p>
              {report.findings.length > 0 ? (
                <ul className="mt-1.5 space-y-1.5">
                  {report.findings.map((f, idx) => (
                    <li
                      key={`${f.phrase}-${idx}`}
                      className="rounded border border-[#EFEAE0] bg-[#FAF8F3] px-3 py-2"
                    >
                      <span className="font-mono font-bold text-[#B91C1C]">“{f.phrase}”</span>{' '}
                      <span className="rounded bg-[#14213D]/10 px-1.5 py-0.5 text-[10px] font-bold uppercase text-[#14213D]">
                        {f.categoryLabel}
                      </span>
                      <p className="mt-0.5 text-[#475569]">{f.whySuspicious}</p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-[#475569]">
                  {isHi ? 'कोई लाल-कलम नियम चिह्नित नहीं हुआ।' : 'No suspicious red-pen phrases flagged.'}
                </p>
              )}
            </div>

            {report.domainFindings.length > 0 && (
              <div>
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'डोमेन और नकली वेबसाइट विश्लेषण:' : 'Domain Age & Look-Alike Analysis:'}
                </p>
                <ul className="mt-1.5 space-y-1.5">
                  {report.domainFindings.map((d) => (
                    <li
                      key={d.domain}
                      className="rounded border border-[#EFEAE0] bg-[#FAF8F3] px-3 py-2"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="max-w-full break-all font-mono font-bold text-[#14213D]">
                          {d.domain}
                        </code>
                        {d.isLookalike && d.officialDomain && (
                          <span className="rounded bg-[#B91C1C]/10 px-1.5 py-0.5 text-[10px] font-bold text-[#B91C1C]">
                            {isHi ? `नकली संकेत (${d.officialDomain})` : `Look-alike (${d.officialDomain})`}
                          </span>
                        )}
                        {(d.hasPunycode || d.hasUnicodeHomograph) && (
                          <span className="rounded bg-[#B45309]/10 px-1.5 py-0.5 text-[10px] font-bold text-[#B45309]">
                            Punycode / Homograph
                          </span>
                        )}
                      </div>
                      <p className="mt-1 text-[#475569]">
                        {d.ageDays !== null
                          ? isHi
                            ? `डोमेन आयु: ${d.ageDays} दिन${d.registrar ? ` · रजिस्ट्रार: ${d.registrar}` : ''}`
                            : `Domain Age: ${d.ageDays} days${d.registrar ? ` · Registrar: ${d.registrar}` : ''}`
                          : d.statusNote}
                      </p>
                      <p className="mt-0.5 text-[#475569]">{d.explanation}</p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.qrPayloads.length > 0 && (
              <div>
                <p className="font-bold text-[#14213D]">
                  {isHi ? 'QR कोड से प्राप्त विवरण (खोलें नहीं):' : 'Extracted QR Payload (Not Opened):'}
                </p>
                <ul className="mt-1.5 space-y-1">
                  {report.qrPayloads.map((qr, qIdx) => (
                    <li
                      key={`${qr.format}-${qIdx}`}
                      className="rounded border border-[#D6CFC2] bg-[#FAF8F3] p-2 font-mono text-[11px] break-all text-[#14213D]"
                    >
                      <span className="font-bold">[{qr.format}]</span> {qr.content}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>

        {/* SECTION 4: Reporting Guidance */}
        <div className="rounded-md border border-[#D6CFC2] bg-white p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#EFEAE0] pb-2">
            <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
              {isHi ? 'खंड 4 · आधिकारिक रिपोर्टिंग मार्गदर्शन' : 'Section 4 · Official Reporting Guidance'}
            </p>
            {onOpenEmergencyMode && (
              <button
                type="button"
                onClick={onOpenEmergencyMode}
                className="no-print inline-flex min-h-[40px] items-center gap-1 rounded bg-[#B91C1C]/10 px-2.5 py-1 text-[11px] font-bold text-[#B91C1C] hover:bg-[#B91C1C]/20 sm:min-h-[32px]"
              >
                <Siren className="h-3.5 w-3.5" />
                {isHi ? 'इमरजेंसी चेकलिस्ट खोलें' : 'Open Emergency Checklist'}
              </button>
            )}
          </div>

          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap gap-2">
              <a
                href="tel:1930"
                className="inline-flex items-center gap-1.5 rounded-md bg-[#B91C1C] px-3 py-2 font-bold text-white hover:bg-[#991B1B]"
              >
                {isHi ? 'कॉल करें: 1930 (वित्तीय धोखाधड़ी)' : 'Call Helpline 1930 (Financial Fraud)'}
              </a>
              <a
                href={report.reportingGuidance.portalUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-md border border-[#14213D]/30 bg-[#FAF8F3] px-3 py-2 font-bold text-[#14213D] hover:bg-[#F3EEE4]"
              >
                cybercrime.gov.in
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>

            <p className="leading-relaxed text-[#14213D]">{report.reportingGuidance.immediateAdvice}</p>

            <div>
              <p className="font-bold text-[#14213D]">
                {isHi ? 'ये प्रमाण सुरक्षित रखें:' : 'Preserve These Evidence Items:'}
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-[#475569]">
                {report.reportingGuidance.preserveChecklist.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>

            <div className="flex items-start gap-2 rounded border-2 border-[#B91C1C]/35 bg-[#FEF2F2] p-2.5 text-[#7F1D1D]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
              <p className="font-bold leading-relaxed">{report.reportingGuidance.notSubmittedNotice}</p>
            </div>
          </div>
        </div>

        {/* SECTION 5: Editable Complaint Draft & Preview-Approval Export Gate */}
        <div className="rounded-md border border-[#D6CFC2] bg-white p-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
                {isHi ? 'खंड 5 · संपादन योग्य शिकायत मसौदा (Complaint Draft)' : 'Section 5 · Editable Complaint Draft'}
              </p>
              <p className="mt-0.5 text-xs text-[#475569]">
                {isHi
                  ? 'केवल ज्ञात तथ्य स्वयं भरें। लापता विवरण रिक्त या [नहीं दिया गया] के रूप में ही रखें।'
                  : 'Edit manually to fill only facts you verified. Unverified details remain blank / marked not provided.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setCustomDraftByLang((prev) => {
                  const next = { ...prev };
                  delete next[activeLang];
                  return next;
                });
              }}
              className="no-print inline-flex min-h-[40px] items-center gap-1 rounded border border-[#D6CFC2] bg-[#FAF8F3] px-2.5 py-1 text-xs font-semibold text-[#14213D] hover:bg-[#F3EEE4] sm:min-h-[32px]"
            >
              <RotateCcw className="h-3 w-3" />
              {isHi ? 'मसौदा रीसेट करें' : 'Reset Draft'}
            </button>
          </div>

          <textarea
            aria-label={isHi ? 'संपादन योग्य शिकायत मसौदा' : 'Editable complaint draft'}
            value={editedDraft}
            onChange={(e) => {
              const val = e.target.value;
              setCustomDraftByLang((prev) => ({ ...prev, [activeLang]: val }));
            }}
            rows={14}
            className="w-full rounded-md border border-[#D6CFC2] bg-[#FAF8F3] p-3 font-mono text-[12px] leading-relaxed text-[#14213D] focus:border-[#D97706] focus:outline-none"
          />

          {/* Explicit Preview & Approval Checkbox Before Any Export */}
          <div className="no-print mt-4 rounded-md border-2 border-[#D97706]/45 bg-[#FFFBEB] p-3.5">
            <label className="flex cursor-pointer items-start gap-2.5 text-xs text-[#14213D]">
              <input
                type="checkbox"
                checked={previewApproved}
                onChange={(e) => setPreviewApproved(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-[#14213D] text-[#D97706] focus:ring-[#D97706]"
              />
              <span className="font-semibold leading-relaxed">
                {isHi
                  ? 'मैंने ऊपर दिए गए सभी 5 खंड, गोपनीयता मास्किंग स्थिति और शिकायत मसौदे का प्रीव्यू कर लिया है। मैं इसे केवल अपने डिवाइस पर डाउनलोड या कॉपी करने की स्वीकृति देता/देती हूँ (यह स्वतः सबमिट नहीं होगा)।'
                  : 'I have previewed all 5 report sections, verified the privacy masking setting, and reviewed the complaint draft. I approve generating/copying this pack locally on my device (never auto-submitted).'}
              </span>
            </label>

            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={!previewApproved || isGeneratingPdf}
                onClick={handleDownloadPdf}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md bg-[#14213D] px-4 py-2 text-xs font-bold text-white transition-opacity hover:bg-[#1E2F55] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
              >
                <Download className="h-4 w-4" />
                {isGeneratingPdf
                  ? isHi
                    ? 'PDF तैयार हो रहा है...'
                    : 'Generating PDF...'
                  : isHi
                    ? 'PDF डाउनलोड करें (.pdf)'
                    : 'Download PDF (.pdf)'}
              </button>

              <button
                type="button"
                disabled={!previewApproved}
                onClick={() => void handleCopyText(editedDraft, 'draft')}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-[#14213D]/35 bg-white px-3.5 py-2 text-xs font-bold text-[#14213D] transition-opacity hover:bg-[#F3EEE4] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
              >
                {feedback === 'draft' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#15803D]" />
                    {isHi ? 'शिकायत मसौदा कॉपी हुआ' : 'Complaint Draft Copied'}
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    {isHi ? 'शिकायत मसौदा कॉपी करें' : 'Copy Complaint Draft'}
                  </>
                )}
              </button>

              <button
                type="button"
                disabled={!previewApproved}
                onClick={() => void handleCopyText(buildPlainTextReportSummary(report, editedDraft), 'summary')}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-[#D6CFC2] bg-white px-3 py-2 text-xs font-semibold text-[#475569] transition-opacity hover:bg-[#F3EEE4] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
              >
                {feedback === 'summary' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#15803D]" />
                    {isHi ? 'पूरा सारांश कॉपी हुआ' : 'Full Summary Copied'}
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    {isHi ? 'पूरा सारांश कॉपी करें' : 'Copy Full Pack Text'}
                  </>
                )}
              </button>

              <button
                type="button"
                disabled={!previewApproved}
                onClick={() => window.print()}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-[#D6CFC2] bg-white px-3 py-2 text-xs font-semibold text-[#475569] transition-opacity hover:bg-[#F3EEE4] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[38px]"
              >
                <Printer className="h-3.5 w-3.5" />
                {isHi ? 'प्रिंट / Save as PDF' : 'Print / Save as PDF'}
              </button>
            </div>

            {feedback === 'pdf' && (
              <p className="mt-2 inline-flex items-center gap-1.5 text-xs font-bold text-[#15803D]">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {isHi
                  ? 'PDF स्थानीय रूप से आपके डिवाइस में डाउनलोड हो गया।'
                  : 'PDF generated and saved locally to your device.'}
              </p>
            )}
            {pdfError && (
              <p className="mt-2 text-xs font-semibold text-[#B91C1C]">{pdfError}</p>
            )}
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-3 py-2 text-[11px] text-[#334155]">
              <span>
                {isHi
                  ? 'निजी ऑफ-चेन v2 सत्यापन बंडल (.json) और Polygon Amoy टाइमस्टैम्प प्रमाण के लिए नीचे ब्लॉकचेन अनुभाग देखें।'
                  : 'Need a private verifiable v2 JSON evidence bundle or timestamp anchor? Use Blockchain Evidence Verification (Privacy v2) below.'}
              </span>
              <a
                href="#blockchain-evidence-verification"
                className="font-bold text-[#14213D] underline hover:text-[#D97706]"
              >
                {isHi ? 'v2 बंडल व सत्यापन खोलें' : 'Open v2 Bundle & Verify'}
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
