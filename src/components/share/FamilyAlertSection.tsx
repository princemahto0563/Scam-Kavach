import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Lock,
  MessageCircle,
  RotateCcw,
  Share2,
  ShieldAlert,
} from 'lucide-react';
import type { Language, ScanResult } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import {
  buildFamilyAlertData,
  buildWhatsAppShareUrl,
  stripSensitiveEntitiesFromAlertText,
} from '../../utils/familyAlert';
import { renderFamilyAlertCardPng } from '../../utils/alertCardCanvas';
import { SectionHeading } from '../common/SectionHeading';
import { RiskBadge } from '../common/RiskBadge';
import { SeverityBadge } from '../common/SeverityBadge';

interface FamilyAlertSectionProps {
  result: ScanResult;
  language: Language;
}

export const FamilyAlertSection: React.FC<FamilyAlertSectionProps> = ({ result, language }) => {
  const [alertLanguageOverride, setAlertLanguageOverride] = useState<Language | null>(null);
  const [customDraftText, setCustomDraftText] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'error'>('idle');
  const [actionError, setActionError] = useState<string | null>(null);
  const [isExporting, setIsExporting] = useState(false);

  const effectiveLang = alertLanguageOverride ?? language;
  const alertData = useMemo(
    () => buildFamilyAlertData(result, effectiveLang),
    [result, effectiveLang]
  );

  const reviewText = customDraftText ?? alertData.shareMessageText;
  const scrubbedReviewText = stripSensitiveEntitiesFromAlertText(reviewText);
  const hasSensitiveCustomInput = scrubbedReviewText !== reviewText.trim();

  const handleToggleAlertLang = (next: Language) => {
    setAlertLanguageOverride(next);
    setCustomDraftText(null);
    setCopyState('idle');
    setActionError(null);
  };

  const handleCopy = async () => {
    setActionError(null);
    try {
      await navigator.clipboard.writeText(scrubbedReviewText);
      setCopyState('copied');
      window.setTimeout(() => setCopyState('idle'), 2200);
    } catch {
      setCopyState('error');
      setActionError(
        effectiveLang === 'hi'
          ? 'ब्राउज़र ने क्लिपबोर्ड की अनुमति रोकी है—कृपया बॉक्स से सीधे टेक्स्ट कॉपी करें।'
          : 'Clipboard access was blocked by the browser—please select and copy text from the review box.'
      );
    }
  };

  const handleDownloadPng = async () => {
    setActionError(null);
    setIsExporting(true);
    try {
      const cardData =
        customDraftText !== null
          ? { ...alertData, warningParagraph: scrubbedReviewText.split('\n')[0] || alertData.warningParagraph }
          : alertData;
      const blob = await renderFamilyAlertCardPng(cardData);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `scam-kavach-alert-${effectiveLang}.png`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch {
      setActionError(
        effectiveLang === 'hi'
          ? 'कार्ड इमेज बनाने में समस्या आई। कृपया टेक्स्ट कॉपी या व्हाट्सऐप विकल्प का उपयोग करें।'
          : 'Unable to generate PNG card in this browser—please use Copy Warning or Share on WhatsApp.'
      );
    } finally {
      setIsExporting(false);
    }
  };

  const canUseWebShare =
    typeof navigator !== 'undefined' && typeof navigator.share === 'function';

  const handleNativeShare = async () => {
    setActionError(null);
    try {
      const blob = await renderFamilyAlertCardPng(alertData);
      const file = new File([blob], `scam-kavach-alert-${effectiveLang}.png`, {
        type: 'image/png',
      });
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({
          title: 'SCAM KAVACH Family Alert',
          text: scrubbedReviewText,
          files: [file],
        });
      } else {
        await navigator.share({
          title: 'SCAM KAVACH Family Alert',
          text: scrubbedReviewText,
        });
      }
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') return;
      setActionError(
        effectiveLang === 'hi'
          ? 'नेटिव शेयर उपलब्ध नहीं हुआ—कृपया व्हाट्सऐप बटन या कॉपी विकल्प का उपयोग करें।'
          : 'Native share dialog unavailable—please use Share on WhatsApp or Copy Warning.'
      );
    }
  };

  const whatsappUrl = buildWhatsAppShareUrl(scrubbedReviewText);

  return (
    <section id="family-alert-share" className="pt-2">
      <SectionHeading
        eyebrow="FAMILY SAFETY"
        title={pickText(translations.familyAlert.sectionTitle, language)}
        subtitle={pickText(translations.familyAlert.sectionSubtitle, language)}
        rightSlot={
          <div
            role="group"
            aria-label="Family alert language"
            className="inline-flex rounded-md border border-[#14213D]/25 bg-[#F1ECE3] p-0.5"
          >
            <button
              type="button"
              onClick={() => handleToggleAlertLang('en')}
              aria-pressed={effectiveLang === 'en'}
              className={`min-h-[40px] rounded px-3 py-1 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[34px] ${
                effectiveLang === 'en'
                  ? 'bg-[#14213D] text-[#FFFFFF]'
                  : 'text-[#14213D] hover:bg-[#FFFFFF]/70'
              }`}
            >
              English Card
            </button>
            <button
              type="button"
              onClick={() => handleToggleAlertLang('hi')}
              aria-pressed={effectiveLang === 'hi'}
              className={`min-h-[40px] rounded px-3 py-1 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[34px] ${
                effectiveLang === 'hi'
                  ? 'bg-[#14213D] text-[#FFFFFF]'
                  : 'text-[#14213D] hover:bg-[#FFFFFF]/70'
              }`}
            >
              हिंदी कार्ड
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Editorial Warning Card Preview */}
        <div className="rounded-lg border border-[#14213D]/30 bg-[#FFFFFF] shadow-xs lg:col-span-6">
          <div className="flex items-center justify-between gap-2 border-b-2 border-[#D97706] bg-[#14213D] px-4 py-3 text-[#FFFFFF]">
            <div>
              <p className="font-display text-sm font-extrabold tracking-tight">
                {alertData.headerBrand}
              </p>
              <p className="text-[11px] font-medium text-[#FCD34D]">{alertData.tagline}</p>
            </div>
            <span className="rounded bg-[#D97706] px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-[#14213D]">
              {effectiveLang === 'hi' ? 'परिवार चेतावनी' : 'FAMILY ALERT'}
            </span>
          </div>

          <div className="space-y-3 p-4 sm:p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge level={alertData.severity} language={effectiveLang} compact />
                <RiskBadge verdict={alertData.verdict} language={effectiveLang} />
                <span className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2 py-0.5 text-xs font-semibold text-[#14213D]">
                  {alertData.categoryLabel}
                </span>
              </div>
              <span className="font-mono text-[11px] font-semibold text-[#475569]">
                {alertData.heuristicScoreLine}
              </span>
            </div>

            <p className="text-sm font-bold leading-relaxed text-[#14213D]">
              {alertData.warningParagraph}
            </p>

            <p className="text-xs leading-relaxed text-[#475569]">{alertData.mainReason}</p>

            <div className="rounded border border-[#15803D]/35 bg-[#F0FDF4] p-3 text-xs leading-relaxed text-[#14213D]">
              <div className="flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase tracking-wide text-[#15803D]">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{effectiveLang === 'hi' ? 'सुझाया गया कदम' : 'Recommended Action'}</span>
              </div>
              <p className="mt-1 font-medium">{alertData.safetyAction}</p>
            </div>

            <div className="flex items-start gap-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-3 py-2 text-[11px] text-[#475569]">
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#15803D]" aria-hidden="true" />
              <span>{alertData.privacyNotice}</span>
            </div>
          </div>
        </div>

        {/* Right: Review Message + One-Tap Share Actions */}
        <div className="flex flex-col justify-between rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-4 shadow-xs sm:p-5 lg:col-span-6">
          <div>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="scam-kavach-family-alert-text"
                className="text-xs font-bold uppercase tracking-wide text-[#14213D]"
              >
                {pickText(translations.familyAlert.reviewLabel, language)}
              </label>
              {customDraftText !== null && (
                <button
                  type="button"
                  onClick={() => setCustomDraftText(null)}
                  className="inline-flex min-h-[40px] items-center gap-1 text-xs font-semibold text-[#B45309] underline underline-offset-4 hover:text-[#14213D] sm:min-h-0"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>{pickText(translations.familyAlert.resetTextBtn, language)}</span>
                </button>
              )}
            </div>

            <textarea
              id="scam-kavach-family-alert-text"
              rows={7}
              value={reviewText}
              onChange={(e) => setCustomDraftText(e.target.value)}
              className="w-full resize-y rounded-md border border-[#D6CFC2] bg-[#FAF7F2] px-3.5 py-2.5 text-xs leading-relaxed text-[#14213D] focus:border-[#14213D] focus:bg-[#FFFFFF] focus:outline-none focus:ring-2 focus:ring-[#D97706]/40 sm:text-sm"
            />

            {hasSensitiveCustomInput && (
              <div
                role="status"
                className="mt-2 flex items-start gap-2 rounded border border-[#B45309]/45 bg-[#FFFBEB] px-3 py-2 text-xs text-[#14213D]"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
                <p>{pickText(translations.familyAlert.piiRemovedWarning, language)}</p>
              </div>
            )}

            {actionError && (
              <p
                role="alert"
                className="mt-2 rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-3 py-2 text-xs text-[#B91C1C]"
              >
                {actionError}
              </p>
            )}
          </div>

          <div className="mt-4 space-y-3 border-t border-[#D6CFC2]/70 pt-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <a
                href={whatsappUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#15803D] bg-[#15803D] px-4 py-2 text-xs font-bold text-[#FFFFFF] transition-colors hover:bg-[#166534] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
              >
                <MessageCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{pickText(translations.familyAlert.whatsappBtn, language)}</span>
              </a>

              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#FFFFFF] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
              >
                {copyState === 'copied' ? (
                  <>
                    <Check className="h-4 w-4 text-[#15803D]" aria-hidden="true" />
                    <span className="text-[#15803D]">
                      {pickText(translations.familyAlert.copiedBtn, language)}
                    </span>
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" aria-hidden="true" />
                    <span>{pickText(translations.familyAlert.copyBtn, language)}</span>
                  </>
                )}
              </button>

              <button
                type="button"
                disabled={isExporting}
                onClick={() => void handleDownloadPng()}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:border-[#14213D] hover:bg-[#F1ECE3] disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span>{pickText(translations.familyAlert.downloadPngBtn, language)}</span>
              </button>

              {canUseWebShare && (
                <button
                  type="button"
                  onClick={() => void handleNativeShare()}
                  className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:border-[#14213D] hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <Share2 className="h-4 w-4" aria-hidden="true" />
                  <span>{pickText(translations.familyAlert.nativeShareBtn, language)}</span>
                </button>
              )}
            </div>

            <p className="text-[11px] leading-relaxed text-[#475569]">
              {pickText(translations.familyAlert.manualReviewNote, language)}
            </p>
          </div>
        </div>
      </div>
    </section>
  );
};
