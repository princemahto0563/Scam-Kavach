import React from 'react';
import {
  ClipboardPaste,
  Download,
  Eraser,
  FileSearch,
  ImageUp,
  Link2,
  MessageSquareText,
  Siren,
  WifiOff,
} from 'lucide-react';
import type { InputMode, Language, SampleMessage } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { sampleMessages } from '../../data/sampleMessages';
import { usePwaInstall } from '../../hooks/usePwaInstall';
import { SampleChipBar } from './SampleChipBar';

interface HeroScannerSectionProps {
  input: string;
  inputType: InputMode;
  activeSampleId?: string;
  errorMsg: string | null;
  isScanning: boolean;
  language: Language;
  saveHistoryEnabled?: boolean;
  onToggleSaveHistory?: (enabled: boolean) => void;
  autoAnalyzeOnMount?: boolean;
  onChangeInput: (val: string) => void;
  onPasteInput: () => void;
  onClearInput: () => void;
  onSelectSample: (sample: SampleMessage) => void;
  onAnalyze: () => void;
  onOpenEmergencyMode?: () => void;
}

const MAX_CHARS = 2000;

export const HeroScannerSection: React.FC<HeroScannerSectionProps> = ({
  input,
  inputType,
  activeSampleId,
  errorMsg,
  isScanning,
  language,
  saveHistoryEnabled = true,
  onToggleSaveHistory,
  autoAnalyzeOnMount = false,
  onChangeInput,
  onPasteInput,
  onClearInput,
  onSelectSample,
  onAnalyze,
  onOpenEmergencyMode,
}) => {
  const { isOffline, canPromptInstall, promptInstall } = usePwaInstall();
  const autoTriggeredRef = React.useRef(false);

  React.useEffect(() => {
    if (!autoAnalyzeOnMount || autoTriggeredRef.current) {
      return undefined;
    }
    const timer = window.setTimeout(() => {
      if (!autoTriggeredRef.current) {
        autoTriggeredRef.current = true;
        onAnalyze();
      }
    }, 0);
    return () => window.clearTimeout(timer);
  }, [autoAnalyzeOnMount, onAnalyze]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      onAnalyze();
    }
  };

  const inputTypeLabel = pickText(translations.hero.inputTypes[inputType], language);

  return (
    <section id="analyze" className="w-full">
      <div>
        {isOffline && (
          <div
            role="status"
            className="mb-4 flex items-start gap-2.5 rounded-md border border-[#B91C1C]/45 bg-[#FEF2F2] px-3.5 py-2.5 text-xs text-[#7F1D1D]"
          >
            <WifiOff className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" aria-hidden="true" />
            <div>
              <p className="font-semibold">
                {pickText(translations.pwa.offlineBannerTitle, language)}
              </p>
              <p className="mt-0.5 leading-relaxed">
                {pickText(translations.pwa.offlineBannerBody, language)}
              </p>
            </div>
          </div>
        )}

        {/* Editorial Eyebrow & Optional Install Pill */}
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2.5 py-1">
            <span className="h-2 w-2 rounded-full bg-[#B91C1C]" aria-hidden="true" />
            <span className="font-mono text-[11px] font-semibold tracking-wider text-[#14213D]">
              {pickText(translations.hero.eyebrow, language)}
            </span>
          </div>

          {canPromptInstall && (
            <button
              type="button"
              onClick={() => void promptInstall()}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D]/30 bg-[#FFFFFF] px-2.5 py-1 text-xs font-semibold text-[#14213D] transition-colors hover:border-[#14213D] hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[30px]"
            >
              <Download className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
              <span>{pickText(translations.pwa.installBtn, language)}</span>
            </button>
          )}
        </div>

        {/* Hero Headline */}
        <h1 className="font-display text-3xl font-extrabold tracking-tight text-[#14213D] sm:text-4xl sm:leading-[1.14]">
          {pickText(translations.hero.headline, language)}
        </h1>

        <p className="mt-2.5 max-w-2xl text-base leading-relaxed text-[#475569]">
          {pickText(translations.hero.supporting, language)}
        </p>

        {/* Main Input Sheet */}
        <div className="mt-5 rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-4 shadow-xs sm:p-6">
          {/* Top Bar inside Input Card */}
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor="scam-kavach-message-input"
              className="text-xs font-semibold uppercase tracking-wide text-[#14213D]"
            >
              {pickText(translations.hero.textareaLabel, language)}
            </label>

            {/* Input Type Indicator */}
            <span className="inline-flex items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2.5 py-1 font-mono text-[11px] font-medium text-[#14213D]">
              {inputType === 'url' || inputType === 'mixed' ? (
                <Link2 className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
              ) : (
                <MessageSquareText className="h-3.5 w-3.5 text-[#475569]" aria-hidden="true" />
              )}
              <span>{inputTypeLabel}</span>
            </span>
          </div>

          <textarea
            id="scam-kavach-message-input"
            rows={5}
            maxLength={MAX_CHARS}
            value={input}
            onChange={(e) => onChangeInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={pickText(translations.hero.textareaPlaceholder, language)}
            aria-describedby={errorMsg ? 'scam-kavach-input-error' : 'scam-kavach-input-meta'}
            className="w-full resize-y rounded-md border border-[#D6CFC2] bg-[#FAF7F2] px-3.5 py-3 text-sm leading-relaxed text-[#14213D] placeholder:text-[#475569]/70 focus:border-[#14213D] focus:bg-[#FFFFFF] focus:outline-none focus:ring-2 focus:ring-[#D97706]/40 sm:text-base"
          />

          {/* Friendly Validation / Clipboard Error */}
          {errorMsg && (
            <p
              id="scam-kavach-input-error"
              role="alert"
              className="mt-2 rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-3 py-2 text-xs font-medium text-[#B91C1C]"
            >
              {errorMsg}
            </p>
          )}

          {/* Action Toolbar */}
          <div
            id="scam-kavach-input-meta"
            className="mt-3 flex flex-col gap-3 border-t border-[#D6CFC2]/70 pt-3 sm:flex-row sm:items-center sm:justify-between"
          >
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onPasteInput}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:border-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
              >
                <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{pickText(translations.hero.pasteBtn, language)}</span>
              </button>

              <button
                type="button"
                onClick={onClearInput}
                disabled={!input}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#475569] transition-colors hover:border-[#14213D] hover:text-[#14213D] disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
              >
                <Eraser className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{pickText(translations.hero.clearBtn, language)}</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  document.getElementById('screenshot-ocr-scanner')?.scrollIntoView({ behavior: 'smooth' })
                }
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D97706]/60 bg-[#FFFBEB] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#FEF3C7] focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
              >
                <ImageUp className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
                <span>{pickText(translations.hero.ocr.quickJumpBtn, language)}</span>
              </button>

              <span
                className={`ml-1 font-mono text-[11px] tabular-nums ${
                  input.length >= 1800 ? 'font-semibold text-[#B45309]' : 'text-[#475569]'
                }`}
              >
                {input.length}/{MAX_CHARS} {pickText(translations.hero.charCount, language)}
              </span>
            </div>

            <div className="flex items-center justify-between gap-3 sm:justify-end">
              <span className="hidden font-mono text-[11px] text-[#475569] md:inline">
                {pickText(translations.hero.shortcutHint, language)}
              </span>

              <button
                type="button"
                onClick={onAnalyze}
                disabled={isScanning}
                className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-5 py-2.5 text-sm font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] disabled:cursor-wait disabled:opacity-75 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:w-auto"
              >
                <FileSearch className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
                <span>
                  {isScanning
                    ? pickText(translations.hero.analyzingBtn, language)
                    : pickText(translations.hero.analyzeBtn, language)}
                </span>
              </button>
            </div>
          </div>

          {/* History Persistence Privacy Toggle */}
          {onToggleSaveHistory && (
            <div className="mt-3 flex items-start justify-between gap-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-3 py-2 text-[11.5px] text-[#334155]">
              <label className="flex cursor-pointer items-start gap-2">
                <input
                  type="checkbox"
                  checked={saveHistoryEnabled}
                  onChange={(e) => onToggleSaveHistory(e.target.checked)}
                  data-testid="toggle-save-history-analyze"
                  className="mt-0.5 h-3.5 w-3.5 rounded border-[#14213D] text-[#D97706] focus:ring-[#D97706]"
                />
                <span>
                  {language === 'hi'
                    ? 'जाँच इतिहास सहेजें (OTP, PIN, पासवर्ड और UPI आईडी सहेजने से पहले मास्क किए जाते हैं; बिना सहेजे जाँचने हेतु बंद करें)'
                    : 'Save scan history (OTPs, PINs, passwords & UPI IDs are masked before saving; uncheck for zero persistence across online/offline modes)'}
                </span>
              </label>
            </div>
          )}

          {/* 5 Sample Message Chips */}
          <SampleChipBar
            samples={sampleMessages}
            activeSampleId={activeSampleId}
            language={language}
            onSelectSample={onSelectSample}
          />

          {onOpenEmergencyMode && (
            <div className="mt-3 flex flex-col gap-2 rounded-md border border-[#B91C1C]/35 bg-[#FEF2F2] px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs font-medium text-[#7F1D1D]">
                {language === 'hi'
                  ? 'पहले ही संदिग्ध लिंक खोल दिया, OTP/PIN डाल दिया या पैसे ट्रांसफर कर दिए?'
                  : 'Already opened the link, entered OTP/PIN, or transferred money?'}
              </p>
              <button
                type="button"
                onClick={onOpenEmergencyMode}
                className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#B91C1C] bg-[#B91C1C] px-3.5 py-1.5 text-xs font-bold text-white transition-colors hover:bg-[#991B1B] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
              >
                <Siren className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {language === 'hi'
                    ? 'मैंने लिंक खोला या पैसे भेज दिए। अब क्या करूँ?'
                    : 'I clicked or paid. What should I do?'}
                </span>
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
