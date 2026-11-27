import React from 'react';
import { CheckCircle2, Download, Info, Layers, Puzzle, Smartphone, WifiOff } from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { usePwaInstall } from '../../hooks/usePwaInstall';

interface PwaInstallSectionProps {
  language: Language;
}

export const PwaInstallSection: React.FC<PwaInstallSectionProps> = ({ language }) => {
  const { isOffline, canPromptInstall, isInstalled, installOutcome, promptInstall } =
    usePwaInstall();

  return (
    <section
      aria-label={pickText(translations.pwa.sectionTitle, language)}
      className="mx-auto mb-5 max-w-[1440px] px-4 sm:px-6 lg:px-8"
    >
      <div className="rounded-lg border border-[#D6CFC2] bg-[#FFFFFF] p-4 shadow-2xs sm:p-5">
        {isOffline && (
          <div
            role="status"
            className="mb-4 flex items-start gap-2.5 rounded-md border border-[#B91C1C]/35 bg-[#FEF2F2] px-3.5 py-2.5 text-xs text-[#7F1D1D]"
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

        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div className="max-w-2xl">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded border border-[#14213D]/25 bg-[#F1ECE3] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#14213D]">
                  <Smartphone className="h-3 w-3 text-[#B45309]" aria-hidden="true" />
                  {isInstalled
                    ? pickText(translations.pwa.installedBadge, language)
                    : pickText(translations.pwa.installBadge, language)}
                </span>
                <span className="inline-flex items-center gap-1.5 rounded border border-[#15803D]/30 bg-[#F0FDF4] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#15803D]">
                  <Layers className="h-3 w-3" aria-hidden="true" />
                  {pickText(translations.pwa.sharedBackendBadge, language)}
                </span>
              </div>

              <h2 className="mt-2 font-display text-base font-bold text-[#14213D] sm:text-lg">
                {pickText(translations.pwa.sectionTitle, language)}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[#475569] sm:text-sm">
                {pickText(translations.pwa.sectionDesc, language)}
              </p>
            </div>

            <div className="shrink-0">
              {canPromptInstall && (
                <button
                  type="button"
                  onClick={() => void promptInstall()}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-4 py-2 text-xs font-semibold text-[#FAF7F2] transition-colors hover:bg-[#1E3158] focus-visible:outline-2 focus-visible:outline-[#D97706]"
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  <span>{pickText(translations.pwa.installBtn, language)}</span>
                </button>
              )}

              {isInstalled && (
                <p className="inline-flex items-center gap-1.5 rounded border border-[#15803D]/30 bg-[#F0FDF4] px-3 py-1.5 text-xs font-medium text-[#15803D]">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{pickText(translations.pwa.installedNote, language)}</span>
                </p>
              )}

              {!isInstalled && installOutcome === 'dismissed' && (
                <p className="text-xs font-medium text-[#B45309]">
                  {pickText(translations.pwa.installDeclinedNote, language)}
                </p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
              <p className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#14213D]">
                <Smartphone className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
                <span>{pickText(translations.pwa.androidGuideTitle, language)}</span>
              </p>
              <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-xs leading-relaxed text-[#475569]">
                {translations.pwa.androidSteps.map((step, index) => (
                  <li key={index}>{pickText(step, language)}</li>
                ))}
              </ol>
            </div>

            <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
              <p className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#14213D]">
                <Puzzle className="h-3.5 w-3.5 text-[#14213D]" aria-hidden="true" />
                <span>{pickText(translations.pwa.extensionGuideTitle, language)}</span>
              </p>
              <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-xs leading-relaxed text-[#475569]">
                {translations.pwa.extensionSteps.map((step, index) => (
                  <li key={index}>{pickText(step, language)}</li>
                ))}
              </ol>
            </div>
          </div>

          <div className="flex items-start gap-2 rounded-md border border-[#D6CFC2] bg-[#F1ECE3]/70 px-3.5 py-2.5 text-xs text-[#334155]">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
            <div>
              <p className="font-semibold text-[#14213D]">
                {pickText(translations.pwa.demoJourneyTitle, language)}
              </p>
              <p className="mt-0.5 leading-relaxed">
                {pickText(translations.pwa.demoJourneyNote, language)}
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
