import React from 'react';
import { AlertCircle, ArrowUpRight, ExternalLink, PhoneCall, ShieldCheck } from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { scamAwarenessCards } from '../../data/scamPatterns';
import { SectionHeading } from '../common/SectionHeading';
import { SpotTheScamQuiz } from './SpotTheScamQuiz';

interface AwarenessSectionProps {
  language: Language;
  onLoadSampleById: (sampleId: string) => void;
}

export const AwarenessSection: React.FC<AwarenessSectionProps> = ({
  language,
  onLoadSampleById,
}) => {
  return (
    <section id="learn" className="space-y-8">
      <div>
        <SectionHeading
          eyebrow="SCAM LITERACY"
          title={pickText(translations.awareness.title, language)}
          subtitle={pickText(translations.awareness.subtitle, language)}
        />

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2 xl:grid-cols-3">
          {scamAwarenessCards.map((card) => (
            <article
              key={card.id}
              className="flex flex-col justify-between rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <h3 className="font-display text-lg font-bold text-[#14213D]">
                    {pickText(card.title, language)}
                  </h3>
                  <span className="shrink-0 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#475569]">
                    {pickText(card.badge, language)}
                  </span>
                </div>

                <p className="mt-2.5 text-sm leading-relaxed text-[#475569]">
                  {pickText(card.explanation, language)}
                </p>

                <div className="mt-4 border-t border-[#D6CFC2]/70 pt-3">
                  <p className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#B91C1C]">
                    <AlertCircle className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{pickText(translations.awareness.signsLabel, language)}</span>
                  </p>
                  <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-[#14213D]">
                    {card.warningSigns[language].map((sign, idx) => (
                      <li key={idx}>{sign}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="mt-4 space-y-3 border-t border-[#D6CFC2]/70 pt-3">
                <div className="rounded border border-[#15803D]/30 bg-[#F0FDF4] p-3">
                  <p className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#15803D]">
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{pickText(translations.awareness.safeLabel, language)}</span>
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-[#14213D]">
                    {pickText(card.howToStaySafe, language)}
                  </p>
                </div>

                {card.relatedSampleId && (
                  <button
                    type="button"
                    onClick={() => onLoadSampleById(card.relatedSampleId!)}
                    className="inline-flex min-h-[40px] w-full items-center justify-center gap-1.5 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-3 py-2 text-xs font-semibold text-[#14213D] transition-colors hover:border-[#14213D] hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                  >
                    <span>{pickText(translations.awareness.trySampleBtn, language)}</span>
                    <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </article>
          ))}
        </div>
      </div>

      {/* Interactive 3-Scenario Mini-Quiz */}
      <SpotTheScamQuiz language={language} />

      {/* Official Indian Reporting Directory */}
      <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h3 className="font-display text-lg font-bold text-[#14213D]">
              {pickText(translations.awareness.officialResourcesTitle, language)}
            </h3>
            <p className="mt-1 max-w-2xl text-sm text-[#475569]">
              {pickText(translations.awareness.officialResourcesSubtitle, language)}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-[#B91C1C]/40 bg-[#FEF2F2] px-3.5 py-2 font-mono text-xs font-bold text-[#B91C1C]">
              <PhoneCall className="h-4 w-4" aria-hidden="true" />
              <span>Helpline 1930</span>
            </span>

            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-[#14213D] bg-[#14213D] px-4 py-2 text-xs font-semibold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
            >
              <span>{pickText(translations.nextSteps.cyberBtn, language)}</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>

            <a
              href="https://sancharsaathi.gov.in"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-[#14213D] bg-[#FFFBEB] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
            >
              <span>{pickText(translations.nextSteps.chakshuBtn, language)}</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
        </div>
      </div>
    </section>
  );
};
