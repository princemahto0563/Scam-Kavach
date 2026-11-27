import React from 'react';
import { ExternalLink, PhoneCall, ShieldAlert } from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { SectionHeading } from '../common/SectionHeading';

interface SafetyActionPanelProps {
  language: Language;
}

export const SafetyActionPanel: React.FC<SafetyActionPanelProps> = ({ language }) => {
  return (
    <section id="safety-next" className="pt-2">
      <SectionHeading
        eyebrow="ACTION GUIDE"
        title={pickText(translations.nextSteps.title, language)}
        subtitle={pickText(translations.nextSteps.subtitle, language)}
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {translations.nextSteps.steps.map((step, index) => (
          <div
            key={index}
            className="flex flex-col justify-between rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs"
          >
            <div>
              <span className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#14213D] bg-[#F1ECE3] font-mono text-xs font-bold text-[#14213D]">
                0{index + 1}
              </span>
              <h3 className="mt-3 font-display text-base font-bold text-[#14213D]">
                {pickText(step.title, language)}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-[#475569]">
                {pickText(step.desc, language)}
              </p>
            </div>

            {index === 2 && (
              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#D6CFC2] pt-3">
                <span className="inline-flex items-center gap-1.5 rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-2.5 py-1 font-mono text-xs font-bold text-[#B91C1C]">
                  <PhoneCall className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>1930</span>
                </span>
                <a
                  href="https://cybercrime.gov.in"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[36px] items-center gap-1 rounded border border-[#14213D] bg-[#14213D] px-3 py-1.5 text-xs font-semibold text-[#FFFFFF] hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <span>{pickText(translations.nextSteps.cyberBtn, language)}</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Official Chakshu (Sanchar Saathi) Proactive Reporting Resource */}
      <div className="mt-4 flex flex-col gap-4 rounded-lg border border-[#D97706]/50 bg-[#FFFBEB] p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#B45309]" aria-hidden="true" />
          <div>
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(translations.nextSteps.chakshuTitle, language)}
            </h3>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-[#475569]">
              {pickText(translations.nextSteps.chakshuDesc, language)}
            </p>
          </div>
        </div>

        <a
          href="https://sancharsaathi.gov.in"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-[#14213D] bg-[#FFFFFF] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
        >
          <span>{pickText(translations.nextSteps.chakshuBtn, language)}</span>
          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </a>
      </div>
    </section>
  );
};
