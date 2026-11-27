import React from 'react';
import { ShieldCheck } from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { PwaInstallSection } from '../pwa/PwaInstallSection';

interface FooterProps {
  language: Language;
}

export const Footer: React.FC<FooterProps> = ({ language }) => {
  return (
    <footer className="border-t border-[#D6CFC2] bg-[#F1ECE3] py-6">
      <PwaInstallSection language={language} />
      <div className="mx-auto flex max-w-[1440px] flex-col gap-4 px-4 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-[#15803D]" aria-hidden="true" />
          <div>
            <p className="font-display text-sm font-bold text-[#14213D]">
              {translations.brand.name} — {pickText(translations.brand.tagline, language)}
            </p>
            <p className="mt-1 max-w-2xl text-xs leading-relaxed text-[#475569]">
              {pickText(translations.footer.disclaimer, language)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs font-medium text-[#14213D]">
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 hover:border-[#14213D]"
          >
            cybercrime.gov.in
          </a>
          <a
            href="https://sancharsaathi.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 hover:border-[#14213D]"
          >
            sancharsaathi.gov.in
          </a>
        </div>
      </div>
    </footer>
  );
};
