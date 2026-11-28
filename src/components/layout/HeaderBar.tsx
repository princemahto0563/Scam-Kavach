import React from "react";
import { BarChart2 } from "lucide-react";
import type { AppSection, Language } from "../../types/scan";
import { pickText, translations } from "../../data/translations";

interface HeaderBarProps {
  activeSection: AppSection;
  language: Language;
  onSelectSection: (section: AppSection) => void;
  onSelectLanguage: (lang: Language) => void;
}

export const HeaderBar: React.FC<HeaderBarProps> = ({
  activeSection,
  language,
  onSelectSection,
  onSelectLanguage,
}) => {
  const sectionLabels: Record<AppSection, string> = {
    analyze: pickText(translations.nav.analyze, language),
    report: pickText(translations.nav.report, language),
    history: pickText(translations.nav.history, language),
    feature_phone: pickText(translations.nav.featurePhone, language),
    learn: pickText(translations.nav.learn, language),
    reliability: pickText(translations.nav.reliability, language),
    emergency: pickText({ en: 'Emergency Mode', hi: 'इमरजेंसी मोड' }, language),
  };

  return (
    <header className="sticky top-0 z-40 border-b border-[#D6CFC2] bg-[#FAF7F2]/95 backdrop-blur-xs">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2.5 px-4 py-3 sm:flex-nowrap sm:gap-3 sm:px-6 lg:px-8">
        {/* Brand Identity */}
        <div className="flex items-center gap-4">
          <button
            type="button"
            onClick={() => onSelectSection("analyze")}
            className="flex items-center gap-3 rounded-md text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
          >
            <span
              className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-[#14213D] bg-[#FFFFFF] text-[#14213D]"
              aria-hidden="true"
            >
              <svg
                viewBox="0 0 32 32"
                fill="none"
                className="h-6 w-6"
                xmlns="http://www.w3.org/2000/svg"
              >
                <path
                  d="M16 3L6 7.5V15.5C6 22.1 10.3 27.6 16 29.5C21.7 27.6 26 22.1 26 15.5V7.5L16 3Z"
                  stroke="#14213D"
                  strokeWidth="2"
                  strokeLinejoin="round"
                />
                <path
                  d="M11.5 16.5L14.7 19.7L21 12.5"
                  stroke="#B91C1C"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>

            <div className="leading-tight">
              <div className="flex items-center gap-2">
                <span className="font-display text-lg font-extrabold tracking-tight text-[#14213D] sm:text-xl">
                  {translations.brand.name}
                </span>
                <span className="hidden rounded border border-[#D6CFC2] bg-[#F1ECE3] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#475569] sm:inline-block">
                  SW-16
                </span>
              </div>
              <p className="text-xs font-medium text-[#B45309]">
                {pickText(translations.brand.tagline, language)}
              </p>
            </div>
          </button>

          <span
            className="hidden h-6 w-px bg-[#D6CFC2] lg:inline-block"
            aria-hidden="true"
          />
          <p className="hidden font-mono text-xs font-medium text-[#475569] lg:block">
            {pickText(translations.nav.workspaceLabel, language)} /{" "}
            <span className="font-semibold text-[#14213D]">
              {sectionLabels[activeSection]}
            </span>
          </p>
        </div>

        {/* Reliability Shortcut & Prominent EN / हिंदी Segmented Toggle */}
        <div className="flex shrink-0 items-center gap-2 sm:gap-3">
          <a
            href="#reliability"
            onClick={(event) => {
              event.preventDefault();
              onSelectSection("reliability");
            }}
            aria-current={activeSection === "reliability" ? "page" : undefined}
            className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] ${
              activeSection === "reliability"
                ? "border-[#14213D] bg-[#14213D] text-[#FFFFFF]"
                : "border-[#14213D]/25 bg-[#FFFFFF] text-[#14213D] hover:border-[#14213D] hover:bg-[#F1ECE3]"
            }`}
          >
            <BarChart2
              className={`h-3.5 w-3.5 shrink-0 ${
                activeSection === "reliability" ? "text-[#FDE68A]" : "text-[#B45309]"
              }`}
              aria-hidden="true"
            />
            <span className="sm:hidden">
              {pickText(translations.nav.mobileReliability, language)}
            </span>
            <span className="hidden sm:inline">
              {pickText(translations.nav.reliability, language)}
            </span>
          </a>

          <div
            role="group"
            aria-label="Language selection"
            className="inline-flex shrink-0 rounded-md border border-[#14213D]/25 bg-[#F1ECE3] p-0.5"
          >
            <button
              type="button"
              onClick={() => onSelectLanguage("en")}
              aria-pressed={language === "en"}
              className={`min-h-[36px] rounded px-3 py-1 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] ${
                language === "en"
                  ? "bg-[#14213D] text-[#FFFFFF]"
                  : "text-[#14213D] hover:bg-[#FFFFFF]/60"
              }`}
            >
              EN
            </button>
            <button
              type="button"
              onClick={() => onSelectLanguage("hi")}
              aria-pressed={language === "hi"}
              className={`min-h-[36px] rounded px-3 py-1 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] ${
                language === "hi"
                  ? "bg-[#14213D] text-[#FFFFFF]"
                  : "text-[#14213D] hover:bg-[#FFFFFF]/60"
              }`}
            >
              हिंदी
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
