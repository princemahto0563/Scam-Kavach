import React from 'react';
import { BarChart2, BookOpen, FileCheck2, FileSearch, History, Lock, Phone } from 'lucide-react';
import type { AppSection, Language, ScanResult } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { RiskBadge } from '../common/RiskBadge';

interface SectionSidebarProps {
  activeSection: AppSection;
  activeResult: ScanResult | null;
  historyCount: number;
  language: Language;
  onSelectSection: (section: AppSection) => void;
}

export const SectionSidebar: React.FC<SectionSidebarProps> = ({
  activeSection,
  activeResult,
  historyCount,
  language,
  onSelectSection,
}) => {
  const navItems: {
    id: AppSection;
    label: string;
    mobileLabel: string;
    icon: React.ElementType;
    badge?: string;
  }[] = [
    {
      id: 'analyze',
      label: pickText(translations.nav.analyze, language),
      mobileLabel: pickText(translations.nav.analyze, language),
      icon: FileSearch,
    },
    {
      id: 'report',
      label: pickText(translations.nav.report, language),
      mobileLabel: pickText(translations.nav.mobileReport, language),
      icon: FileCheck2,
      badge: activeResult ? pickText(translations.nav.activeScanTag, language) : undefined,
    },
    {
      id: 'history',
      label: pickText(translations.nav.history, language),
      mobileLabel: pickText(translations.nav.mobileHistory, language),
      icon: History,
      badge: String(historyCount),
    },
    {
      id: 'feature_phone',
      label: pickText(translations.nav.featurePhone, language),
      mobileLabel: pickText(translations.nav.mobileFeaturePhone, language),
      icon: Phone,
    },
    {
      id: 'learn',
      label: pickText(translations.nav.learn, language),
      mobileLabel: pickText(translations.nav.mobileLearn, language),
      icon: BookOpen,
    },
    {
      id: 'reliability',
      label: pickText(translations.nav.reliability, language),
      mobileLabel: pickText(translations.nav.mobileReliability, language),
      icon: BarChart2,
    },
    {
      id: 'emergency',
      label: pickText({ en: 'Emergency Help', hi: 'इमरजेंसी मदद' }, language),
      mobileLabel: pickText({ en: 'SOS', hi: 'मदद' }, language),
      icon: function EmergencyNavIcon({ className }: { className?: string }) {
        return (
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            className={className}
            aria-hidden="true"
          >
            <path d="M7 18v-6a5 5 0 1 1 10 0v6" />
            <path d="M5 21a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-1a2 2 0 0 0-2-2H7a2 2 0 0 0-2 2z" />
            <path d="M21 12h1" />
            <path d="M18.5 4.5 18 5" />
            <path d="M2 12h1" />
            <path d="M12 2v1" />
            <path d="m4.9 4.9.7.7" />
          </svg>
        );
      },
    },
  ];

  return (
    <>
      {/* Desktop Structured Section Sidebar */}
      <aside
        aria-label="Section navigation"
        className="hidden w-64 shrink-0 flex-col justify-between border-r border-[#D6CFC2] bg-[#F1ECE3]/55 px-4 py-6 lg:flex"
      >
        <div>
          <p className="mb-3 px-2 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[#475569]">
            {pickText(translations.nav.workspaceLabel, language)}
          </p>

          <nav className="space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectSection(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex min-h-[42px] w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left text-sm transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] ${
                    isActive
                      ? 'border-[#14213D] bg-[#FFFFFF] font-semibold text-[#14213D] shadow-2xs'
                      : 'border-transparent font-medium text-[#475569] hover:border-[#D6CFC2] hover:bg-[#FFFFFF]/70 hover:text-[#14213D]'
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        isActive ? 'text-[#B91C1C]' : 'text-[#475569]'
                      }`}
                      aria-hidden="true"
                    />
                    <span className="truncate">{item.label}</span>
                  </span>

                  {item.badge && (
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        item.id === 'report'
                          ? 'bg-[#FEF2F2] text-[#B91C1C]'
                          : 'bg-[#F1ECE3] text-[#475569]'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Active Investigation Mini-Card in Sidebar */}
          {activeResult && (
            <div className="mt-6 rounded-md border border-[#D6CFC2] bg-[#FFFFFF] p-3.5">
              <p className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                {pickText(translations.nav.report, language)}
              </p>
              <RiskBadge verdict={activeResult.verdict} language={language} />
              <p className="mt-2 line-clamp-2 text-xs leading-relaxed text-[#475569]">
                {activeResult.input}
              </p>
              <button
                type="button"
                onClick={() => onSelectSection('report')}
                className="mt-2.5 text-xs font-semibold text-[#B45309] underline underline-offset-4 hover:text-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706]"
              >
                {pickText(translations.hero.deskCard.viewReportBtn, language)} →
              </button>
            </div>
          )}
        </div>

        {/* Zero-Fetch Policy Reminder */}
        <div className="mt-8 rounded-md border border-[#15803D]/30 bg-[#F0FDF4]/80 p-3.5">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#15803D]">
            <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{pickText(translations.nav.sidebarSafetyTitle, language)}</span>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-[#475569]">
            {pickText(translations.nav.sidebarSafetyNote, language)}
          </p>
        </div>
      </aside>

      {/* Tablet & Mobile Compact Section Bar */}
      <nav
        aria-label="Mobile section navigation"
        className="border-b border-[#D6CFC2] bg-[#F1ECE3]/80 px-3 py-2 lg:hidden"
      >
        <div className="mx-auto grid max-w-4xl grid-cols-4 gap-1 sm:grid-cols-7">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                aria-label={item.label}
                aria-current={isActive ? 'page' : undefined}
                className={`flex min-h-[44px] min-w-0 flex-col items-center justify-center gap-0.5 rounded border px-1 py-1.5 text-[10.5px] leading-tight transition-colors focus-visible:outline-2 focus-visible:outline-[#D97706] sm:flex-row sm:gap-1.5 sm:px-2 sm:text-xs ${
                  isActive
                    ? 'border-[#14213D] bg-[#FFFFFF] font-semibold text-[#14213D]'
                    : 'border-transparent font-medium text-[#475569] hover:bg-[#FFFFFF]/60'
                }`}
              >
                <Icon
                  className={`h-3.5 w-3.5 shrink-0 ${isActive ? 'text-[#B91C1C]' : 'text-[#475569]'}`}
                  aria-hidden="true"
                />
                <span className="max-w-full truncate">{item.mobileLabel}</span>
              </button>
            );
          })}
        </div>
      </nav>
    </>
  );
};
