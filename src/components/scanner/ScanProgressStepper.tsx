import React from 'react';
import { Check, Cpu, Globe, MessageSquareWarning } from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';

interface ScanProgressStepperProps {
  isScanning: boolean;
  currentStage: number; // 0 = idle/done, 1 = Domain, 2 = Language, 3 = ML
  mlUnavailable?: boolean;
  showColdStartHint?: boolean;
  language: Language;
}

export const ScanProgressStepper: React.FC<ScanProgressStepperProps> = ({
  isScanning,
  currentStage,
  mlUnavailable = false,
  showColdStartHint = false,
  language,
}) => {
  const stages = [
    {
      step: 1,
      label: pickText(translations.stepper.stages.domain, language),
      icon: Globe,
    },
    {
      step: 2,
      label: pickText(translations.stepper.stages.language, language),
      icon: MessageSquareWarning,
    },
    {
      step: 3,
      label: pickText(translations.stepper.stages.ml, language),
      icon: Cpu,
    },
  ];

  return (
    <section
      aria-label={pickText(translations.stepper.title, language)}
      className="mt-5 rounded-md border border-[#D6CFC2] bg-[#FFFFFF] p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#14213D]">
          {pickText(translations.stepper.title, language)}
        </p>
        <span className="rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2 py-0.5 font-mono text-[10px] font-medium text-[#475569]">
          {isScanning
            ? language === 'hi'
              ? 'जाँच जारी...'
              : 'INSPECTING...'
            : mlUnavailable
              ? language === 'hi'
                ? 'स्थानीय फ़ॉलबैक'
                : 'LOCAL FALLBACK'
              : language === 'hi'
                ? 'संपन्न'
                : 'COMPLETE'}
        </span>
      </div>

      <ol className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        {stages.map((item) => {
          const Icon = item.icon;
          const isCompleted = !isScanning || currentStage > item.step;
          const isCurrent = isScanning && currentStage === item.step;
          const isFallbackMl = item.step === 3 && mlUnavailable && !isScanning;

          return (
            <li
              key={item.step}
              className={`flex items-center gap-2.5 rounded border px-3 py-2.5 text-xs transition-colors ${
                isCurrent
                  ? 'border-[#D97706] bg-[#FFFBEB] font-semibold text-[#14213D]'
                  : isCompleted
                    ? isFallbackMl
                      ? 'border-[#D97706]/50 bg-[#FFFBEB] text-[#B45309]'
                      : 'border-[#15803D]/40 bg-[#F0FDF4]/60 text-[#14213D]'
                    : 'border-[#D6CFC2] bg-[#FAF7F2] text-[#475569]'
              }`}
            >
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-bold ${
                  isCurrent
                    ? 'border-[#D97706] bg-[#D97706] text-[#FFFFFF]'
                    : isCompleted && !isFallbackMl
                      ? 'border-[#15803D] bg-[#15803D] text-[#FFFFFF]'
                      : 'border-[#D6CFC2] bg-[#FFFFFF] text-[#475569]'
                }`}
              >
                {isCompleted && !isFallbackMl ? (
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  item.step
                )}
              </span>

              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <Icon className="h-3.5 w-3.5 shrink-0 text-[#475569]" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </div>
              </div>
            </li>
          );
        })}
      </ol>

      <p className="mt-3 text-xs leading-relaxed text-[#475569]">
        {pickText(translations.stepper.notice, language)}
      </p>
      {isScanning && showColdStartHint && (
        <p className="mt-2 rounded border border-[#D97706]/40 bg-[#FFFBEB] px-3 py-2 text-xs font-medium text-[#14213D]">
          {pickText(translations.stepper.coldStartHint, language)}
        </p>
      )}
    </section>
  );
};
