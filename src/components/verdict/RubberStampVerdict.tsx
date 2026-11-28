import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import type { Language, RiskLevel, ScanResult } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { resolveScanSeverity } from '../../utils/riskSeverity';
import { SeverityBadge } from '../common/SeverityBadge';

interface RubberStampVerdictProps {
  result: ScanResult;
  language: Language;
}

const STAMP_THEME: Record<
  RiskLevel,
  {
    stampBorder: string;
    stampText: string;
    stampBg: string;
    barColor: string;
    icon: React.ElementType;
  }
> = {
  DANGEROUS: {
    stampBorder: 'border-[#B91C1C]',
    stampText: 'text-[#B91C1C]',
    stampBg: 'bg-[#FEF2F2]',
    barColor: 'bg-[#B91C1C]',
    icon: AlertOctagon,
  },
  SUSPICIOUS: {
    stampBorder: 'border-[#B45309]',
    stampText: 'text-[#B45309]',
    stampBg: 'bg-[#FFFBEB]',
    barColor: 'bg-[#B45309]',
    icon: AlertTriangle,
  },
  SAFE: {
    stampBorder: 'border-[#15803D]',
    stampText: 'text-[#15803D]',
    stampBg: 'bg-[#F0FDF4]',
    barColor: 'bg-[#15803D]',
    icon: CheckCircle2,
  },
};

export const RubberStampVerdict: React.FC<RubberStampVerdictProps> = ({ result, language }) => {
  const isUnverifiedOfflineSafe =
    (result.analysisSource === 'local_fallback' && result.verdict === 'SAFE') ||
    (result.analysisSource === 'local_fallback' &&
      result.verdict === 'SUSPICIOUS' &&
      result.evidenceAssessment?.ruleSignal === 'SAFE');
  const isMixedEvidence = result.evidenceAssessment?.status === 'mixed_evidence';
  const isMixedEvidenceSafe = !isUnverifiedOfflineSafe && isMixedEvidence && result.verdict === 'SAFE';

  const effectiveThemeKey: RiskLevel =
    isUnverifiedOfflineSafe || isMixedEvidenceSafe ? 'SUSPICIOUS' : result.verdict;
  const theme = STAMP_THEME[effectiveThemeKey];
  const Icon = theme.icon;

  const stampLabel = isUnverifiedOfflineSafe
    ? pickText(translations.verdict.unverifiedOffline, language)
    : isMixedEvidenceSafe
      ? pickText(translations.verdict.mixedEvidenceStamp, language)
      : pickText(translations.verdict.labels[result.verdict], language);

  const displaySummary = isUnverifiedOfflineSafe
    ? pickText(translations.verdict.offlineSafeWarning, language)
    : isMixedEvidenceSafe && result.evidenceAssessment
      ? `${pickText(result.evidenceAssessment.headline, language)} — ${pickText(
          result.evidenceAssessment.explanation,
          language
        )}`
      : pickText(result.summary, language);

  const severity = resolveScanSeverity(result);
  const clampedRiskScore = Math.min(96, Math.max(0, result.riskScore));
  const rawScorePct = (clampedRiskScore / 96) * 100;
  const clampedScorePct = Math.min(100, Math.max(0, rawScorePct));
  const barWidthPct = clampedRiskScore <= 0 ? 0 : Math.min(100, Math.max(clampedScorePct, 4));

  return (
    <div className="min-w-0 rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-4 shadow-xs sm:p-5">
      <div className="flex flex-col gap-5 md:flex-row md:items-center md:justify-between">
        {/* Tilted Double-Bordered Rubber Stamp */}
        <div className="flex min-w-0 flex-1 flex-col items-start gap-3 sm:flex-row sm:items-center sm:gap-4">
          <div
            role="status"
            aria-label={stampLabel}
            className={`rubber-stamp inline-flex max-w-full -rotate-1 items-center gap-2 rounded-sm px-3.5 py-2 font-display text-sm font-extrabold uppercase leading-snug break-words sm:-rotate-2 sm:max-w-[16rem] sm:px-4 sm:text-lg ${theme.stampBorder} ${theme.stampText} ${theme.stampBg}`}
          >
            <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />
            <span className="min-w-0 break-words">{stampLabel}</span>
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge level={severity.level} language={language} />
              <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#475569]">
                {pickText(result.scamCategory, language)}
              </p>
              {severity.overrideTriggered && (
                <span className="rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#991B1B]">
                  {pickText(translations.verdict.severityOverrideBadge, language)}
                </span>
              )}
              {result.analysisSource === 'local_fallback' ? (
                <span className="rounded border border-[#B45309]/40 bg-[#FFFBEB] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#B45309]">
                  {pickText(translations.backendStatus.fallbackStamp, language)}
                </span>
              ) : (
                <span className="rounded border border-[#15803D]/35 bg-[#F0FDF4] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#15803D]">
                  {pickText(translations.backendStatus.backendStamp, language)}
                </span>
              )}
              {isMixedEvidence && (
                <span className="rounded border border-[#B45309]/50 bg-[#FFFBEB] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B45309]">
                  {pickText(translations.verdict.mixedEvidenceStamp, language)}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-sm leading-relaxed text-[#14213D]">
              {displaySummary}
            </p>
          </div>
        </div>

        {/* Horizontal Editorial Rule Risk Score Meter (No circular gauge) */}
        <div className="w-full shrink-0 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 md:w-60">
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(translations.verdict.riskScoreLabel, language)}
            </span>
            <span className={`font-mono text-xl font-bold tabular-nums ${theme.stampText}`}>
              {result.riskScore}
              <span className="text-xs font-normal text-[#475569]">/96</span>
            </span>
          </div>
          <div
            className="mt-2 h-2.5 w-full overflow-hidden rounded-xs border border-[#D6CFC2] bg-[#F1ECE3]"
            role="progressbar"
            aria-valuenow={clampedRiskScore}
            aria-valuemin={0}
            aria-valuemax={96}
            aria-label={pickText(translations.verdict.riskScoreLabel, language)}
          >
            <div
              className={`h-full transition-all duration-300 ${theme.barColor}`}
              style={{ width: `${barWidthPct}%` }}
            />
          </div>
          <p className="mt-1.5 font-mono text-[10px] text-[#475569]">
            {pickText(translations.verdict.scoreMethodHint, language)}
          </p>
        </div>
      </div>

      {/* Centralized Severity Explanation & Guidance */}
      <div className="mt-4 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2]/70 pb-2">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#475569]">
              {pickText(translations.verdict.severityLabel, language)}:
            </span>
            <SeverityBadge level={severity.level} language={language} compact />
          </div>
          <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#475569]">
            <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{pickText(severity.scoreCaveat, language)}</span>
          </span>
        </div>
        <p className="mt-2 font-medium leading-relaxed text-[#14213D]">
          {pickText(severity.explanation, language)}
        </p>
        <p className="mt-1 leading-relaxed text-[#334155]">
          <strong className="text-[#14213D]">
            {pickText(translations.verdict.severityGuidanceLabel, language)}:
          </strong>{' '}
          {pickText(severity.guidance, language)}
        </p>
        {severity.overrideTriggered && (
          <p className="mt-1 font-mono text-[11px] text-[#991B1B]">
            {pickText(severity.rationale, language)}
          </p>
        )}
      </div>

      {/* Supporting Detection Signals */}
      <div className="mt-4 border-t border-[#D6CFC2]/70 pt-3">
        <p className="mb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#475569]">
          {pickText(translations.verdict.signalsHeading, language)}
        </p>
        <div className="flex flex-wrap gap-2">
          {result.supportingSignals.map((sig, idx) => (
            <span
              key={idx}
              className="rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2.5 py-1 text-xs font-medium text-[#14213D]"
            >
              {pickText(sig, language)}
            </span>
          ))}
        </div>
      </div>
    </div>
  );

  
};
