import React from 'react';
import {
  AlertTriangle,
  Cpu,
  Link2,
  ListChecks,
  MessageSquareText,
  ShieldCheck,
} from 'lucide-react';
import type { Language, MlSubModelResult, MlSubModelStatus, ScanResult } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { getNoRulesCalloutTone, isUnverifiedFallbackResult } from '../../utils/historyState';
import { resolveScanSeverity } from '../../utils/riskSeverity';
import { RiskBadge } from '../common/RiskBadge';
import { SeverityBadge } from '../common/SeverityBadge';

interface RiskBreakdownPanelProps {
  result: ScanResult;
  language: Language;
}

function getEffectiveSubModel(
  model: MlSubModelResult | null | undefined,
  defaultName: string,
  overallStatus: ScanResult['mlStatus']['status']
): MlSubModelResult {
  if (model) return model;
  const fallbackStatus: MlSubModelStatus =
    overallStatus === 'unavailable' ||
    overallStatus === 'pending_backend' ||
    overallStatus === 'pending_training'
      ? 'unavailable'
      : 'unavailable';
  return {
    modelName: defaultName,
    modelVersion: '1.0.0',
    status: fallbackStatus,
    prediction: null,
    rawScore: null,
    topIndicators: [],
    note: null,
  };
}

interface SubModelCardProps {
  title: string;
  icon: React.ElementType;
  subModel: MlSubModelResult;
  language: Language;
}

const SUB_STATUS_STYLE: Record<MlSubModelStatus, string> = {
  active: 'border-[#15803D]/40 bg-[#F0FDF4] text-[#15803D]',
  unsupported_script: 'border-[#B45309]/45 bg-[#FFFBEB] text-[#B45309]',
  unavailable: 'border-[#B91C1C]/35 bg-[#FEF2F2] text-[#B91C1C]',
  not_applicable: 'border-[#D6CFC2] bg-[#F1ECE3] text-[#475569]',
};

const MlClassifierCard: React.FC<SubModelCardProps> = ({
  title,
  icon: Icon,
  subModel,
  language,
}) => {
  const statusLabel = pickText(translations.breakdown.mlStatuses[subModel.status], language);

  return (
    <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2]/80 pb-2.5">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-[#14213D]" aria-hidden="true" />
          <div>
            <h4 className="text-sm font-bold text-[#14213D]">{title}</h4>
            <p className="font-mono text-[10px] text-[#475569]">
              {subModel.modelName} · v{subModel.modelVersion}
            </p>
          </div>
        </div>

        <span
          className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
            SUB_STATUS_STYLE[subModel.status]
          }`}
        >
          {statusLabel}
        </span>
      </div>

      {subModel.status === 'active' && (
        <div className="mt-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-2">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(translations.breakdown.predictionLabel, language)}
            </span>
            {subModel.prediction ? (
              <RiskBadge verdict={subModel.prediction} language={language} />
            ) : (
              <span className="font-mono text-xs text-[#475569]">—</span>
            )}
          </div>

          {subModel.rawScore != null && (
            <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-2 text-xs">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-mono text-[11px] font-semibold text-[#475569]">
                  {pickText(translations.breakdown.rawScoreLabel, language)}
                </span>
                <span className="font-mono text-sm font-bold tabular-nums text-[#14213D]">
                  {subModel.rawScore.toFixed(4)}
                </span>
              </div>
              <p className="mt-0.5 font-mono text-[10px] text-[#475569]">
                {pickText(translations.breakdown.rawScoreCaveat, language)}
              </p>
            </div>
          )}

          <div>
            <p className="mb-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
              {pickText(translations.breakdown.indicatorsLabel, language)}
            </p>
            {subModel.topIndicators.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {subModel.topIndicators.map((indicator, idx) => (
                  <code
                    key={`${indicator}-${idx}`}
                    className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 font-mono text-[11px] font-medium text-[#14213D]"
                  >
                    {indicator}
                  </code>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[#475569]">
                {pickText(translations.breakdown.noPositiveIndicators, language)}
              </p>
            )}
          </div>

          {subModel.note && (
            <p className="text-[11px] leading-relaxed text-[#475569]">
              {pickText(subModel.note, language)}
            </p>
          )}
        </div>
      )}

      {subModel.status === 'unsupported_script' && (
        <div className="mt-3 rounded border border-[#B45309]/40 bg-[#FFFBEB] p-3 text-xs leading-relaxed text-[#14213D]">
          {subModel.note
            ? pickText(subModel.note, language)
            : pickText(translations.breakdown.unsupportedDevanagariFallback, language)}
        </div>
      )}

      {subModel.status === 'unavailable' && (
        <div className="mt-3 rounded border border-[#B91C1C]/30 bg-[#FEF2F2]/75 p-3 text-xs leading-relaxed text-[#14213D]">
          {subModel.note
            ? pickText(subModel.note, language)
            : pickText(translations.breakdown.unavailableFallbackNote, language)}
        </div>
      )}

      {subModel.status === 'not_applicable' && (
        <p className="mt-3 text-xs leading-relaxed text-[#475569]">
          {subModel.note
            ? pickText(subModel.note, language)
            : pickText(translations.breakdown.mlStatuses.not_applicable, language)}
        </p>
      )}
    </div>
  );
};

export const RiskBreakdownPanel: React.FC<RiskBreakdownPanelProps> = ({ result, language }) => {
  const isFallback = result.analysisSource === 'local_fallback';
  const noRulesTone = getNoRulesCalloutTone(isFallback);
  const severity = resolveScanSeverity(result);
  const urlSubModel = getEffectiveSubModel(
    result.mlStatus.urlModel,
    'url-tfidf-lexical-logreg',
    result.mlStatus.status
  );
  const msgSubModel = getEffectiveSubModel(
    result.mlStatus.messageModel,
    'message-word-char-tfidf-logreg',
    result.mlStatus.status
  );

  return (
    <section className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs">
      <div className="mb-4 border-b border-[#D6CFC2] pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display text-lg font-bold text-[#14213D]">
            {pickText(translations.breakdown.title, language)}
          </h3>
          {result.mlStatus.inferenceLatencyMs != null && !isFallback && (
            <span className="inline-flex items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#475569]">
              <Cpu className="h-3 w-3 text-[#14213D]" aria-hidden="true" />
              <span>
                {pickText(translations.breakdown.latencyLabel, language)}:{' '}
                {result.mlStatus.inferenceLatencyMs} ms
              </span>
            </span>
          )}
        </div>
        <p className="mt-1.5 text-xs leading-relaxed text-[#475569]">
          {pickText(translations.breakdown.authorityNote, language)}
        </p>
      </div>

      {isFallback && (
        <div
          role="status"
          className="mb-4 flex items-start gap-2.5 rounded-md border border-[#B45309]/45 bg-[#FFFBEB] px-3.5 py-2.5 text-xs text-[#14213D]"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
          <p className="leading-relaxed">
            {pickText(translations.breakdown.fallbackReportNotice, language)}
          </p>
        </div>
      )}

      {result.evidenceAssessment && (
        <div
          role="status"
          className={`mb-4 rounded-md border p-3.5 text-xs ${
            result.evidenceAssessment.status === 'mixed_evidence'
              ? 'border-[#B45309]/55 bg-[#FFFBEB] text-[#14213D]'
              : result.evidenceAssessment.status === 'aligned'
                ? 'border-[#15803D]/35 bg-[#F0FDF4]/70 text-[#14213D]'
                : 'border-[#D6CFC2] bg-[#FAF7F2] text-[#14213D]'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-bold">
              {result.evidenceAssessment.status === 'mixed_evidence' ? (
                <AlertTriangle className="h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
              )}
              <span>{pickText(result.evidenceAssessment.headline, language)}</span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
              <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 font-semibold">
                {pickText(translations.breakdown.ruleSignalChip, language)}:{' '}
                {result.evidenceAssessment.ruleSignal}
              </span>
              <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 font-semibold">
                {pickText(translations.breakdown.mlSignalChip, language)}:{' '}
                {result.evidenceAssessment.mlSignal ?? '—'}
              </span>
              <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5">
                {pickText(translations.breakdown.confidenceLabel, language)}:{' '}
                {pickText(
                  translations.breakdown.confidenceLevels[
                    result.evidenceAssessment.mlConfidenceLevel
                  ],
                  language
                )}
              </span>
            </div>
          </div>
          <p className="mt-1.5 leading-relaxed text-[#334155]">
            {pickText(result.evidenceAssessment.explanation, language)}
          </p>
          {result.evidenceAssessment.disagreeingSignals.length > 0 && (
            <div className="mt-2 border-t border-[#B45309]/25 pt-2">
              <p className="font-mono text-[10px] font-semibold uppercase tracking-wide text-[#B45309]">
                {pickText(translations.breakdown.disagreementItemsLabel, language)}
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-[#14213D]">
                {result.evidenceAssessment.disagreeingSignals.map((sig, idx) => (
                  <li key={idx}>{pickText(sig, language)}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        {/* Left: Deterministic Rule Engine (Authoritative Verdict Source) */}
        <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2]/80 pb-2.5">
            <div className="flex items-center gap-2">
              <ListChecks className="h-4 w-4 text-[#15803D]" aria-hidden="true" />
              <h4 className="text-sm font-bold text-[#14213D]">
                {pickText(translations.breakdown.rulesTitle, language)}
              </h4>
            </div>
            <span
              className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                isFallback
                  ? 'border-[#B45309]/40 bg-[#FFFBEB] text-[#B45309]'
                  : 'border-[#15803D]/40 bg-[#F0FDF4] text-[#15803D]'
              }`}
            >
              {isFallback
                ? pickText(translations.breakdown.rulesActiveFallback, language)
                : pickText(translations.breakdown.rulesActiveBackend, language)}
            </span>
          </div>

          {/* Heuristic Risk Score Summary inside Rule Engine Section */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-2.5">
            <div>
              <p className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                {pickText(translations.breakdown.rulesScoreLabel, language)}
              </p>
              <p className="mt-0.5 font-mono text-[10px] text-[#475569]">
                {pickText(translations.verdict.scoreMethodHint, language)}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-lg font-bold tabular-nums text-[#14213D]">
                {result.riskScore}
                <span className="text-xs font-normal text-[#475569]">/100</span>
              </span>
              <SeverityBadge level={severity.level} language={language} compact />
              <RiskBadge
                verdict={result.evidenceAssessment?.ruleSignal ?? result.verdict}
                language={language}
                unverifiedFallback={isFallback}
                unverifiedSafeLabel={isUnverifiedFallbackResult(result)}
              />
            </div>
          </div>

          {result.ruleHits.length === 0 ? (
            <div
              className={`flex items-start gap-2 rounded border p-3 text-xs leading-relaxed text-[#14213D] ${
                noRulesTone === 'amber'
                  ? 'border-[#B45309]/45 bg-[#FFFBEB]'
                  : 'border-[#15803D]/30 bg-[#F0FDF4]/70'
              }`}
            >
              {noRulesTone === 'amber' ? (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
              )}
              <p>
                {noRulesTone === 'amber'
                  ? pickText(translations.breakdown.noRulesHitFallback, language)
                  : pickText(translations.breakdown.noRulesHit, language)}
              </p>
            </div>
          ) : (
            <ul className="space-y-2.5">
              {result.ruleHits.map((rule) => (
                <li
                  key={rule.id}
                  className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-[#14213D]">
                      {pickText(rule.name, language)}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-[#475569]">
                        {rule.source}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold tabular-nums ${
                          rule.severity === 'high'
                            ? 'bg-[#FEF2F2] text-[#B91C1C]'
                            : 'bg-[#FFFBEB] text-[#B45309]'
                        }`}
                      >
                        +{rule.points} pts
                      </span>
                    </div>
                  </div>
                  <p className="mt-1 leading-relaxed text-[#475569]">
                    {pickText(rule.explanation, language)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Right: Separate URL ML Classifier & Message ML Classifier */}
        <div className="space-y-4">
          <MlClassifierCard
            title={pickText(translations.breakdown.urlMlTitle, language)}
            icon={Link2}
            subModel={urlSubModel}
            language={language}
          />
          <MlClassifierCard
            title={pickText(translations.breakdown.msgMlTitle, language)}
            icon={MessageSquareText}
            subModel={msgSubModel}
            language={language}
          />
        </div>
      </div>
    </section>
  );
};
