import React, { useState } from 'react';
import {
  AlertTriangle,
  FileCode2,
  FileSearch,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldX,
} from 'lucide-react';
import type { Language, SandboxInspectResponse, UrlAnatomy } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { useDelayedPending } from '../../hooks/useDelayedPending';
import { ApiClientError, postSandboxInspect } from '../../services/apiClient';
import { RiskBadge } from '../common/RiskBadge';

interface SafeSandboxCardProps {
  urlAnatomy: UrlAnatomy;
  language: Language;
  onAnalyzeSandboxText?: (text: string) => void;
}

function normalizeUrlForSandbox(rawUrl: string, scheme: string): string {
  const trimmed = rawUrl.trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (scheme === 'http' || scheme === 'https') return `${scheme}://${trimmed}`;
  return `https://${trimmed}`;
}

export const SafeSandboxCard: React.FC<SafeSandboxCardProps> = ({
  urlAnatomy,
  language,
  onAnalyzeSandboxText,
}) => {
  const [result, setResult] = useState<SandboxInspectResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const showWakeHint = useDelayedPending(isLoading, 2000);
  const [clientError, setClientError] = useState<string | null>(null);

  const sb = translations.urlAnatomy.sandbox;
  const targetUrl = normalizeUrlForSandbox(urlAnatomy.rawUrl, urlAnatomy.scheme);

  const handleInspect = async () => {
    setIsLoading(true);
    setClientError(null);
    try {
      const response = await postSandboxInspect(targetUrl);
      setResult(response);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 429) {
        setClientError(err.message);
      } else {
        setClientError(pickText(sb.timeoutOrOfflineError, language));
      }
      setResult(null);
    } finally {
      setIsLoading(false);
    }
  };

  const formatTimestamp = (iso: string) => {
    try {
      return new Intl.DateTimeFormat(language === 'hi' ? 'hi-IN' : 'en-IN', {
        dateStyle: 'medium',
        timeStyle: 'short',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  };

  const consentTextPayload = result
    ? [
        result.finalUrl ?? result.requestedUrl,
        result.pageTitle,
        result.metaDescription,
        result.visibleText,
      ]
        .filter((s): s is string => Boolean(s && s.trim()))
        .join('\n\n')
    : '';

  return (
    <div className="mt-4 rounded-md border border-[#14213D]/25 bg-[#FFFFFF] p-3.5 sm:p-4">
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-bold text-[#14213D]">
            <FileCode2 className="h-4 w-4 text-[#14213D]" aria-hidden="true" />
            <span>{pickText(sb.heading, language)}</span>
          </div>
          <p className="mt-0.5 text-[11px] leading-relaxed text-[#475569]">
            {pickText(sb.disclosure, language)}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleInspect()}
          disabled={isLoading}
          className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] disabled:cursor-wait disabled:opacity-65 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 text-[#D97706] ${isLoading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>
            {isLoading
              ? pickText(sb.loadingBtn, language)
              : result
                ? pickText(sb.reinspectBtn, language)
                : pickText(sb.inspectBtn, language)}
          </span>
        </button>
      </div>

      {isLoading && showWakeHint && (
        <p className="mt-3 rounded border border-[#D97706]/45 bg-[#FFFBEB] px-3 py-2 text-xs text-[#14213D]">
          {pickText(translations.backendStatus.coldStartWaitHint, language)}
        </p>
      )}

      {clientError && (
        <div
          role="alert"
          className="mt-3 rounded border border-[#B91C1C]/45 bg-[#FEF2F2] p-3 text-xs text-[#991B1B]"
        >
          <div className="flex items-start gap-2 font-bold">
            <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" aria-hidden="true" />
            <span>{pickText(sb.blockedBannerTitle, language)}</span>
          </div>
          <p className="mt-1 leading-relaxed">{clientError}</p>
        </div>
      )}

      {result && result.status !== 'inspected' && (
        <div
          role="alert"
          className="mt-3 space-y-2.5 rounded border border-[#B91C1C]/45 bg-[#FEF2F2] p-3.5 text-xs text-[#14213D]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-bold text-[#991B1B]">
              <ShieldX className="h-4 w-4 shrink-0 text-[#B91C1C]" aria-hidden="true" />
              <span>{pickText(sb.blockedBannerTitle, language)}</span>
            </div>
            <span className="rounded border border-[#B91C1C]/40 bg-[#FFFFFF] px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-[#B91C1C]">
              {result.status}
            </span>
          </div>

          {result.blockedOrFailedReason && (
            <p className="leading-relaxed text-[#7F1D1D]">
              {pickText(result.blockedOrFailedReason, language)}
            </p>
          )}

          <div className="flex flex-wrap gap-3 font-mono text-[10px] text-[#475569]">
            {result.httpStatus != null && (
              <span>
                {pickText(sb.metaStatusLabel, language)}: {result.httpStatus}
              </span>
            )}
            {result.contentType && (
              <span>
                {pickText(sb.metaTypeLabel, language)}: {result.contentType}
              </span>
            )}
            <span>
              {pickText(sb.metaTimeLabel, language)}: {formatTimestamp(result.inspectedAt)}
            </span>
          </div>

          {result.redirectChain.length > 0 && (
            <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
              <p className="mb-1 font-mono text-[10px] font-semibold uppercase text-[#475569]">
                {pickText(sb.redirectHeading, language)}
              </p>
              <ol className="space-y-1 font-mono text-[11px] text-[#14213D]">
                {result.redirectChain.map((hop) => (
                  <li key={hop.step} className="break-all">
                    #{hop.step} [{hop.statusCode}] {hop.url}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}

      {result && result.status === 'inspected' && (
        <div className="mt-4 space-y-3.5 border-t border-[#D6CFC2] pt-3.5">
          {/* Mandatory Static Execution Policy Disclosure */}
          <div className="flex items-center gap-2 rounded border border-[#14213D]/25 bg-[#F1ECE3] px-3 py-2 text-[11px] font-semibold text-[#14213D]">
            <Lock className="h-3.5 w-3.5 shrink-0 text-[#15803D]" aria-hidden="true" />
            <span>{pickText(result.executionPolicyNote, language)}</span>
          </div>

          {/* HTTP Status / MIME / Bytes / Timestamp */}
          <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            <div className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5">
              <dt className="font-mono text-[10px] uppercase text-[#475569]">
                {pickText(sb.metaStatusLabel, language)}
              </dt>
              <dd className="mt-0.5 font-mono font-bold text-[#14213D]">
                {result.httpStatus ?? '—'}
              </dd>
            </div>

            <div className="min-w-0 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5">
              <dt className="font-mono text-[10px] uppercase text-[#475569]">
                {pickText(sb.metaTypeLabel, language)}
              </dt>
              <dd
                title={result.contentType ?? 'text/html'}
                className="mt-0.5 break-all font-mono font-semibold text-[#14213D]"
              >
                {result.contentType ?? 'text/html'}
              </dd>
            </div>

            <div className="min-w-0 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5">
              <dt className="font-mono text-[10px] uppercase text-[#475569]">
                {pickText(sb.metaSizeLabel, language)}
              </dt>
              <dd className="mt-0.5 font-mono font-semibold tabular-nums text-[#14213D]">
                {(result.bytesRead / 1024).toFixed(1)} KB
              </dd>
            </div>

            <div className="min-w-0 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5">
              <dt className="font-mono text-[10px] uppercase text-[#475569]">
                {pickText(sb.metaTimeLabel, language)}
              </dt>
              <dd
                title={formatTimestamp(result.inspectedAt)}
                className="mt-0.5 break-words font-mono text-[11px] font-medium text-[#14213D]"
              >
                {formatTimestamp(result.inspectedAt)}
              </dd>
            </div>
          </dl>

          {/* Redirect Chain */}
          <div className="rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3 text-xs">
            <p className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(sb.redirectHeading, language)}
            </p>
            {result.redirectChain.length === 0 ? (
              <p className="font-mono text-[11px] text-[#475569]">
                {pickText(sb.noRedirects, language)}
              </p>
            ) : (
              <ol className="space-y-1 font-mono text-[11px] text-[#14213D]">
                {result.redirectChain.map((hop) => (
                  <li key={hop.step} className="break-all">
                    #{hop.step} [{hop.statusCode}] {hop.url}
                  </li>
                ))}
                {result.finalUrl && (
                  <li className="font-bold break-all text-[#15803D]">
                    Final [{result.httpStatus ?? 200}] {result.finalUrl}
                  </li>
                )}
              </ol>
            )}
          </div>

          {/* Escaped Plain Text Title, Description, Body */}
          <div className="space-y-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3 text-xs">
            <div className="min-w-0">
              <span className="font-mono text-[10px] font-semibold uppercase text-[#475569]">
                {pickText(sb.titleLabel, language)}:
              </span>{' '}
              <span
                title={result.pageTitle ?? undefined}
                className="font-bold break-words [overflow-wrap:anywhere] text-[#14213D]"
              >
                {result.pageTitle ?? pickText(translations.urlAnatomy.noneValue, language)}
              </span>
            </div>

            {result.metaDescription && (
              <div className="min-w-0">
                <span className="font-mono text-[10px] font-semibold uppercase text-[#475569]">
                  {pickText(sb.descriptionLabel, language)}:
                </span>{' '}
                <span className="break-words [overflow-wrap:anywhere] text-[#334155]">
                  {result.metaDescription}
                </span>
              </div>
            )}

            <div>
              <p className="mb-1 font-mono text-[10px] font-semibold uppercase text-[#475569]">
                {pickText(sb.visibleTextLabel, language)}
              </p>
              <div className="max-h-40 overflow-y-auto rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words text-[#14213D]">
                {result.visibleText ?? pickText(sb.noVisibleText, language)}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono text-[10px] text-[#475569]">
              <span>
                {pickText(sb.passiveTagsNote, language)}: &lt;script&gt; ({result.scriptTagCount}),
                &lt;iframe&gt; ({result.iframeCount})
              </span>
              {result.metaRefreshPresent && (
                <span className="font-semibold text-[#B45309]">
                  {pickText(sb.metaRefreshWarn, language)}
                </span>
              )}
            </div>
          </div>

          {/* Forms & Action Warnings */}
          <div className="rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3 text-xs">
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[10px] font-semibold uppercase text-[#475569]">
                {pickText(sb.formsHeading, language)} ({result.formCount})
              </span>
              {result.forms.some((f) => f.hasPasswordField || f.hasSensitiveField) && (
                <span className="inline-flex items-center gap-1 rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-2 py-0.5 font-mono text-[10px] font-bold text-[#B91C1C]">
                  <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                  <span>{pickText(sb.sensitiveFormBadge, language)}</span>
                </span>
              )}
            </div>

            {result.forms.length === 0 ? (
              <p className="text-[11px] text-[#475569]">{pickText(sb.noFormsText, language)}</p>
            ) : (
              <ul className="space-y-1.5">
                {result.forms.map((fm, fIdx) => (
                  <li
                    key={fIdx}
                    className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="font-bold text-[#14213D]">{fm.method}</span>{' '}
                    <span className="break-all text-[#475569]">{fm.action}</span>
                    {fm.fieldHints.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {fm.fieldHints.map((hint, hIdx) => (
                          <span
                            key={hIdx}
                            className="rounded bg-[#FEF2F2] px-1.5 py-0.5 text-[10px] font-semibold text-[#B91C1C]"
                          >
                            {hint}
                          </span>
                        ))}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Advisory Static Scam Intelligence + Consent-Only Analysis Action */}
          {result.advisoryVerdict && (
            <div className="rounded border border-[#14213D]/20 bg-[#FFFFFF] p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-bold text-[#14213D]">
                  <AlertTriangle className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                  <span>{pickText(sb.advisoryHeading, language)}</span>
                </div>
                <RiskBadge verdict={result.advisoryVerdict} language={language} />
              </div>

              {result.advisorySummary && (
                <p className="mt-1.5 text-[11px] leading-relaxed text-[#334155]">
                  {pickText(result.advisorySummary, language)}
                </p>
              )}

              {result.advisorySignals.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-4 text-[11px] text-[#475569]">
                  {result.advisorySignals.map((sig) => (
                    <li key={sig.id}>
                      <span className="font-semibold text-[#14213D]">
                        {pickText(sig.name, language)}:
                      </span>{' '}
                      {pickText(sig.explanation, language)}
                    </li>
                  ))}
                </ul>
              )}

              {onAnalyzeSandboxText && consentTextPayload.length >= 4 && (
                <div className="mt-3 flex justify-end">
                  <button
                    type="button"
                    onClick={() => onAnalyzeSandboxText(consentTextPayload.slice(0, 2000))}
                    className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D] bg-[#14213D] px-3 py-1.5 text-[11px] font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[34px]"
                  >
                    <FileSearch className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                    <span>{pickText(sb.analyzeConsentBtn, language)}</span>
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
