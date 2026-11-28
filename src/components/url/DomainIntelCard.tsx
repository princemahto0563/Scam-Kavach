import React, { useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  GlobeLock,
  Info,
  RefreshCw,
  SearchCode,
} from 'lucide-react';
import type {
  DiffOp,
  DomainIntelResponse,
  Language,
  UrlAnatomy,
} from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { useDelayedPending } from '../../hooks/useDelayedPending';
import { postDomainIntel } from '../../services/apiClient';

interface DomainIntelCardProps {
  urlAnatomy: UrlAnatomy;
  language: Language;
  onDomainIntelLoaded?: (rawUrl: string, intel: DomainIntelResponse) => void;
}

const SUSPICIOUS_TOKEN_STYLE: Record<DiffOp, string> = {
  equal: 'text-[#14213D]',
  inserted: 'rounded-xs bg-[#FEF2F2] px-0.5 font-bold text-[#B91C1C] underline decoration-[#B91C1C]',
  substituted: 'rounded-xs bg-[#FFFBEB] px-0.5 font-bold text-[#B45309] underline decoration-[#B45309]',
  reordered: 'rounded-xs bg-[#FFFBEB] px-0.5 font-bold text-[#B45309] underline decoration-dashed decoration-[#B45309]',
  homograph: 'rounded-xs bg-[#FEF2F2] px-0.5 font-extrabold text-[#991B1B] underline decoration-wavy decoration-[#B91C1C]',
  missing: 'text-[#B45309]',
};

const OFFICIAL_TOKEN_STYLE: Record<DiffOp, string> = {
  equal: 'text-[#15803D]',
  missing: 'rounded-xs border border-dashed border-[#15803D]/50 bg-[#F0FDF4] px-0.5 font-bold text-[#166534]',
  substituted: 'rounded-xs bg-[#F0FDF4] px-0.5 font-bold text-[#166534]',
  reordered: 'rounded-xs bg-[#F0FDF4] px-0.5 font-bold text-[#166534]',
  inserted: 'text-[#15803D]',
  homograph: 'text-[#15803D]',
};

export const DomainIntelCard: React.FC<DomainIntelCardProps> = ({
  urlAnatomy,
  language,
  onDomainIntelLoaded,
}) => {
  const [intel, setIntel] = useState<DomainIntelResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const showWakeHint = useDelayedPending(isLoading, 2000);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const di = translations.urlAnatomy.domainIntel;

  if (urlAnatomy.isIpHost) {
    return (
      <div className="mt-4 rounded-md border border-[#D6CFC2] bg-[#FFFFFF] px-3.5 py-2.5 text-xs text-[#475569]">
        {pickText(di.ipNotApplicable, language)}
      </div>
    );
  }

  const targetHost =
    urlAnatomy.tld && !urlAnatomy.isIpHost
      ? `${urlAnatomy.registeredDomain}.${urlAnatomy.tld}`
      : urlAnatomy.rawUrl;

  const handleInspectDomain = async () => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const response = await postDomainIntel(targetHost);
      setIntel(response);
      onDomainIntelLoaded?.(urlAnatomy.rawUrl, response);
    } catch {
      setErrorMsg(pickText(di.offlineError, language));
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

  return (
    <div className="mt-4 rounded-md border border-[#14213D]/20 bg-[#FFFFFF] p-3.5 sm:p-4">
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-bold text-[#14213D]">
            <GlobeLock className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <span>{pickText(di.heading, language)}</span>
          </div>
          <p className="mt-0.5 text-[11px] leading-relaxed text-[#475569]">
            {pickText(di.optInDisclosure, language)}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleInspectDomain()}
          disabled={isLoading}
          className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#14213D] bg-[#14213D] px-3 py-1.5 text-xs font-semibold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] disabled:cursor-wait disabled:opacity-65 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 text-[#D97706] ${isLoading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>
            {isLoading
              ? pickText(di.checkingBtn, language)
              : intel
                ? pickText(di.recheckBtn, language)
                : pickText(di.checkBtn, language)}
          </span>
        </button>
      </div>

      {isLoading && showWakeHint && (
        <p className="mt-3 rounded border border-[#D97706]/45 bg-[#FFFBEB] px-3 py-2 text-xs text-[#14213D]">
          {pickText(translations.backendStatus.coldStartWaitHint, language)}
        </p>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="mt-3 flex items-start gap-2 rounded border border-[#B45309]/45 bg-[#FFFBEB] p-3 text-xs text-[#14213D]"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
          <p>{errorMsg}</p>
        </div>
      )}

      {intel && (
        <div className="mt-4 space-y-4 border-t border-[#D6CFC2] pt-3.5">
          {/* 1. RDAP Registration Age Box */}
          <div className="rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[#14213D]">
                <CalendarClock className="h-4 w-4 text-[#14213D]" aria-hidden="true" />
                <span>{pickText(di.rdapTitle, language)}</span>
              </div>

              {intel.rdap.status === 'available' ? (
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${
                    intel.rdap.isNewlyRegistered
                      ? 'border-[#B91C1C]/45 bg-[#FEF2F2] text-[#B91C1C]'
                      : 'border-[#14213D]/30 bg-[#FFFFFF] text-[#14213D]'
                  }`}
                >
                  {intel.rdap.isNewlyRegistered
                    ? pickText(di.newlyRegisteredBadge, language)
                    : pickText(di.ageRecordedBadge, language)}
                </span>
              ) : (
                <span className="rounded border border-[#B45309]/45 bg-[#FFFBEB] px-2 py-0.5 font-mono text-[10px] font-bold text-[#B45309]">
                  {pickText(di.ageUnavailableBadge, language)}
                </span>
              )}
            </div>

            {intel.rdap.status === 'available' && intel.rdap.ageDays != null && (
              <dl className="mt-2.5 grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
                <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2.5 py-1.5">
                  <dt className="font-mono text-[10px] uppercase text-[#475569]">
                    {pickText(di.createdLabel, language)}
                  </dt>
                  <dd className="mt-0.5 font-mono font-semibold text-[#14213D]">
                    {intel.rdap.createdAt?.slice(0, 10) ?? '—'}
                  </dd>
                </div>

                <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2.5 py-1.5">
                  <dt className="font-mono text-[10px] uppercase text-[#475569]">
                    {pickText(di.ageDaysLabel, language)}
                  </dt>
                  <dd
                    className={`mt-0.5 font-mono font-bold tabular-nums ${
                      intel.rdap.isNewlyRegistered ? 'text-[#B91C1C]' : 'text-[#14213D]'
                    }`}
                  >
                    {intel.rdap.ageDays} {pickText(di.daysUnit, language)}
                  </dd>
                </div>

                <div className="min-w-0 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2.5 py-1.5">
                  <dt className="font-mono text-[10px] uppercase text-[#475569]">
                    {pickText(di.registrarLabel, language)}
                  </dt>
                  <dd
                    title={intel.rdap.registrar ?? undefined}
                    className="mt-0.5 break-words font-medium text-[#14213D]"
                  >
                    {intel.rdap.registrar ?? pickText(translations.urlAnatomy.noneValue, language)}
                  </dd>
                </div>
              </dl>
            )}

            <p className="mt-2.5 text-xs leading-relaxed text-[#475569]">
              {pickText(intel.rdap.note, language)}
            </p>

            <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[10px] text-[#475569]">
              {intel.rdap.registrySource && (
                <span>
                  {pickText(di.registryLabel, language)}: {intel.rdap.registrySource}
                </span>
              )}
              <span>
                {intel.rdap.cached
                  ? pickText(di.cachedTag, language)
                  : pickText(di.liveTag, language)}
              </span>
              <span>
                {pickText(di.lastCheckedLabel, language)}: {formatTimestamp(intel.rdap.lastCheckedAt)}
              </span>
            </div>
          </div>

          {/* 2. Character-Level Look-Alike & Punycode Visualizer */}
          <div className="rounded border border-[#D6CFC2] bg-[#FAF7F2] p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[#14213D]">
                <SearchCode className="h-4 w-4 text-[#B91C1C]" aria-hidden="true" />
                <span>{pickText(di.lookalikeTitle, language)}</span>
              </div>

              {intel.lookalike.isOfficialVerified && (
                <span className="inline-flex items-center gap-1 rounded border border-[#15803D]/40 bg-[#F0FDF4] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#15803D]">
                  <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  <span>{intel.lookalike.officialDomain}</span>
                </span>
              )}

              {(intel.lookalike.hasPunycode || intel.lookalike.hasUnicodeHomograph) && (
                <span className="rounded border border-[#B91C1C]/45 bg-[#FEF2F2] px-2 py-0.5 font-mono text-[10px] font-bold text-[#B91C1C]">
                  {pickText(di.punycodeBadge, language)}
                </span>
              )}
            </div>

            {/* Punycode / Unicode Homograph Alert Details */}
            {(intel.lookalike.hasPunycode || intel.lookalike.hasUnicodeHomograph) && (
              <div className="mt-2.5 rounded border border-[#B91C1C]/35 bg-[#FEF2F2]/75 p-2.5 text-xs text-[#14213D]">
                {intel.lookalike.punycodeDecoded && (
                  <p className="break-all font-mono text-[11px]">
                    <span className="font-semibold">{pickText(di.decodedLabel, language)}:</span>{' '}
                    <code>{intel.asciiDomain}</code> → <code>{intel.lookalike.punycodeDecoded}</code>
                  </p>
                )}
                {intel.lookalike.homographDetails.length > 0 && (
                  <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px]">
                    {intel.lookalike.homographDetails.map((detail, dIdx) => (
                      <li key={dIdx}>{pickText(detail, language)}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {/* Side-by-Side Character Diff Alignment */}
            {intel.lookalike.officialDomain && !intel.lookalike.isOfficialVerified && (
              <div className="mt-3 space-y-2">
                <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-3 font-mono text-xs sm:text-sm">
                  <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-3">
                    <span className="w-24 shrink-0 text-[10px] font-semibold uppercase tracking-wider text-[#B91C1C]">
                      {pickText(di.suspiciousRowLabel, language)}:
                    </span>
                    <div className="flex flex-wrap items-center gap-0.5 break-all">
                      {intel.lookalike.suspiciousTokens.map((tok, tIdx) => (
                        <span key={`s-${tIdx}`} className={SUSPICIOUS_TOKEN_STYLE[tok.op]}>
                          {tok.text}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="mt-2 flex flex-col gap-1 border-t border-[#D6CFC2]/60 pt-2 sm:flex-row sm:items-baseline sm:gap-3">
                    <span className="w-24 shrink-0 text-[10px] font-semibold uppercase tracking-wider text-[#15803D]">
                      {pickText(di.officialRowLabel, language)}:
                    </span>
                    <div className="flex flex-wrap items-center gap-0.5 break-all">
                      {intel.lookalike.officialTokens.map((tok, oIdx) => (
                        <span key={`o-${oIdx}`} className={OFFICIAL_TOKEN_STYLE[tok.op]}>
                          {tok.op === 'missing' ? `[${tok.text}]` : tok.text}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Compact Diff Legend */}
                <div className="flex flex-wrap gap-2 text-[10px] text-[#475569]">
                  <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-1.5 py-0.5">
                    <span className="font-mono font-bold text-[#B91C1C]">abc</span> ={' '}
                    {pickText(di.diffLegend.inserted, language)}
                  </span>
                  <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-1.5 py-0.5">
                    <span className="font-mono font-bold text-[#B45309]">abc</span> ={' '}
                    {pickText(di.diffLegend.substituted, language)} /{' '}
                    {pickText(di.diffLegend.reordered, language)}
                  </span>
                  <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-1.5 py-0.5">
                    <span className="font-mono font-bold text-[#166534]">[abc]</span> ={' '}
                    {pickText(di.diffLegend.missing, language)}
                  </span>
                </div>
              </div>
            )}

            <p className="mt-2.5 text-xs leading-relaxed text-[#475569]">
              {pickText(intel.lookalike.explanation, language)}
            </p>
          </div>

          {/* 3. Mandatory Caution Disclaimer */}
          <div className="flex items-start gap-2 rounded border border-[#D6CFC2] bg-[#F1ECE3]/70 px-3 py-2 text-[11px] leading-relaxed text-[#475569]">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#14213D]" aria-hidden="true" />
            <p>{pickText(intel.disclaimer, language)}</p>
          </div>
        </div>
      )}
    </div>
  );
};
