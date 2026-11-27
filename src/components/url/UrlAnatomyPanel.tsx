import React from 'react';
import { ArrowRight, Link2Off, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { DomainIntelResponse, Language, UrlAnatomy } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { DomainIntelCard } from './DomainIntelCard';
import { SafeSandboxCard } from './SafeSandboxCard';

interface UrlAnatomyPanelProps {
  urls: UrlAnatomy[];
  language: Language;
  onAnalyzeSandboxText?: (text: string) => void;
  onDomainIntelLoaded?: (rawUrl: string, intel: DomainIntelResponse) => void;
}

export const UrlAnatomyPanel: React.FC<UrlAnatomyPanelProps> = ({
  urls,
  language,
  onAnalyzeSandboxText,
  onDomainIntelLoaded,
}) => {
  return (
    <section className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
        <h3 className="font-display text-lg font-bold text-[#14213D]">
          {pickText(translations.urlAnatomy.title, language)}
        </h3>
        <span className="font-mono text-[11px] text-[#475569]">
          {pickText(translations.urlAnatomy.nonClickableNotice, language)}
        </span>
      </div>

      {urls.length === 0 ? (
        <div className="flex items-center gap-3 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4 text-sm text-[#475569]">
          <Link2Off className="h-5 w-5 shrink-0 text-[#475569]" aria-hidden="true" />
          <p>{pickText(translations.urlAnatomy.noUrl, language)}</p>
        </div>
      ) : (
        <div className="space-y-5">
          {urls.map((u, idx) => {
            const inspectedHost = u.subdomain
              ? `${u.subdomain}.${u.registeredDomain}.${u.tld}`
              : u.tld && !u.isIpHost
                ? `${u.registeredDomain}.${u.tld}`
                : u.registeredDomain;

            return (
              <div
                key={`${u.rawUrl}-${idx}`}
                className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4"
              >
                {/* Raw non-clickable monospace URL */}
                <div className="mb-3 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-2 font-mono text-xs break-all text-[#14213D]">
                  <code>{u.rawUrl}</code>
                </div>

                {/* Structural Decomposition Grid */}
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.scheme, language)}
                    </span>
                    <code
                      className={`mt-1 block font-mono text-xs font-semibold ${
                        u.isHttpOnly ? 'text-[#B91C1C]' : 'text-[#15803D]'
                      }`}
                    >
                      {u.scheme}://
                    </code>
                  </div>

                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.subdomain, language)}
                    </span>
                    <code className="mt-1 block font-mono text-xs font-semibold break-all text-[#14213D]">
                      {u.subdomain ?? pickText(translations.urlAnatomy.noneValue, language)}
                    </code>
                  </div>

                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.domain, language)}
                    </span>
                    <code
                      className={`mt-1 block font-mono text-xs font-bold break-all ${
                        u.impersonatedBrand || u.isIpHost || u.isPunycode
                          ? 'text-[#B91C1C]'
                          : 'text-[#14213D]'
                      }`}
                    >
                      {u.registeredDomain}
                    </code>
                  </div>

                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.tld, language)}
                    </span>
                    <code
                      className={`mt-1 block font-mono text-xs font-semibold ${
                        u.notes.length > 0 ? 'text-[#B45309]' : 'text-[#14213D]'
                      }`}
                    >
                      {u.tld ? `.${u.tld}` : pickText(translations.urlAnatomy.noneValue, language)}
                    </code>
                  </div>

                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.path, language)}
                    </span>
                    <code
                      className={`mt-1 block font-mono text-xs break-all ${
                        u.hasApkExtension ? 'font-bold text-[#B91C1C]' : 'text-[#14213D]'
                      }`}
                    >
                      {u.path || '/'}
                    </code>
                  </div>

                  <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                    <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-[#475569]">
                      {pickText(translations.urlAnatomy.parts.params, language)}
                    </span>
                    <code className="mt-1 block font-mono text-xs break-all text-[#B45309]">
                      {u.suspiciousParams.length > 0
                        ? u.suspiciousParams.join('&')
                        : pickText(translations.urlAnatomy.noneValue, language)}
                    </code>
                  </div>
                </div>

                {/* Look-Alike vs Official Domain Comparison */}
                {u.legitimateDomain && (
                  <div className="mt-4 rounded-md border border-[#B91C1C]/35 bg-[#FFFFFF] p-3.5">
                    <p className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#14213D]">
                      {pickText(translations.urlAnatomy.comparisonTitle, language)}
                    </p>
                    <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
                      <div className="flex-1 rounded border border-[#B91C1C]/40 bg-[#FEF2F2] px-3 py-2">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#B91C1C]">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{pickText(translations.urlAnatomy.inspectedLabel, language)}</span>
                        </div>
                        <code className="mt-1 block font-mono text-xs font-bold break-all text-[#991B1B]">
                          {inspectedHost}
                        </code>
                      </div>

                      <ArrowRight
                        className="hidden h-4 w-4 shrink-0 text-[#475569] sm:block"
                        aria-hidden="true"
                      />

                      <div className="flex-1 rounded border border-[#15803D]/40 bg-[#F0FDF4] px-3 py-2">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#15803D]">
                          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{pickText(translations.urlAnatomy.officialLabel, language)}</span>
                        </div>
                        <code className="mt-1 block font-mono text-xs font-bold break-all text-[#166534]">
                          {u.legitimateDomain}
                        </code>
                      </div>
                    </div>
                  </div>
                )}

                {u.notes.length > 0 && (
                  <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-[#475569]">
                    {u.notes.map((n, noteIdx) => (
                      <li key={noteIdx}>{pickText(n, language)}</li>
                    ))}
                  </ul>
                )}

                <DomainIntelCard
                  key={u.rawUrl}
                  urlAnatomy={u}
                  language={language}
                  onDomainIntelLoaded={onDomainIntelLoaded}
                />
                <SafeSandboxCard
                  key={`sandbox-${u.rawUrl}`}
                  urlAnatomy={u}
                  language={language}
                  onAnalyzeSandboxText={onAnalyzeSandboxText}
                />
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
