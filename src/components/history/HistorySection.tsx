import React, { useMemo, useState } from 'react';
import { BarChart3, Eye, FileSearch, RefreshCw, RotateCcw, Trash2 } from 'lucide-react';
import type { Language, RiskLevel, ScanResult } from '../../types/scan';
import type { HistorySourceState, VerdictQueryOutcome } from '../../hooks/useScanHistory';
import { pickText, translations } from '../../data/translations';
import {
  filterHistoryRecords,
  getEffectiveDisplayVerdict,
  isUnverifiedFallbackResult,
} from '../../utils/historyState';
import { SectionHeading } from '../common/SectionHeading';
import { RiskBadge } from '../common/RiskBadge';
import { SeverityBadge } from '../common/SeverityBadge';
import { resolveScanSeverity } from '../../utils/riskSeverity';

interface HistorySectionProps {
  history: ScanResult[];
  historySource: HistorySourceState;
  isLoading: boolean;
  historyError: string | null;
  language: Language;
  saveHistoryEnabled?: boolean;
  onToggleSaveHistory?: (enabled: boolean) => void;
  onInspectRecord: (record: ScanResult) => void;
  onClearHistory: () => void;
  onResetDemoData: () => void;
  onRefreshHistory: () => void;
  onQueryVerdict?: (verdict?: RiskLevel) => Promise<VerdictQueryOutcome>;
  onGoToAnalyze: () => void;
}

export const HistorySection: React.FC<HistorySectionProps> = ({
  history,
  historySource,
  isLoading,
  historyError,
  language,
  saveHistoryEnabled = true,
  onToggleSaveHistory,
  onInspectRecord,
  onClearHistory,
  onResetDemoData,
  onRefreshHistory,
  onQueryVerdict,
  onGoToAnalyze,
}) => {
  const [filter, setFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [serverFiltered, setServerFiltered] = useState<{
    filter: 'ALL' | RiskLevel;
    snapshot: ScanResult[];
    items: ScanResult[];
  } | null>(null);
  const [verdictFilterError, setVerdictFilterError] = useState<{
    filter: 'ALL' | RiskLevel;
    snapshot: ScanResult[];
    message: string;
  } | null>(null);

  const handleSelectFilter = async (status: 'ALL' | RiskLevel) => {
    setFilter(status);
    setVerdictFilterError(null);
    if (historySource === 'backend' && onQueryVerdict) {
      const outcome = await onQueryVerdict(status === 'ALL' ? undefined : status);
      if (outcome.ok) {
        setServerFiltered({ filter: status, snapshot: history, items: outcome.items });
      } else {
        setServerFiltered(null);
        setVerdictFilterError({
          filter: status,
          snapshot: history,
          message: outcome.error ?? 'Unable to query filtered history from backend.',
        });
      }
      return;
    }
    setServerFiltered(null);
  };

  const activeFilterError =
    verdictFilterError &&
    verdictFilterError.filter === filter &&
    verdictFilterError.snapshot === history
      ? verdictFilterError.message
      : null;

  const filtered = useMemo(() => {
    if (historySource === 'backend' && activeFilterError) {
      return [];
    }
    if (
      historySource === 'backend' &&
      serverFiltered &&
      serverFiltered.filter === filter &&
      serverFiltered.snapshot === history
    ) {
      return serverFiltered.items;
    }
    return filterHistoryRecords(history, filter);
  }, [history, historySource, filter, serverFiltered, activeFilterError]);

  const categorySummary = useMemo(() => {
    const counts = new Map<string, { label: string; count: number; verdict: RiskLevel }>();
    for (const item of history) {
      const label = pickText(item.scamCategory, language);
      const effectiveVerdict = getEffectiveDisplayVerdict(item);
      const existing = counts.get(item.scamCategoryKey);
      if (existing) {
        existing.count += 1;
      } else {
        counts.set(item.scamCategoryKey, {
          label,
          count: 1,
          verdict: effectiveVerdict,
        });
      }
    }
    return Array.from(counts.entries())
      .map(([key, val]) => ({ key, ...val }))
      .sort((a, b) => b.count - a.count);
  }, [history, language]);

  const maxCount = Math.max(1, ...categorySummary.map((c) => c.count));

  const formatDate = (iso: string) => {
    try {
      return new Intl.DateTimeFormat(language === 'hi' ? 'hi-IN' : 'en-IN', {
        dateStyle: 'medium',
        timeStyle: 'short',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  };

  const subtitleText =
    historySource === 'backend'
      ? pickText(translations.history.sqliteNotice, language)
      : historySource === 'local_only_privacy'
        ? pickText(translations.history.localOnlyPrivacyNotice, language)
        : pickText(translations.history.fallbackNotice, language);

  const isLocalBrowserHistory =
    historySource === 'local_only_privacy' || historySource === 'local_fallback';

  return (
    <section id="history">
      <SectionHeading
        eyebrow="TRIAGE LOG"
        title={pickText(translations.history.title, language)}
        subtitle={subtitleText}
        rightSlot={
          <div className="flex flex-wrap gap-2">
            {historySource === 'backend' && (
              <button
                type="button"
                onClick={onRefreshHistory}
                disabled={isLoading}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#14213D] hover:border-[#14213D] disabled:opacity-50 sm:min-h-[36px]"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>{pickText(translations.history.refreshBtn, language)}</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClearHistory}
              disabled={history.length === 0}
              data-testid="clear-history-btn"
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#475569] hover:border-[#14213D] hover:text-[#14213D] disabled:cursor-not-allowed disabled:opacity-45 sm:min-h-[36px]"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {isLocalBrowserHistory
                  ? pickText(translations.history.clearCustom, language)
                  : pickText(translations.history.clearServerDev, language)}
              </span>
            </button>
            {isLocalBrowserHistory && (
              <button
                type="button"
                onClick={onResetDemoData}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-3 py-1.5 text-xs font-semibold text-[#14213D] hover:border-[#14213D] sm:min-h-[36px]"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{pickText(translations.history.resetDemo, language)}</span>
              </button>
            )}
          </div>
        }
      />

      {(activeFilterError || historyError) && (
        <p
          role="alert"
          className="mb-4 rounded border border-[#B45309]/40 bg-[#FFFBEB] px-3.5 py-2 text-xs text-[#14213D]"
        >
          {activeFilterError
            ? activeFilterError
            : historySource === 'backend'
              ? historyError
              : `${pickText(translations.backendStatus.offlineTitle, language)} (${historyError})`}
        </p>
      )}

      {/* History Persistence & Privacy Control */}
      <div className="mb-4 rounded-lg border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 text-xs text-[#334155]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-bold text-[#14213D]">
              {language === 'hi'
                ? 'इतिहास सहेजने और डेटा गोपनीयता नियंत्रण'
                : 'History Storage & Privacy Controls'}
            </p>
            <p className="mt-0.5 leading-relaxed">
              {historySource === 'local_only_privacy'
                ? language === 'hi'
                  ? 'प्रोडक्शन गोपनीयता: सर्वर पर साझा इतिहास बंद है ताकि कोई दूसरा व्यक्ति आपकी जाँच न देख सके और न हटा सके। आपके स्कैन (OTP/PIN/पासवर्ड/UPI मास्क करके) केवल इसी ब्राउज़र में रहते हैं, और सर्वर-व्यापी हटाने का कोई एडमिन टोकन ब्राउज़र में नहीं भेजा जाता।'
                  : 'Production Privacy: Shared server history is disabled on the backend so other visitors can never read or delete your scans. When enabled, scans (with OTPs, PINs, passwords, UPIs & phones masked) stay strictly in this browser, and clearing removes local browser data only. No server admin credentials exist in frontend code.'
                : language === 'hi'
                  ? 'सक्रिय रहने पर, OTP, PIN, पासवर्ड, UPI और फ़ोन नंबर सहेजने से पहले मास्क किए जाते हैं (सक्रिय जांच रिपोर्ट या PDF प्रभावित नहीं होती)। ऑफ़लाइन फ़ॉलबैक डेटा ब्राउज़र localStorage में और डेवलपमेंट डेटा अस्थायी सर्वर SQLite में रहता है।'
                  : 'When enabled, OTPs, PINs, passwords, UPI IDs, and phone numbers are masked before persisting (active scan & Report Kit stay unaffected). Offline and production personal logs use local browser storage only; development mode may use ephemeral SQLite.'}
            </p>
          </div>
          {onToggleSaveHistory && (
            <label className="flex cursor-pointer items-center gap-2 rounded border border-[#D6CFC2] bg-white px-3 py-1.5 font-semibold text-[#14213D]">
              <input
                type="checkbox"
                checked={saveHistoryEnabled}
                onChange={(e) => onToggleSaveHistory(e.target.checked)}
                data-testid="toggle-save-history-panel"
                className="h-3.5 w-3.5 rounded border-[#14213D] text-[#D97706] focus:ring-[#D97706]"
              />
              <span>
                {saveHistoryEnabled
                  ? language === 'hi'
                    ? 'इतिहास सहेजना चालू'
                    : 'Saving Enabled'
                  : language === 'hi'
                    ? 'इतिहास सहेजना बंद (Private)'
                    : 'Saving Disabled (Zero Persistence)'}
              </span>
            </label>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Category Summary & Simple Horizontal Bar Chart */}
        <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs lg:col-span-4">
          <div className="mb-4 flex items-center gap-2 border-b border-[#D6CFC2] pb-3">
            <BarChart3 className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(translations.history.chartTitle, language)}
            </h3>
          </div>

          {categorySummary.length === 0 ? (
            <p className="text-xs leading-relaxed text-[#475569]">
              {pickText(translations.history.chartEmpty, language)}
            </p>
          ) : (
            <div className="space-y-3">
              {categorySummary.map((cat) => {
                const barColor =
                  cat.verdict === 'DANGEROUS'
                    ? 'bg-[#B91C1C]'
                    : cat.verdict === 'SUSPICIOUS'
                      ? 'bg-[#B45309]'
                      : 'bg-[#15803D]';
                const pct = Math.round((cat.count / maxCount) * 100);
                return (
                  <div key={cat.key}>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="font-medium text-[#14213D]">{cat.label}</span>
                      <span className="font-mono font-bold tabular-nums text-[#475569]">
                        {cat.count}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-xs border border-[#D6CFC2] bg-[#F1ECE3]">
                      <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Scan History Table / List */}
        <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs lg:col-span-8">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(translations.history.tableTitle, language)}
            </h3>

            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter history by verdict">
              {(['ALL', 'DANGEROUS', 'SUSPICIOUS', 'SAFE'] as const).map((status) => {
                const isActive = filter === status;
                const label =
                  status === 'ALL'
                    ? pickText(translations.history.filterAll, language)
                    : pickText(translations.verdict.labels[status], language);
                return (
                  <button
                    key={status}
                    type="button"
                    onClick={() => void handleSelectFilter(status)}
                    aria-pressed={isActive}
                    className={`min-h-[40px] rounded border px-2.5 py-1 text-[11px] font-semibold transition-colors sm:min-h-[30px] ${
                      isActive
                        ? 'border-[#14213D] bg-[#14213D] text-[#FFFFFF]'
                        : 'border-[#D6CFC2] bg-[#FAF7F2] text-[#475569] hover:text-[#14213D]'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </div>

          {isLoading && history.length === 0 ? (
            <p className="rounded border border-dashed border-[#D6CFC2] bg-[#FAF7F2] p-6 text-center text-sm text-[#475569]">
              {pickText(translations.history.loadingText, language)}
            </p>
          ) : history.length === 0 ? (
            <div className="rounded border border-dashed border-[#D6CFC2] bg-[#FAF7F2] p-6 text-center">
              <p className="font-display text-base font-bold text-[#14213D]">
                {pickText(translations.history.emptyHistoryTitle, language)}
              </p>
              <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-[#475569]">
                {pickText(translations.history.emptyHistoryBody, language)}
              </p>
              <button
                type="button"
                onClick={onGoToAnalyze}
                className="mt-4 inline-flex min-h-[38px] items-center gap-1.5 rounded border border-[#14213D] bg-[#14213D] px-4 py-1.5 text-xs font-semibold text-[#FFFFFF] hover:bg-[#1E2E52]"
              >
                <FileSearch className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                <span>{pickText(translations.history.emptyHistoryBtn, language)}</span>
              </button>
            </div>
          ) : activeFilterError ? (
            <p className="rounded border border-[#B45309]/45 bg-[#FFFBEB] p-4 text-center text-xs font-medium text-[#14213D]">
              {activeFilterError}
            </p>
          ) : filtered.length === 0 ? (
            <p className="rounded border border-dashed border-[#D6CFC2] bg-[#FAF7F2] p-4 text-center text-sm text-[#475569]">
              {pickText(translations.history.emptyFiltered, language)}
            </p>
          ) : (
            <div className="space-y-3">
              {filtered.map((item) => {
                const badgeText = item.isDemoRecord
                  ? pickText(translations.history.demoBadge, language)
                  : item.analysisSource === 'local_fallback'
                    ? pickText(translations.history.localBadge, language)
                    : historySource === 'local_only_privacy'
                      ? pickText(translations.history.localBrowserBadge, language)
                      : pickText(translations.history.backendBadge, language);

                const badgeStyle = item.isDemoRecord
                  ? 'bg-[#F1ECE3] text-[#475569]'
                  : item.analysisSource === 'local_fallback'
                    ? 'bg-[#FFFBEB] text-[#B45309]'
                    : 'bg-[#F0FDF4] text-[#15803D]';

                const itemSeverity = resolveScanSeverity(item);

                return (
                  <article
                    key={item.id}
                    className="flex flex-col gap-3 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge level={itemSeverity.level} language={language} compact />
                        <RiskBadge
                          verdict={item.verdict}
                          language={language}
                          unverifiedFallback={item.analysisSource === 'local_fallback'}
                          unverifiedSafeLabel={isUnverifiedFallbackResult(item)}
                        />
                        <span className="rounded border border-[#D6CFC2] bg-[#FFFFFF] px-2 py-0.5 text-[11px] font-semibold text-[#14213D]">
                          {pickText(item.scamCategory, language)}
                        </span>
                        <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeStyle}`}>
                          {badgeText}
                        </span>
                      </div>

                      <p className="mt-2 truncate text-xs font-medium text-[#14213D] sm:text-sm">
                        {item.input}
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-[#475569]">
                        {formatDate(item.timestamp)} · {item.riskScore}/96
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => onInspectRecord(item)}
                      className="inline-flex min-h-[42px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[38px]"
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{pickText(translations.history.loadBtn, language)}</span>
                    </button>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
