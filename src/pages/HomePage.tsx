import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, ArrowRight, CheckCircle2, FileText, RefreshCw, Server, Siren } from 'lucide-react';
import { HeaderBar } from '../components/layout/HeaderBar';
import { SectionSidebar } from '../components/layout/SectionSidebar';
import { Footer } from '../components/layout/Footer';
import { HeroScannerSection } from '../components/scanner/HeroScannerSection';
import { ScreenshotScannerPanel } from '../components/scanner/ScreenshotScannerPanel';
import { ScanProgressStepper } from '../components/scanner/ScanProgressStepper';
import { InvestigationSection } from '../components/investigation/InvestigationSection';
import { EmergencyModeSection } from '../components/emergency/EmergencyModeSection';
import { HistorySection } from '../components/history/HistorySection';
import { AwarenessSection } from '../components/awareness/AwarenessSection';
import { FeaturePhoneSection } from '../components/featurePhone/FeaturePhoneSection';
import { ReliabilitySection } from '../components/reliability/ReliabilitySection';
import { RiskBadge } from '../components/common/RiskBadge';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { resolveScanSeverity } from '../utils/riskSeverity';
import { sampleMessages } from '../data/sampleMessages';
import { pickText, translations } from '../data/translations';
import { useLanguage } from '../hooks/useLanguage';
import { useDelayedPending } from '../hooks/useDelayedPending';
import { useScanHistory } from '../hooks/useScanHistory';
import { detectInputType } from '../services/analyzerService';
import {
  analyzeWithBackendFallback,
  fetchBackendHealth,
  subscribeBackendReachable,
} from '../services/apiClient';
import { getColdStartWaitKey, isUnverifiedFallbackResult } from '../utils/historyState';
import type { DomainIntelLookupMap, OcrEvidenceContext } from '../utils/reportKit';
import type {
  AppSection,
  BackendConnectionState,
  DomainIntelResponse,
  HealthResponse,
  OcrScanResponse,
  RedPenMatch,
  SampleMessage,
  ScanResult,
} from '../types/scan';

type ErrorKey = 'emptyInput' | 'tooShort' | 'clipboardBlocked' | null;

function parseHashSection(): AppSection {
  if (typeof window === 'undefined') return 'analyze';
  const raw = window.location.hash.replace('#', '');
  if (
    raw === 'report' ||
    raw === 'history' ||
    raw === 'feature_phone' ||
    raw === 'learn' ||
    raw === 'reliability' ||
    raw === 'emergency' ||
    raw === 'analyze'
  ) {
    return raw;
  }
  return 'analyze';
}

function consumeInitialInspectUrl(): string {
  if (typeof window === 'undefined') return '';
  try {
    const params = new URLSearchParams(window.location.search);
    const raw = (params.get('inspect') ?? '').trim();
    if (!raw || raw.length > 2000) return '';
    params.delete('inspect');
    params.delete('lang');
    const nextSearch = params.toString();
    const cleanUrl =
      window.location.pathname + (nextSearch ? `?${nextSearch}` : '') + window.location.hash;
    window.history.replaceState(null, '', cleanUrl);
    return raw;
  } catch {
    return '';
  }
}

export const HomePage: React.FC = () => {
  const { language, setLanguage } = useLanguage();
  const {
    history,
    historySource,
    isLoadingHistory,
    historyError,
    saveHistoryEnabled,
    setSaveHistoryEnabled,
    syncServerHistoryAvailability,
    refreshFromBackend,
    queryBackendByVerdict,
    addRecord,
    clearHistory,
    resetDemoData,
  } = useScanHistory(language);

  const [activeSection, setActiveSection] = useState<AppSection>(() => parseHashSection());
  const [pendingInspectUrl] = useState<string>(() => consumeInitialInspectUrl());
  const [input, setInput] = useState<string>(() => pendingInspectUrl);
  const [activeSampleId, setActiveSampleId] = useState<string | undefined>(undefined);
  const [errorKey, setErrorKey] = useState<ErrorKey>(null);

  const [isScanning, setIsScanning] = useState(false);
  const [scanStage, setScanStage] = useState(0);
  const [hasScannedOnce, setHasScannedOnce] = useState(false);

  const [result, setResult] = useState<ScanResult | null>(null);
  const [selectedAnnotation, setSelectedAnnotation] = useState<RedPenMatch | null>(null);
  const [isMobileSheetOpen, setIsMobileSheetOpen] = useState(false);
  const [ocrEvidence, setOcrEvidence] = useState<OcrEvidenceContext | null>(null);
  const [domainIntelByUrl, setDomainIntelByUrl] = useState<DomainIntelLookupMap>({});

  const [backendState, setBackendState] = useState<BackendConnectionState>('checking');
  const [healthInfo, setHealthInfo] = useState<HealthResponse | null>(null);
  const [backendFallbackReason, setBackendFallbackReason] = useState<string | null>(null);
  const [isRetryingBackend, setIsRetryingBackend] = useState(false);

  const timersRef = useRef<number[]>([]);
  const scanRunIdRef = useRef(0);
  const isScanningRef = useRef(false);
  const backendStateRef = useRef<BackendConnectionState>('checking');

  const activeWaitKey = getColdStartWaitKey(backendState, isScanning);
  const showColdStartNotice = useDelayedPending(Boolean(activeWaitKey), 2000);

  useEffect(() => {
    backendStateRef.current = backendState;
  }, [backendState]);

  useEffect(() => {
    return subscribeBackendReachable((url) => {
      if (backendStateRef.current !== 'online') {
        backendStateRef.current = 'online';
        setBackendState('online');
        setBackendFallbackReason(null);
        if (!url.includes('/api/v1/health')) {
          void fetchBackendHealth()
            .then((info) => {
              setHealthInfo(info);
              if (typeof info.serverHistoryEnabled === 'boolean') {
                syncServerHistoryAvailability(info.serverHistoryEnabled);
              }
            })
            .catch(() => {
              // Ignore transient follow-up errors
            });
        }
      }
    });
  }, [syncServerHistoryAvailability]);

  const clearTimers = () => {
    timersRef.current.forEach((id) => window.clearTimeout(id));
    timersRef.current = [];
  };

  useEffect(() => {
    return () => {
      scanRunIdRef.current += 1;
      clearTimers();
    };
  }, []);

  const checkBackendHealth = useCallback(async (): Promise<boolean> => {
    setBackendState('checking');
    try {
      const info = await fetchBackendHealth();
      setHealthInfo(info);
      setBackendState('online');
      setBackendFallbackReason(null);
      if (typeof info.serverHistoryEnabled === 'boolean') {
        syncServerHistoryAvailability(info.serverHistoryEnabled);
      }
      return true;
    } catch {
      setHealthInfo(null);
      setBackendState('offline');
      return false;
    }
  }, [syncServerHistoryAvailability]);

  useEffect(() => {
    let cancelled = false;
    fetchBackendHealth()
      .then((info) => {
        if (cancelled) return;
        setHealthInfo(info);
        setBackendState('online');
        setBackendFallbackReason(null);
        if (typeof info.serverHistoryEnabled === 'boolean') {
          syncServerHistoryAvailability(info.serverHistoryEnabled);
        }
      })
      .catch(() => {
        if (cancelled) return;
        setHealthInfo(null);
        setBackendState('offline');
      });
    return () => {
      cancelled = true;
    };
  }, [syncServerHistoryAvailability]);

  const handleRetryConnection = async () => {
    setIsRetryingBackend(true);
    const ok = await checkBackendHealth();
    if (ok) {
      await refreshFromBackend();
    }
    setIsRetryingBackend(false);
  };

  useEffect(() => {
    const onHashChange = () => {
      setActiveSection(parseHashSection());
    };
    const onNetworkOffline = () => {
      setHealthInfo(null);
      setBackendState('offline');
    };
    const onNetworkOnline = () => {
      void checkBackendHealth().then((ok) => {
        if (ok) {
          void refreshFromBackend();
        }
      });
    };

    window.addEventListener('hashchange', onHashChange);
    window.addEventListener('offline', onNetworkOffline);
    window.addEventListener('online', onNetworkOnline);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
      window.removeEventListener('offline', onNetworkOffline);
      window.removeEventListener('online', onNetworkOnline);
    };
  }, [checkBackendHealth, refreshFromBackend]);

  const navigateToSection = useCallback(
    (section: AppSection) => {
      setActiveSection(section);
      setIsMobileSheetOpen(false);
      if (window.location.hash !== `#${section}`) {
        window.history.replaceState(null, '', `#${section}`);
      }
      if (section === 'history') {
        void refreshFromBackend();
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    [refreshFromBackend]
  );

  const inputType = detectInputType(input);

  const runAnalysis = useCallback(
    (textToAnalyze: string, sampleId?: string, ocrCtx?: OcrScanResponse) => {
      if (isScanningRef.current) return;

      const trimmed = textToAnalyze.trim();
      if (!trimmed) {
        setErrorKey('emptyInput');
        return;
      }
      if (trimmed.length < 4) {
        setErrorKey('tooShort');
        return;
      }

      clearTimers();
      scanRunIdRef.current += 1;
      const runId = scanRunIdRef.current;

      isScanningRef.current = true;
      setErrorKey(null);
      setActiveSection('analyze');
      setIsScanning(true);
      setHasScannedOnce(true);
      setScanStage(1);
      setIsMobileSheetOpen(false);

      const t1 = window.setTimeout(() => {
        if (scanRunIdRef.current === runId) setScanStage(2);
      }, 220);
      const t2 = window.setTimeout(() => {
        if (scanRunIdRef.current === runId) setScanStage(3);
      }, 440);
      timersRef.current = [t1, t2];

      const apiPromise = analyzeWithBackendFallback({
        input: trimmed,
        language,
        sampleId,
        saveToHistory: saveHistoryEnabled,
      });
      const minAnimPromise = new Promise<void>((resolve) => {
        const doneTimer = window.setTimeout(resolve, 640);
        timersRef.current.push(doneTimer);
      });

      void Promise.all([apiPromise, minAnimPromise]).then(([outcome]) => {
        if (scanRunIdRef.current !== runId) return;

        isScanningRef.current = false;
        clearTimers();
        setResult(outcome.result);
        setSelectedAnnotation(outcome.result.annotations[0] ?? null);
        setOcrEvidence(ocrCtx ? { sourceText: trimmed, ocrResult: ocrCtx } : null);
        setDomainIntelByUrl({});
        if (saveHistoryEnabled) {
          addRecord(outcome.result);
        }
        setBackendState(outcome.backendOnline ? 'online' : 'offline');
        setBackendFallbackReason(outcome.backendOnline ? null : (outcome.fallbackReason ?? null));
        if (
          outcome.backendOnline &&
          saveHistoryEnabled &&
          healthInfo?.serverHistoryEnabled !== false &&
          historySource !== 'local_only_privacy'
        ) {
          void refreshFromBackend();
        }
        setIsScanning(false);
        setScanStage(0);
        navigateToSection('report');
      });
    },
    [
      language,
      saveHistoryEnabled,
      addRecord,
      refreshFromBackend,
      navigateToSection,
      healthInfo?.serverHistoryEnabled,
      historySource,
    ]
  );

  const handleSelectSample = (sample: SampleMessage) => {
    if (isScanningRef.current) return;
    setInput(sample.text);
    setActiveSampleId(sample.id);
    setErrorKey(null);
    runAnalysis(sample.text, sample.id);
  };

  const handleLoadSampleById = (sampleId: string) => {
    if (isScanningRef.current) return;
    const found = sampleMessages.find((s) => s.id === sampleId);
    if (!found) return;
    setInput(found.text);
    setActiveSampleId(found.id);
    setErrorKey(null);
    navigateToSection('analyze');
    runAnalysis(found.text, found.id);
  };

  const handlePaste = async () => {
    setErrorKey(null);
    try {
      const clip = await navigator.clipboard.readText();
      if (clip) {
        setInput(clip);
        setActiveSampleId(undefined);
      }
    } catch {
      setErrorKey('clipboardBlocked');
    }
  };

  const handleClear = () => {
    scanRunIdRef.current += 1;
    isScanningRef.current = false;
    clearTimers();
    setInput('');
    setActiveSampleId(undefined);
    setErrorKey(null);
    setIsScanning(false);
    setScanStage(0);
  };

  const handleSelectAnnotation = (match: RedPenMatch) => {
    setSelectedAnnotation(match);
    if (window.innerWidth < 1024) {
      setIsMobileSheetOpen(true);
    }
  };

  const handleInspectHistoryRecord = (record: ScanResult) => {
    scanRunIdRef.current += 1;
    isScanningRef.current = false;
    clearTimers();
    setIsScanning(false);
    setScanStage(0);
    setHasScannedOnce(true);
    setInput(record.input);
    setActiveSampleId(record.sampleLabel ?? undefined);
    setErrorKey(null);
    setResult(record);
    setOcrEvidence(null);
    setDomainIntelByUrl({});
    setSelectedAnnotation(record.annotations[0] ?? null);
    navigateToSection('report');
  };

  const activeSample = sampleMessages.find((s) => s.id === result?.sampleLabel);
  const errorMsg = errorKey ? pickText(translations.hero.errors[errorKey], language) : null;

  return (
    <div className="flex min-h-screen flex-col bg-[#FAF7F2] text-[#14213D]">
      <HeaderBar
        activeSection={activeSection}
        language={language}
        onSelectSection={navigateToSection}
        onSelectLanguage={setLanguage}
      />

      {/* Structured Workspace Shell (Sidebar + Responsive Fluid Content Area) */}
      <div className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col lg:flex-row">
        <SectionSidebar
          activeSection={activeSection}
          activeResult={result}
          historyCount={history.length}
          language={language}
          onSelectSection={navigateToSection}
        />

        <main className="w-full min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-10 lg:py-8">
          {/* Free-Tier Cold Start Waiting Notice */}
          {backendState === 'checking' && showColdStartNotice && (
            <div
              role="status"
              className="mb-5 flex items-start gap-2.5 rounded-lg border border-[#D97706]/45 bg-[#FFFBEB] px-4 py-3 text-xs text-[#14213D]"
            >
              <RefreshCw
                className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-[#B45309]"
                aria-hidden="true"
              />
              <div>
                <p className="font-bold text-[#14213D]">
                  {pickText(translations.backendStatus.wakingTitle, language)}
                </p>
                <p className="mt-0.5 leading-relaxed text-[#475569]">
                  {pickText(translations.backendStatus.wakingBody, language)}
                </p>
              </div>
            </div>
          )}

          {/* SQLite Ephemeral History Degraded Notice (Backend Online, SQLite Unavailable) */}
          {backendState === 'online' && healthInfo && !healthInfo.sqliteReady && (
            <div
              role="status"
              className="mb-5 flex items-start gap-2.5 rounded-lg border border-[#B45309]/45 bg-[#FFFBEB] px-4 py-3 text-xs text-[#14213D]"
            >
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]"
                aria-hidden="true"
              />
              <div>
                <p className="font-bold text-[#14213D]">
                  {pickText(translations.backendStatus.sqliteDegradedTitle, language)}
                </p>
                <p className="mt-0.5 leading-relaxed text-[#475569]">
                  {pickText(translations.backendStatus.sqliteDegradedBody, language)}
                </p>
              </div>
            </div>
          )}

          {/* Friendly Backend Unavailable Notice */}
          {backendState === 'offline' && (
            <div
              role="status"
              className="mb-5 flex flex-col gap-3 rounded-lg border border-[#B45309]/45 bg-[#FFFBEB] px-4 py-3 text-xs text-[#14213D] sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex items-start gap-2.5">
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]"
                  aria-hidden="true"
                />
                <div>
                  <p className="font-bold text-[#14213D]">
                    {pickText(translations.backendStatus.offlineTitle, language)}
                  </p>
                  <p className="mt-0.5 leading-relaxed text-[#475569]">
                    {pickText(translations.backendStatus.offlineBody, language)}
                  </p>
                  {backendFallbackReason && (
                    <p className="mt-1 font-mono text-[11px] text-[#92400E]">
                      {backendFallbackReason}
                    </p>
                  )}
                </div>
              </div>

              <button
                type="button"
                onClick={() => void handleRetryConnection()}
                disabled={isRetryingBackend}
                className="inline-flex min-h-[36px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3 py-1.5 font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-[#D97706]"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isRetryingBackend ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>
                  {isRetryingBackend
                    ? pickText(translations.backendStatus.retryingBtn, language)
                    : pickText(translations.backendStatus.retryBtn, language)}
                </span>
              </button>
            </div>
          )}

          {activeSection === 'analyze' && (
            <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-12">
              <div className="min-w-0 xl:col-span-8">
                <HeroScannerSection
                  input={input}
                  inputType={inputType}
                  activeSampleId={activeSampleId}
                  errorMsg={errorMsg}
                  isScanning={isScanning}
                  language={language}
                  saveHistoryEnabled={saveHistoryEnabled}
                  onToggleSaveHistory={setSaveHistoryEnabled}
                  onChangeInput={(val) => {
                    setInput(val);
                    setActiveSampleId(undefined);
                    if (errorKey) setErrorKey(null);
                  }}
                  onPasteInput={handlePaste}
                  onClearInput={handleClear}
                  onSelectSample={handleSelectSample}
                  autoAnalyzeOnMount={Boolean(pendingInspectUrl)}
                  onAnalyze={() => runAnalysis(input, activeSampleId)}
                  onOpenEmergencyMode={() => navigateToSection('emergency')}
                />

                {(isScanning || hasScannedOnce) && (
                  <ScanProgressStepper
                    isScanning={isScanning}
                    currentStage={scanStage}
                    mlUnavailable={
                      backendState === 'offline' || result?.analysisSource === 'local_fallback'
                    }
                    showColdStartHint={showColdStartNotice}
                    language={language}
                  />
                )}

                <ScreenshotScannerPanel
                  language={language}
                  isScanning={isScanning}
                  onAnalyzeExtractedText={(extracted, ocrCtx) => {
                    setInput(extracted);
                    setActiveSampleId(undefined);
                    runAnalysis(extracted, undefined, ocrCtx);
                  }}
                />
              </div>

              {/* Balanced Right-Side Desk Overview Card */}
              <aside className="min-w-0 space-y-4 xl:col-span-4 xl:pt-20">
                {result && (() => {
                  const deskSeverity = resolveScanSeverity(result);
                  return (
                  <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
                      <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#15803D]">
                        {pickText(translations.hero.deskCard.activeScanTitle, language)}
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge level={deskSeverity.level} language={language} compact />
                        <RiskBadge
                          verdict={result.verdict}
                          language={language}
                          unverifiedFallback={result.analysisSource === 'local_fallback'}
                          unverifiedSafeLabel={isUnverifiedFallbackResult(result)}
                        />
                      </div>
                    </div>
                    <p className="mt-2 font-mono text-[10px] font-semibold text-[#475569]">
                      {pickText(result.scamCategory, language)} · {result.riskScore}/96
                    </p>
                    <p className="mt-1.5 line-clamp-3 text-xs leading-relaxed text-[#475569]">
                      {result.input}
                    </p>
                    <p className="mt-2 rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1.5 text-[11px] leading-snug text-[#14213D]">
                      {pickText(deskSeverity.guidance, language)}
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-[#475569]">
                      {pickText(deskSeverity.scoreCaveat, language)}
                    </p>
                    <button
                      type="button"
                      onClick={() => navigateToSection('report')}
                      className="mt-4 inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-4 py-2 text-xs font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                    >
                      <span>{pickText(translations.hero.deskCard.viewReportBtn, language)}</span>
                      <ArrowRight className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                    </button>
                    <div className="mt-2 grid grid-cols-1 gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          navigateToSection('report');
                          window.setTimeout(() => {
                            document
                              .getElementById('scam-report-kit')
                              ?.scrollIntoView({ behavior: 'smooth' });
                          }, 80);
                        }}
                        className="inline-flex min-h-[38px] w-full items-center justify-center gap-1.5 rounded-md border border-[#D97706] bg-[#FFFBEB] px-3 py-1.5 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#FEF3C7] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                      >
                        <FileText className="h-3.5 w-3.5 text-[#B45309]" aria-hidden="true" />
                        <span>
                          {language === 'hi'
                            ? 'इस स्कैम की रिपोर्ट बनाएं'
                            : 'Generate Scam Report'}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() => navigateToSection('emergency')}
                        className="inline-flex min-h-[38px] w-full items-center justify-center gap-1.5 rounded-md border border-[#B91C1C]/45 bg-[#FEF2F2] px-3 py-1.5 text-xs font-bold text-[#B91C1C] transition-colors hover:bg-[#FEE2E2] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                      >
                        <Siren className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {language === 'hi'
                            ? 'मैंने लिंक खोला या पैसे भेज दिए। अब क्या करूँ?'
                            : 'I clicked or paid. What should I do?'}
                        </span>
                      </button>
                    </div>
                  </div>
                  );
                })()}

                <div className="rounded-lg border border-[#D6CFC2] bg-[#FFFFFF] p-5 shadow-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="font-display text-base font-bold text-[#14213D]">
                      {pickText(translations.hero.deskCard.title, language)}
                    </h2>
                    {backendState === 'online' ? (
                      <span className="inline-flex items-center gap-1 rounded border border-[#15803D]/35 bg-[#F0FDF4] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#15803D]">
                        <Server className="h-3 w-3" aria-hidden="true" />
                        <span>
                          {healthInfo?.mlStatus === 'active'
                            ? pickText(translations.backendStatus.onlineTag, language)
                            : 'FastAPI'}
                        </span>
                      </span>
                    ) : backendState === 'checking' ? (
                      <span className="inline-flex items-center gap-1 rounded border border-[#D97706]/40 bg-[#FFFBEB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#B45309]">
                        <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
                        <span>{pickText(translations.backendStatus.checkingTag, language)}</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded border border-[#B45309]/40 bg-[#FFFBEB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#B45309]">
                        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                        <span>{pickText(translations.backendStatus.offlineChip, language)}</span>
                      </span>
                    )}
                  </div>
                  <ul className="mt-4 space-y-3.5">
                    {translations.hero.deskCard.points.map((pt, idx) => (
                      <li key={idx} className="flex items-start gap-2.5">
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]"
                          aria-hidden="true"
                        />
                        <div>
                          <p className="text-xs font-bold text-[#14213D]">
                            {pickText(pt.title, language)}
                          </p>
                          <p className="mt-1 text-xs leading-relaxed text-[#475569]">
                            {pickText(pt.desc, language)}
                          </p>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              </aside>
            </div>
          )}

          {activeSection === 'report' && (
            <InvestigationSection
              result={result}
              selectedAnnotation={selectedAnnotation}
              isMobileSheetOpen={isMobileSheetOpen}
              language={language}
              senderLabel={activeSample ? pickText(activeSample.senderLabel, language) : undefined}
              ocrEvidence={ocrEvidence}
              domainIntelByUrl={domainIntelByUrl}
              onSelectAnnotation={handleSelectAnnotation}
              onCloseMobileSheet={() => setIsMobileSheetOpen(false)}
              onGoToAnalyze={() => navigateToSection('analyze')}
              onRerunWithBackend={
                result ? () => runAnalysis(result.input, result.sampleLabel ?? undefined) : undefined
              }
              onAnalyzeSandboxText={(extractedText) => {
                setInput(extractedText);
                setActiveSampleId(undefined);
                runAnalysis(extractedText);
              }}
              onDomainIntelLoaded={(rawUrl: string, intel: DomainIntelResponse) => {
                setDomainIntelByUrl((prev) => ({
                  ...prev,
                  [rawUrl]: intel,
                }));
              }}
              onOpenEmergencyMode={() => navigateToSection('emergency')}
            />
          )}

          {activeSection === 'history' && (
            <HistorySection
              history={history}
              historySource={historySource}
              isLoading={isLoadingHistory}
              historyError={historyError}
              language={language}
              saveHistoryEnabled={saveHistoryEnabled}
              onToggleSaveHistory={setSaveHistoryEnabled}
              onInspectRecord={handleInspectHistoryRecord}
              onClearHistory={() => void clearHistory()}
              onResetDemoData={resetDemoData}
              onRefreshHistory={() => void refreshFromBackend()}
              onQueryVerdict={queryBackendByVerdict}
              onGoToAnalyze={() => navigateToSection('analyze')}
            />
          )}

          {activeSection === 'feature_phone' && (
            <FeaturePhoneSection language={language} />
          )}

          {activeSection === 'learn' && (
            <AwarenessSection language={language} onLoadSampleById={handleLoadSampleById} />
          )}

          {activeSection === 'reliability' && (
            <ReliabilitySection
              language={language}
              onGoToAnalyze={() => navigateToSection('analyze')}
            />
          )}

          {activeSection === 'emergency' && (
            <EmergencyModeSection
              language={language}
              activeResult={result}
              onBackToAnalyze={() => navigateToSection('analyze')}
              onGoToReportKit={
                result
                  ? () => {
                      navigateToSection('report');
                      window.setTimeout(() => {
                        document
                          .getElementById('scam-report-kit')
                          ?.scrollIntoView({ behavior: 'smooth' });
                      }, 80);
                    }
                  : undefined
              }
            />
          )}
        </main>
      </div>

      <Footer language={language} />
    </div>
  );
};
