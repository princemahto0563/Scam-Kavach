import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  BOUNDED_OCR_TIMEOUT_MS,
  COLD_START_REQUEST_TIMEOUT_MS,
  QUICK_MUTATION_TIMEOUT_MS,
  buildLocalFallbackScanResult,
  fetchBackendHealth,
  fetchHistoryFromBackend,
  postDomainIntel,
  subscribeBackendReachable,
} from '../src/services/apiClient.ts';
import { buildSeedDemoHistory } from '../src/hooks/useScanHistory.ts';
import { buildFamilyAlertData } from '../src/utils/familyAlert.ts';
import {
  applyRecordedScanToHistory,
  filterHistoryRecords,
  getColdStartWaitKey,
  getEffectiveDisplayVerdict,
  getNoRulesCalloutTone,
  isConfirmedSafeRecord,
  isStaleHistoryRequest,
  isUnverifiedFallbackResult,
  reconcileAuthoritativeBackendHistory,
  transitionHistoryOnBackendFailure,
} from '../src/utils/historyState.ts';
import { analyzeInputSync } from '../src/services/analyzerService.ts';
import type { ScanResult } from '../src/types/scan.ts';

const ROOT = process.cwd();

function makeBackendScan(id: string, input: string, verdict: ScanResult['verdict'] = 'DANGEROUS'): ScanResult {
  const base = analyzeInputSync({ input, language: 'en' }, false);
  return {
    ...base,
    id,
    verdict,
    riskScore: verdict === 'SAFE' ? 0 : verdict === 'SUSPICIOUS' ? 35 : 80,
    analysisSource: 'backend',
    isDemoRecord: false,
  };
}

test('History state resets cleanly after backend database wipe or failure (never keeps stale backend rows)', () => {
  const oldBackend1 = makeBackendScan('old-1', 'Verify KYC at http://sbi-old.xyz');
  const demoAndFallback = buildSeedDemoHistory();

  // Switching to authoritative backend result purges all demo and local_fallback entries
  const afterNewScan = applyRecordedScanToHistory(demoAndFallback, oldBackend1);
  assert.equal(afterNewScan.historySource, 'backend');
  assert.equal(afterNewScan.history.length, 1);
  assert.equal(afterNewScan.history[0]?.id, 'old-1');

  // When ephemeral SQLite resets, backend returns []; UI wipes stale backend rows
  const afterDbWipe = reconcileAuthoritativeBackendHistory([]);
  assert.equal(afterDbWipe.historySource, 'backend');
  assert.deepEqual(afterDbWipe.history, []);
  assert.equal(afterDbWipe.historyError, null);

  // If a subsequent refresh fails (e.g. 503 or offline), never retain stale backend rows tagged as 'backend'
  const mixedFallbackPool = [oldBackend1, ...demoAndFallback];
  const onFailure = transitionHistoryOnBackendFailure(
    'Scan history database is temporarily unavailable.',
    mixedFallbackPool
  );
  assert.equal(onFailure.historySource, 'local_fallback');
  assert.equal(onFailure.historyError, 'Scan history database is temporarily unavailable.');
  assert.equal(onFailure.history.some((r) => r.analysisSource === 'backend'), false);
});

test('Out-of-order async history responses cannot overwrite newer history state', () => {
  const reqMount = 1;
  const reqNewScan = 2;
  const reqRefresh = 3;

  assert.equal(isStaleHistoryRequest(reqMount, reqRefresh), true);
  assert.equal(isStaleHistoryRequest(reqNewScan, reqRefresh), true);
  assert.equal(isStaleHistoryRequest(reqRefresh, reqRefresh), false);

  const useHistorySrc = fs.readFileSync(path.join(ROOT, 'src/hooks/useScanHistory.ts'), 'utf8');
  assert.ok(useHistorySrc.includes('isStaleHistoryRequest(reqId, requestSeqRef.current)'));
  assert.ok(useHistorySrc.includes('requestSeqRef.current += 1'));
});

test('Duplicate scan input after DB reset is never suppressed from saving and reconciles with backend', () => {
  const homeSrc = fs.readFileSync(path.join(ROOT, 'src/pages/HomePage.tsx'), 'utf8');
  assert.equal(homeSrc.includes('isDuplicateConsecutiveBackendInput'), false);
  assert.ok(homeSrc.includes('saveToHistory: saveHistoryEnabled'));

  const priorScan = makeBackendScan('scan-before-reset', 'http://sbi-kyc-dup.xyz/verify');
  const freshRescan = makeBackendScan('scan-after-reset', 'http://sbi-kyc-dup.xyz/verify');

  // Before DB reset completes refresh, addRecord prepends new ID cleanly; then backend [] -> [freshRescan] reconciles
  const optimistic = applyRecordedScanToHistory([priorScan], freshRescan);
  assert.equal(optimistic.history[0]?.id, 'scan-after-reset');
  const reconciled = reconcileAuthoritativeBackendHistory([freshRescan]);
  assert.deepEqual(
    reconciled.history.map((i) => i.id),
    ['scan-after-reset']
  );
});

test('Failed verdict-filter requests surface a visible error instead of silently filtering stale memory', () => {
  const histSectionSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/history/HistorySection.tsx'),
    'utf8'
  );
  const useHistorySrc = fs.readFileSync(path.join(ROOT, 'src/hooks/useScanHistory.ts'), 'utf8');

  assert.ok(useHistorySrc.includes('VerdictQueryOutcome'));
  assert.ok(useHistorySrc.includes('setHistoryError(msg)'));
  assert.ok(histSectionSrc.includes('setVerdictFilterError'));
  assert.ok(histSectionSrc.includes("if (historySource === 'backend' && activeFilterError) {\n      return [];"));
});

test('Fallback and demo SAFE records never appear under SAFE filter, summary bars, badges, or Family Alerts', () => {
  const demoHistory = buildSeedDemoHistory();
  const offlineBenign = buildLocalFallbackScanResult({
    input: 'https://sbi.co.in',
    language: 'en',
  });
  const liveBackendSafe = makeBackendScan('live-safe', 'https://sbi.co.in', 'SAFE');
  const combined = [liveBackendSafe, offlineBenign, ...demoHistory];

  // Live fallback never yields SAFE verdict
  assert.notEqual(offlineBenign.verdict, 'SAFE');
  assert.equal(isUnverifiedFallbackResult(offlineBenign), true);

  // SAFE filter keeps strictly non-demo backend SAFE records
  const safeFiltered = filterHistoryRecords(combined, 'SAFE');
  assert.deepEqual(
    safeFiltered.map((r) => r.id),
    ['live-safe']
  );

  // Even legacy demo-safe-reference is treated as non-SAFE in display verdict, badges, and Family Alert
  const demoSafe = demoHistory.find((r) => r.id === 'demo-safe-reference');
  assert.ok(demoSafe);
  assert.equal(isConfirmedSafeRecord(demoSafe), false);
  assert.equal(getEffectiveDisplayVerdict(demoSafe), 'SUSPICIOUS');
  assert.equal(isUnverifiedFallbackResult(demoSafe), true);

  const alertData = buildFamilyAlertData(demoSafe, 'en');
  assert.notEqual(alertData.verdict, 'SAFE');
  assert.match(alertData.verdictLabel, /UNVERIFIED/i);
  assert.doesNotMatch(alertData.verdictLabel, /^SAFE/);
});

test('Unverified local fallback uses amber no-rules-matched styling instead of green SAFE UI', () => {
  assert.equal(getNoRulesCalloutTone(true), 'amber');
  assert.equal(getNoRulesCalloutTone(false), 'green');

  const panelSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/investigation/RiskBreakdownPanel.tsx'),
    'utf8'
  );
  assert.ok(panelSrc.includes('getNoRulesCalloutTone(isFallback)'));
  assert.ok(panelSrc.includes('translations.breakdown.noRulesHitFallback'));
  assert.ok(panelSrc.includes("noRulesTone === 'amber'"));
});

test('Cold-start wake banner key stays stable when starting a scan mid-health-check', () => {
  const beforeSubmit = getColdStartWaitKey('checking', false);
  const duringSubmit = getColdStartWaitKey('checking', true);
  assert.equal(beforeSubmit, 'backend-wait');
  assert.equal(duringSubmit, beforeSubmit);

  const idleKey = getColdStartWaitKey('online', false);
  assert.equal(idleKey, '');
  assert.equal(getColdStartWaitKey('online', true), 'backend-wait');
});

test('Backend connectivity recovers after any endpoint succeeds and timeout budget fits cold starts vs quick deletes', async () => {
  assert.equal(COLD_START_REQUEST_TIMEOUT_MS, 65000);
  assert.equal(BOUNDED_OCR_TIMEOUT_MS, 65000);
  assert.equal(QUICK_MUTATION_TIMEOUT_MS, 20000);

  const extSrc = fs.readFileSync(path.join(ROOT, 'browser-extension/src/api.js'), 'utf8');
  assert.ok(extSrc.includes('timeoutMs = 65000'));

  let state: 'checking' | 'online' | 'offline' = 'checking';
  let recoveredCount = 0;
  const unsubscribe = subscribeBackendReachable((url) => {
    state = 'online';
    if (url.includes('/api/v1/domain-intel')) {
      recoveredCount += 1;
    }
  });
  assert.equal(state, 'checking');

  try {
    // Health check fails -> app marks offline
    await assert.rejects(
      fetchBackendHealth({
        fetchImpl: (async () => {
          throw new TypeError('Timeout');
        }) as typeof fetch,
      })
    );
    state = 'offline';
    assert.equal(state, 'offline');

    // Any subsequent endpoint (e.g. Domain Intel or History) succeeding recovers online connectivity
    await postDomainIntel('sbi.co.in', {
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            normalizedDomain: 'sbi.co.in',
            asciiDomain: 'sbi.co.in',
            rdap: {
              status: 'available',
              isNewlyRegistered: false,
              cached: false,
              lastCheckedAt: '2026-11-27T00:00:00Z',
              note: { en: 'ok', hi: 'ठीक' },
            },
            lookalike: {
              isOfficialVerified: true,
              isLookalike: false,
              suspiciousDomain: 'sbi.co.in',
              officialDomain: 'sbi.co.in',
              hasPunycode: false,
              hasUnicodeHomograph: false,
              suspiciousTokens: [],
              officialTokens: [],
              explanation: { en: 'official', hi: 'आधिकारिक' },
            },
            disclaimer: { en: 'note', hi: 'नोट' },
          }),
          { status: 200 }
        )) as typeof fetch,
    });

    assert.equal(state, 'online');
    assert.equal(recoveredCount, 1);

    await fetchHistoryFromBackend(
      {},
      { fetchImpl: (async () => new Response(JSON.stringify({ total: 0, items: [] }), { status: 200 })) as typeof fetch }
    );
    assert.equal(state, 'online');
  } finally {
    unsubscribe();
  }
});

test('UI risk scores consistently use /96 denominator, scaled progress bars, and responsive wrapping guards', () => {
  const sample = makeBackendScan('scan-96-check', 'Dear user update PAN KYC at http://sbi-kyc.invalid/verify');
  const enAlert = buildFamilyAlertData(sample, 'en');
  const hiAlert = buildFamilyAlertData(sample, 'hi');
  assert.ok(enAlert.heuristicScoreLine.includes(`${sample.riskScore}/96`));
  assert.ok(hiAlert.heuristicScoreLine.includes(`${sample.riskScore}/96`));
  assert.equal(enAlert.heuristicScoreLine.includes('/100'), false);
  assert.equal(hiAlert.heuristicScoreLine.includes('/100'), false);

  const verdictSrc = fs.readFileSync(path.join(ROOT, 'src/components/verdict/RubberStampVerdict.tsx'), 'utf8');
  const breakdownSrc = fs.readFileSync(path.join(ROOT, 'src/components/investigation/RiskBreakdownPanel.tsx'), 'utf8');
  const historySrc = fs.readFileSync(path.join(ROOT, 'src/components/history/HistorySection.tsx'), 'utf8');
  const headingSrc = fs.readFileSync(path.join(ROOT, 'src/components/common/SectionHeading.tsx'), 'utf8');
  const investigationSrc = fs.readFileSync(path.join(ROOT, 'src/components/investigation/InvestigationSection.tsx'), 'utf8');
  const sheetSrc = fs.readFileSync(path.join(ROOT, 'src/components/annotations/AnnotatedMessageSheet.tsx'), 'utf8');
  const featurePhoneSrc = fs.readFileSync(path.join(ROOT, 'src/components/featurePhone/FeaturePhoneSection.tsx'), 'utf8');
  const cssSrc = fs.readFileSync(path.join(ROOT, 'src/index.css'), 'utf8');

  // Consistent /96 score labels & progress scaling
  assert.ok(verdictSrc.includes('>/96<'));
  assert.equal(verdictSrc.includes('>/100<'), false);
  assert.ok(verdictSrc.includes('/ 96) * 100'));
  assert.ok(verdictSrc.includes('Math.min(100, Math.max(0'));
  assert.ok(verdictSrc.includes('aria-valuemax={96}'));
  assert.ok(breakdownSrc.includes('>/96<'));
  assert.ok(historySrc.includes('/96'));
  assert.equal(historySrc.includes('/100'), false);

  // Hindi verdict wrapping & mobile stacking without fixed shrink-0 stamp
  assert.ok(verdictSrc.includes('max-w-full'));
  assert.ok(verdictSrc.includes('break-words'));
  assert.ok(sheetSrc.includes('flex-wrap items-center justify-between gap-2'));

  // Investigation heading & SectionHeading non-collapsing responsive layout
  assert.ok(headingSrc.includes('actionsRow'));
  assert.ok(headingSrc.includes('md:flex-row md:flex-wrap'));
  assert.ok(headingSrc.includes('md:flex-[1_1_20rem] md:min-w-[18rem]'));
  assert.ok(headingSrc.includes('md:max-w-[50%]'));
  assert.equal(headingSrc.includes('xl:flex-row'), false);
  assert.ok(investigationSrc.includes('actionsRow={'));
  assert.ok(investigationSrc.includes('w-full min-w-0 space-y-6'));

  // Feature phone endpoint pill & IVR option wrapping
  assert.ok(featurePhoneSrc.includes('max-w-full break-all'));
  assert.ok(featurePhoneSrc.includes('min-w-0 flex-1 break-words'));

  // Global overflow safety: body must not conceal layout overflow via overflow-x: hidden
  assert.equal(cssSrc.includes('overflow-x: hidden'), false);
});
