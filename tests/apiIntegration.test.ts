import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeWithBackendFallback,
  buildLocalFallbackScanResult,
  clearBackendHistory,
  DEFAULT_API_BASE_URL,
  fetchBackendHealth,
  fetchHistoryFromBackend,
  getApiBaseUrl,
  postAnalyzeToBackend,
  validateScanResult,
  verifyRedPenOffsets,
} from '../src/services/apiClient.ts';
import { analyzeInputSync } from '../src/services/analyzerService.ts';
import { sampleMessages } from '../src/data/sampleMessages.ts';
import type { ScanResult } from '../src/types/scan.ts';

function buildMockBackendResult(
  input: string,
  overrides: Partial<ScanResult> = {}
): ScanResult {
  const baseline = analyzeInputSync({ input, language: 'en' }, false);
  return {
    ...baseline,
    id: 'scan-backend-mock-1',
    scoreType: 'heuristic_rule_score',
    mlStatus: {
      status: 'active',
      label: {
        en: 'Independent ML Signal Active (Does Not Replace Rules)',
        hi: 'स्वतंत्र ML संकेत सक्रिय',
      },
      note: {
        en: 'Dataset benchmark score only.',
        hi: 'केवल डेटासेट बेंचमार्क स्कोर।',
      },
      plannedEndpoint: 'POST /api/v1/analyze',
      modelVersion: '1.0.0',
      urlModel: {
        modelName: 'url-tfidf-lexical-logreg',
        modelVersion: '1.0.0',
        status: 'active',
        prediction: 'DANGEROUS',
        rawScore: 0.9942,
        topIndicators: ['lexical:is_risky_tld', 'char:.xyz'],
        note: { en: 'URL note', hi: 'URL टिप्पणी' },
      },
      messageModel: {
        modelName: 'message-word-char-tfidf-logreg',
        modelVersion: '1.0.0',
        status: 'active',
        prediction: 'DANGEROUS',
        rawScore: 0.9051,
        topIndicators: ['word:verify', 'word:otp'],
        note: { en: 'Msg note', hi: 'संदेश टिप्पणी' },
      },
      inferenceLatencyMs: 12.4,
    },
    recommendedActions: [],
    ...overrides,
  };
}

test('getApiBaseUrl uses configured URL safely and rejects invalid schemes', () => {
  assert.equal(getApiBaseUrl(), DEFAULT_API_BASE_URL);
  assert.equal(getApiBaseUrl('http://127.0.0.1:8000/'), 'http://127.0.0.1:8000');
  assert.equal(getApiBaseUrl('javascript:alert(1)'), DEFAULT_API_BASE_URL);
});

test('postAnalyzeToBackend sends schema-compliant payload and preserves backend ML & offsets', async () => {
  const sample = sampleMessages[0];
  const mockResult = buildMockBackendResult(sample.text);
  let capturedUrl = '';
  let capturedInit: RequestInit | undefined;

  const mockFetch: typeof fetch = async (url, init) => {
    capturedUrl = String(url);
    capturedInit = init;
    return new Response(JSON.stringify(mockResult), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const result = await postAnalyzeToBackend(
    { input: sample.text, language: 'en', sampleId: sample.id, saveToHistory: true },
    { baseUrl: 'http://127.0.0.1:8000', fetchImpl: mockFetch }
  );

  assert.equal(capturedUrl, 'http://127.0.0.1:8000/api/v1/analyze');
  assert.equal(capturedInit?.credentials, 'omit');
  assert.equal(capturedInit?.method, 'POST');
  assert.equal(result.analysisSource, 'backend');
  assert.equal(result.mlStatus.status, 'active');
  assert.equal(result.mlStatus.urlModel?.rawScore, 0.9942);
  assert.equal(verifyRedPenOffsets(result.input, result.annotations), true);
});

test('validateScanResult filters tampered offsets without altering valid backend offsets', () => {
  const text = 'Dear SBI Customer verify OTP at http://sbi-kyc.xyz';
  const base = buildMockBackendResult(text);
  const validCount = base.annotations.length;
  assert.ok(validCount >= 1);

  const mutated = {
    ...base,
    annotations: [
      ...base.annotations,
      {
        ...base.annotations[0],
        id: 'tampered-mismatch',
        startIndex: 0,
        endIndex: 4,
        phrase: 'WRONG',
      },
    ],
  };

  const validated = validateScanResult(mutated);
  assert.equal(validated.annotations.length, validCount);
  assert.equal(verifyRedPenOffsets(validated.input, validated.annotations), true);
});

test('Backend failure or timeout degrades cleanly to transparent local deterministic fallback', async () => {
  const hangingFetch: typeof fetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => {
        const abortErr = new Error('Aborted');
        abortErr.name = 'AbortError';
        reject(abortErr);
      });
    });

  const outcomeTimeout = await analyzeWithBackendFallback(
    {
      input: 'India Post Notice: Pay Rs. 25 redelivery fee at https://indiapost-parcel-fee.top/track',
      language: 'en',
    },
    { timeoutMs: 25, fetchImpl: hangingFetch }
  );

  assert.equal(outcomeTimeout.backendOnline, false);
  assert.equal(outcomeTimeout.result.analysisSource, 'local_fallback');
  assert.equal(outcomeTimeout.result.verdict, 'DANGEROUS');
  assert.equal(outcomeTimeout.result.mlStatus.status, 'unavailable');
  assert.equal(outcomeTimeout.result.mlStatus.urlModel?.status, 'unavailable');
  assert.equal(outcomeTimeout.result.mlStatus.urlModel?.prediction, null);
  assert.equal(outcomeTimeout.result.mlStatus.urlModel?.rawScore, null);

  const errorFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ detail: 'Server Error' }), { status: 500 });

  const outcomeHttpError = await analyzeWithBackendFallback(
    { input: 'https://sbi.co.in', language: 'en' },
    { fetchImpl: errorFetch }
  );
  assert.equal(outcomeHttpError.backendOnline, false);
  assert.notEqual(outcomeHttpError.result.verdict, 'SAFE');
  assert.equal(outcomeHttpError.result.verdict, 'SUSPICIOUS');
  assert.equal(outcomeHttpError.result.scamCategoryKey, 'unverified_offline');
  assert.equal(outcomeHttpError.result.evidenceAssessment?.ruleSignal, 'SAFE');
  assert.equal(outcomeHttpError.result.evidenceAssessment?.requiresFurtherVerification, true);
  assert.equal(outcomeHttpError.result.mlStatus.urlModel?.status, 'unavailable');
  assert.equal(outcomeHttpError.result.mlStatus.messageModel?.status, 'not_applicable');

  // Verify buildLocalFallbackScanResult URL-only vs message-only behavior
  const msgFallback = buildLocalFallbackScanResult({
    input: 'Congratulations! You won a lottery prize today.',
    language: 'en',
  });
  assert.equal(msgFallback.mlStatus.urlModel?.status, 'not_applicable');
  assert.equal(msgFallback.mlStatus.messageModel?.status, 'unavailable');
});

test('Timeouts, network failures, and SQLite 503 errors never produce a false SAFE verdict', async () => {
  // 1. Timeout on a normally safe official domain -> must not return SAFE
  const hangingFetch: typeof fetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => {
        const abortErr = new Error('Aborted');
        abortErr.name = 'AbortError';
        reject(abortErr);
      });
    });

  const timeoutOutcome = await analyzeWithBackendFallback(
    { input: 'https://sbi.co.in', language: 'en' },
    { timeoutMs: 15, fetchImpl: hangingFetch }
  );
  assert.equal(timeoutOutcome.backendOnline, false);
  assert.notEqual(timeoutOutcome.result.verdict, 'SAFE');
  assert.equal(timeoutOutcome.result.verdict, 'SUSPICIOUS');
  assert.match(timeoutOutcome.fallbackReason ?? '', /timed out/i);

  // 2. SQLite 503 unavailable error on a benign message -> controlled fallback, never SAFE
  const sqlite503Fetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        detail:
          'Scan history database is temporarily unavailable; check could not be saved. Never treat unverified or failed checks as safe.',
      }),
      { status: 503, headers: { 'Content-Type': 'application/json' } }
    );

  const dbErrOutcome = await analyzeWithBackendFallback(
    { input: 'Hello team, tomorrow meeting is at 10 AM.', language: 'en', saveToHistory: true },
    { fetchImpl: sqlite503Fetch }
  );
  assert.equal(dbErrOutcome.backendOnline, false);
  assert.notEqual(dbErrOutcome.result.verdict, 'SAFE');
  assert.equal(dbErrOutcome.result.verdict, 'SUSPICIOUS');
  assert.match(dbErrOutcome.fallbackReason ?? '', /database is temporarily unavailable/i);

  // 3. History endpoint on SQLite 503 rejects cleanly with HTTP status 503
  await assert.rejects(
    fetchHistoryFromBackend({}, { fetchImpl: sqlite503Fetch }),
    (err: unknown) =>
      err instanceof Error &&
      'status' in err &&
      (err as { status?: number }).status === 503
  );

  // 4. Fresh empty SQLite database history validates cleanly
  const emptyHistFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ total: 0, items: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  const emptyHist = await fetchHistoryFromBackend({}, { fetchImpl: emptyHistFetch });
  assert.equal(emptyHist.total, 0);
  assert.deepEqual(emptyHist.items, []);
});

test('Health, History GET/verdict filter, and History DELETE endpoints validate contracts cleanly', async () => {
  const sampleItem = buildMockBackendResult('Verify OTP at http://sbi-kyc.xyz');
  const seenUrls: string[] = [];

  const mockFetch: typeof fetch = async (url, init) => {
    const u = String(url);
    seenUrls.push(`${init?.method ?? 'GET'} ${u}`);
    if (u.endsWith('/api/v1/health')) {
      return new Response(
        JSON.stringify({
          status: 'ok',
          service: 'SCAM KAVACH API',
          version: '0.2.0',
          ruleEngine: 'active',
          mlStatus: 'active',
          sqliteReady: true,
          storedHistoryCount: 1,
          zeroFetchPolicy: 'enforced',
        }),
        { status: 200 }
      );
    }
    if (u.includes('/api/v1/history') && init?.method === 'DELETE') {
      return new Response(JSON.stringify({ deleted: 1 }), { status: 200 });
    }
    if (u.includes('/api/v1/history')) {
      return new Response(JSON.stringify({ total: 1, items: [sampleItem] }), { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  const health = await fetchBackendHealth({ fetchImpl: mockFetch });
  assert.equal(health.mlStatus, 'active');
  assert.equal(health.zeroFetchPolicy, 'enforced');

  const history = await fetchHistoryFromBackend({ verdict: 'DANGEROUS', limit: 25 }, { fetchImpl: mockFetch });
  assert.equal(history.total, 1);
  assert.equal(history.items[0]?.analysisSource, 'backend');

  const deleted = await clearBackendHistory({ fetchImpl: mockFetch });
  assert.equal(deleted.deleted, 1);
  assert.ok(seenUrls.some((s) => s.includes('verdict=DANGEROUS')));
  assert.ok(seenUrls.some((s) => s.startsWith('DELETE ')));
});

test('Red-Pen offset verification handles English, Hinglish, Devanagari, Emoji, multiple URLs, and repeated phrases', () => {
  const cases = [
    // English
    sampleMessages[0].text,
    // Hinglish
    'Aapka SBI account band ho jayega, turant kyc update karo aur otp share karo http://sbi-kyc-check.xyz',
    // Devanagari
    'प्रिय ग्राहक, आपका खाता 2 घंटे में बंद हो जाएगा। तुरंत अपडेट करें http://sbi-kyc-portal.xyz पर और OTP साझा करें।',
    // Emoji (surrogate pairs) + Devanagari + URL
    '🚨⚠️ चेतावनी: आपका खाता 2 घंटे में बंद हो जाएगा। OTP साझा करें http://sbi-kyc.xyz तुरंत।',
    // Multiple URLs
    'Compare https://sbi.co.in with http://sbi-login.xyz/auth and http://sbi-verify.top/kyc',
    // Repeated phrases & URLs
    'Verify OTP at http://sbi-login.xyz/auth or verify OTP at http://sbi-login.xyz/auth',
  ];

  for (const text of cases) {
    const res = analyzeInputSync({ input: text, language: 'hi' });
    assert.ok(res.annotations.length >= 1, `Expected annotations for case: ${text}`);
    assert.equal(verifyRedPenOffsets(res.input, res.annotations), true);
    for (const ann of res.annotations) {
      assert.equal(res.input.slice(ann.startIndex, ann.endIndex), ann.phrase);
    }
  }
});
