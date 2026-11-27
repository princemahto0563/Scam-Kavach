import test from 'node:test';
import assert from 'node:assert/strict';
import { postDomainIntel, validateDomainIntelResponse } from '../src/services/apiClient.ts';
import type { DomainIntelResponse } from '../src/types/scan.ts';

function sampleDomainIntel(overrides: Partial<DomainIntelResponse> = {}): DomainIntelResponse {
  return {
    normalizedDomain: 'sbi-kyc-update.in',
    asciiDomain: 'sbi-kyc-update.in',
    rdap: {
      status: 'available',
      createdAt: '2026-11-20T00:00:00Z',
      lastChangedAt: null,
      expiresAt: null,
      ageDays: 7,
      isNewlyRegistered: true,
      registrar: 'Demo Registrar',
      registrySource: 'rdap.nixiregistry.in',
      cached: false,
      lastCheckedAt: '2026-11-27T08:00:00Z',
      note: {
        en: 'Registered 7 day(s) ago (under 30 days).',
        hi: 'यह डोमेन 7 दिन पहले पंजीकृत हुआ।',
      },
    },
    lookalike: {
      isOfficialVerified: false,
      isLookalike: true,
      suspiciousDomain: 'sbi-kyc-update.in',
      officialDomain: 'sbi.co.in',
      matchedBrand: 'State Bank of India (SBI)',
      punycodeDecoded: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      mutationTypes: ['hyphen_insertion', 'brand_impersonation', 'tld_difference'],
      suspiciousTokens: [
        { text: 'sbi', op: 'equal' },
        { text: '-kyc-update', op: 'inserted' },
        { text: '.in', op: 'equal' },
      ],
      officialTokens: [
        { text: 'sbi', op: 'equal' },
        { text: '.co', op: 'substituted' },
        { text: '.in', op: 'equal' },
      ],
      similarityScore: 0.62,
      explanation: {
        en: 'Resembles SBI domain and adds extra words.',
        hi: 'SBI डोमेन जैसा दिखता है और अतिरिक्त शब्द जोड़ता है।',
      },
    },
    disclaimer: {
      en: 'Domain age and similarity are risk indicators only—neither alone proves fraud.',
      hi: 'डोमेन आयु और समानता केवल जोखिम संकेत हैं।',
    },
    ...overrides,
  };
}

test('postDomainIntel validates backend DomainIntelResponse schema cleanly', async () => {
  const expected = sampleDomainIntel();
  let seenUrl = '';
  let seenBody = '';

  const mockFetch: typeof fetch = async (url, init) => {
    seenUrl = String(url);
    seenBody = String(init?.body ?? '');
    return new Response(JSON.stringify(expected), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const res = await postDomainIntel('sbi-kyc-update.in', {
    baseUrl: 'http://127.0.0.1:8000',
    fetchImpl: mockFetch,
  });

  assert.equal(seenUrl, 'http://127.0.0.1:8000/api/v1/domain-intel');
  assert.deepEqual(JSON.parse(seenBody), { domainOrUrl: 'sbi-kyc-update.in' });
  assert.equal(res.rdap.isNewlyRegistered, true);
  assert.equal(res.lookalike.isLookalike, true);
  assert.equal(res.lookalike.suspiciousTokens[1]?.op, 'inserted');
});

test('validateDomainIntelResponse rejects malformed payloads and handles unreachable endpoint errors', async () => {
  assert.throws(() => validateDomainIntelResponse({ bad: true }), /schema validation/i);

  const offlineFetch: typeof fetch = async () => {
    throw new Error('ECONNREFUSED');
  };

  await assert.rejects(
    postDomainIntel('sbi-kyc-update.in', { fetchImpl: offlineFetch }),
    /ECONNREFUSED/
  );
});
