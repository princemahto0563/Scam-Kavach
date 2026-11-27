import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fetchIvrMenu,
  fetchIvrOptionDetail,
  postFeaturePhoneSms,
  validateFeaturePhoneSmsResponse,
} from '../src/services/apiClient.ts';
import { buildFamilyAlertData } from '../src/utils/familyAlert.ts';
import type { FeaturePhoneSmsResponse, IvrMenuResponse, IvrOptionDetailResponse } from '../src/types/scan.ts';

function sampleSmsResponse(
  overrides: Partial<FeaturePhoneSmsResponse> = {}
): FeaturePhoneSmsResponse {
  return {
    isPrototypeSimulation: true,
    smsSent: false,
    language: 'en',
    verdict: 'DANGEROUS',
    riskScore: 72,
    scamCategoryKey: 'utility_scam',
    scamCategory: { en: 'Electricity Cutoff Scam', hi: 'बिजली कनेक्शन स्कैम' },
    smsReplyText: 'SCAM KAVACH: HIGH RISK (72/96) - Electricity Cutoff Scam. Verify bill via official office only.',
    smsCharCount: 95,
    reason: {
      en: 'Matched risk indicators: Urgent Threat, Institutional Impersonation.',
      hi: 'मिले हुए जोखिम संकेत: तत्काल धमकी।',
    },
    recommendedAction: {
      en: 'Verify bill via official office only; dial 1930 if money is lost.',
      hi: 'केवल आधिकारिक बिजली कार्यालय से जाँचें।',
    },
    maskedPhonesDetected: ['******3210'],
    mlStatus: {
      status: 'active',
      label: { en: 'ML Advisory Active', hi: 'ML संकेत सक्रिय' },
      note: { en: 'Advisory score only.', hi: 'केवल सांख्यिकीय संकेत।' },
      plannedEndpoint: 'POST /api/v1/analyze',
    },
    scanResult: {
      id: 'fp-test-1',
      timestamp: '2026-11-27T12:00:00Z',
      input: 'Your electricity power will be disconnected tonight. Call ******3210.',
      inputType: 'message',
      scamCategoryKey: 'utility_scam',
      scamCategory: { en: 'Electricity Cutoff Scam', hi: 'बिजली कनेक्शन स्कैम' },
      verdict: 'DANGEROUS',
      riskScore: 72,
      scoreType: 'heuristic_rule_score',
      summary: { en: 'High risk detected.', hi: 'उच्च जोखिम।' },
      annotations: [],
      urlAnatomyList: [],
      ruleHits: [],
      supportingSignals: [],
      recommendedActions: [],
      mlStatus: {
        status: 'active',
        label: { en: 'ML Active', hi: 'ML सक्रिय' },
        note: { en: 'Advisory only', hi: 'सहायक' },
        plannedEndpoint: 'POST /api/v1/analyze',
      },
      isDemoRecord: false,
    },
    ...overrides,
  };
}

test('postFeaturePhoneSms sends SMS payload, validates <=160 char response, and never fabricates SAFE on failure', async () => {
  const expected = sampleSmsResponse();
  let capturedUrl = '';
  let capturedBody = '';

  const okFetch: typeof fetch = async (url, init) => {
    capturedUrl = String(url);
    capturedBody = String(init?.body ?? '');
    return new Response(JSON.stringify(expected), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const res = await postFeaturePhoneSms('Electricity disconnected tonight call 9876543210', 'en', {
    baseUrl: 'http://127.0.0.1:8000',
    fetchImpl: okFetch,
  });
  assert.equal(capturedUrl, 'http://127.0.0.1:8000/api/v1/feature-phone/analyze-sms');
  assert.match(capturedBody, /Electricity disconnected/);
  assert.equal(res.isPrototypeSimulation, true);
  assert.equal(res.smsSent, false);
  assert.ok(res.smsReplyText.length <= 160);

  // Reuses existing Family Alert cleanly without exposing raw phone
  const alertEn = buildFamilyAlertData(res.scanResult, 'en');
  assert.match(alertEn.warningParagraph, /electricity disconnection scam/i);
  assert.equal(alertEn.shareMessageText.includes('9876543210'), false);

  const alertHi = buildFamilyAlertData(res.scanResult, 'hi');
  assert.match(alertHi.warningParagraph, /बिजली कनेक्शन/);

  // Backend 500 rejects loudly instead of falling back to SAFE
  const errFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ detail: 'Analysis unavailable' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });

  await assert.rejects(
    postFeaturePhoneSms('Test urgent KYC message', 'hi', { fetchImpl: errFetch }),
    /Analysis unavailable/
  );
  assert.throws(() => validateFeaturePhoneSmsResponse({ verdict: 'SAFE' }), /schema validation/i);
});

test('fetchIvrMenu and fetchIvrOptionDetail validate bilingual keypad IVR options 1-5', async () => {
  const menuSample: IvrMenuResponse = {
    isPrototypeSimulation: true,
    voiceCallsActive: false,
    language: 'hi',
    greeting: { en: 'Welcome', hi: 'स्वागत है' },
    disclaimer: { en: 'Simulator only', hi: 'केवल सिम्युलेटर' },
    options: [1, 2, 3, 4, 5].map((d) => ({
      digit: d,
      key: `opt_${d}`,
      title: { en: `Title ${d}`, hi: `शीर्षक ${d}` },
      prompt: { en: `Press ${d}`, hi: `${d} दबाएँ` },
    })),
  };

  const detailSample: IvrOptionDetailResponse = {
    isPrototypeSimulation: true,
    voiceCallsActive: false,
    language: 'hi',
    digit: 4,
    key: 'electricity_disconnection',
    title: { en: 'Electricity Scams', hi: 'बिजली स्कैम' },
    prompt: { en: 'Press 4', hi: '4 दबाएँ' },
    script: { en: 'English script', hi: 'हिंदी स्क्रिप्ट: 1930 पर कॉल करें।' },
    keyTakeaway: { en: 'Never pay on personal numbers.', hi: 'निजी नंबर पर पैसे न भेजें।' },
    helplineNote: { en: 'Dial 1930', hi: '1930 डायल करें' },
    disclaimer: { en: 'Simulator only', hi: 'केवल सिम्युलेटर' },
  };

  const mockFetch: typeof fetch = async (url) => {
    const u = String(url);
    if (u.includes('/ivr/menu')) {
      return new Response(JSON.stringify(menuSample), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (u.includes('/ivr/option/4')) {
      return new Response(JSON.stringify(detailSample), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ detail: 'Invalid IVR option' }), { status: 404 });
  };

  const menu = await fetchIvrMenu('hi', { fetchImpl: mockFetch });
  assert.equal(menu.options.length, 5);
  assert.equal(menu.voiceCallsActive, false);

  const detail = await fetchIvrOptionDetail(4, 'hi', { fetchImpl: mockFetch });
  assert.equal(detail.digit, 4);
  assert.equal(detail.isPrototypeSimulation, true);
  assert.match(detail.script.hi, /1930/);
});
