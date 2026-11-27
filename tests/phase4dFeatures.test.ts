import test from 'node:test';
import assert from 'node:assert/strict';
import {
  postSandboxInspect,
  validateSandboxInspectResponse,
} from '../src/services/apiClient.ts';
import type { SandboxInspectResponse } from '../src/types/scan.ts';

function sampleSandboxResponse(
  overrides: Partial<SandboxInspectResponse> = {}
): SandboxInspectResponse {
  return {
    requestedUrl: 'https://sbi-kyc-verify-now.xyz/login',
    finalUrl: 'https://sbi-kyc-verify-now.xyz/login',
    status: 'inspected',
    httpStatus: 200,
    contentType: 'text/html',
    bytesRead: 4280,
    truncated: false,
    inspectedAt: '2026-11-27T10:00:00Z',
    durationMs: 212.4,
    executionPolicyNote: {
      en: 'Static inspection only — scripts and interactive content were not executed.',
      hi: 'केवल स्थिर (स्टैटिक) जाँच — कोई भी स्क्रिप्ट, मीडिया या इंटरैक्टिव सामग्री नहीं चलाई गई।',
    },
    blockedOrFailedReason: null,
    pageTitle: 'SBI KYC Update',
    metaDescription: 'Enter YONO details',
    visibleText: 'Dear SBI Customer verify PAN KYC immediately',
    redirectChain: [],
    forms: [
      {
        method: 'POST',
        action: 'https://sbi-kyc-verify-now.xyz/collect',
        hasPasswordField: true,
        hasSensitiveField: true,
        fieldHints: ['password', 'otp'],
      },
    ],
    formCount: 1,
    scriptTagCount: 2,
    iframeCount: 0,
    metaRefreshPresent: false,
    advisoryVerdict: 'DANGEROUS',
    advisorySignals: [],
    advisorySummary: {
      en: 'High-risk phishing cues found in static HTML.',
      hi: 'स्टैटिक HTML में गंभीर फ़िशिंग संकेत मिले।',
    },
    ...overrides,
  };
}

test('postSandboxInspect sends opt-in JSON request and validates SandboxInspectResponse schema', async () => {
  const expected = sampleSandboxResponse();
  let capturedUrl = '';
  let capturedMethod = '';

  const mockFetch: typeof fetch = async (url, init) => {
    capturedUrl = String(url);
    capturedMethod = init?.method ?? 'GET';
    return new Response(JSON.stringify(expected), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const res = await postSandboxInspect('https://sbi-kyc-verify-now.xyz/login', {
    baseUrl: 'http://127.0.0.1:8000',
    fetchImpl: mockFetch,
  });

  assert.equal(capturedUrl, 'http://127.0.0.1:8000/api/v1/sandbox/inspect');
  assert.equal(capturedMethod, 'POST');
  assert.equal(res.status, 'inspected');
  assert.equal(res.advisoryVerdict, 'DANGEROUS');
  assert.equal(res.forms[0].hasPasswordField, true);
});

test('validateSandboxInspectResponse handles blocked_ssrf without safe verdict and rejects malformed payloads', () => {
  const blocked = validateSandboxInspectResponse(
    sampleSandboxResponse({
      status: 'blocked_ssrf',
      finalUrl: null,
      httpStatus: null,
      advisoryVerdict: null,
      blockedOrFailedReason: {
        en: 'Blocked by SSRF security guard.',
        hi: 'SSRF सुरक्षा नीति द्वारा अवरुद्ध।',
      },
    })
  );
  assert.equal(blocked.status, 'blocked_ssrf');
  assert.equal(blocked.advisoryVerdict, null);

  for (const failStatus of ['dns_error', 'tls_error', 'network_error'] as const) {
    const failed = validateSandboxInspectResponse(
      sampleSandboxResponse({
        status: failStatus,
        finalUrl: null,
        httpStatus: null,
        advisoryVerdict: null,
      })
    );
    assert.equal(failed.status, failStatus);
    assert.equal(failed.advisoryVerdict, null);
  }
  assert.throws(() => validateSandboxInspectResponse({ status: 'bogus' }), /schema validation/i);
});
