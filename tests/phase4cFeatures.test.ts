import test from 'node:test';
import assert from 'node:assert/strict';
import { postOcrScreenshot, validateOcrScanResponse } from '../src/services/apiClient.ts';
import type { OcrScanResponse } from '../src/types/scan.ts';

function sampleOcrResponse(overrides: Partial<OcrScanResponse> = {}): OcrScanResponse {
  return {
    extractedText:
      'Dear SBI Customer, update KYC at http://sbi-kyc-verify-now.xyz or call +91 9876543210.',
    ocrLanguagesUsed: ['eng', 'hin'],
    ocrConfidence: 88.5,
    hindiTextDetected: false,
    detectedUrls: ['http://sbi-kyc-verify-now.xyz'],
    detectedUpiIds: ['frauddesk@oksbi'],
    detectedPhonesMasked: ['+91******3210'],
    qrPayloads: [
      {
        format: 'QRCode',
        rawContent: 'http://sbi-kyc-verify-now.xyz',
        extractedUrls: ['http://sbi-kyc-verify-now.xyz'],
        isPaymentUri: false,
        isSensitive: false,
      },
    ],
    qrDecodeStatus: 'decoded',
    containsPaymentQr: false,
    warnings: [],
    processingMs: 145.2,
    ...overrides,
  };
}

test('postOcrScreenshot uploads FormData cleanly and validates OCR + QR schema', async () => {
  const expected = sampleOcrResponse();
  let capturedUrl = '';
  let capturedMethod = '';
  let capturedBody: unknown = null;

  const mockFetch: typeof fetch = async (url, init) => {
    capturedUrl = String(url);
    capturedMethod = init?.method ?? 'GET';
    capturedBody = init?.body;
    return new Response(JSON.stringify(expected), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const fakeBlob = new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: 'image/png' });
  const res = await postOcrScreenshot(fakeBlob, 'hi', 'eng+hin', {
    baseUrl: 'http://127.0.0.1:8000',
    fetchImpl: mockFetch,
  });

  assert.equal(capturedUrl, 'http://127.0.0.1:8000/api/v1/ocr/scan');
  assert.equal(capturedMethod, 'POST');
  assert.ok(capturedBody instanceof FormData);
  assert.equal(res.detectedUrls[0], 'http://sbi-kyc-verify-now.xyz');
  assert.equal(res.detectedPhonesMasked[0], '+91******3210');
});

test('postOcrScreenshot surfaces server HTTP 413/415 validation details cleanly', async () => {
  const rejectFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ detail: 'Image exceeds the strict 5 MB maximum upload limit.' }), {
      status: 413,
      headers: { 'Content-Type': 'application/json' },
    });

  const fakeBlob = new Blob([new Uint8Array([1, 2, 3])], { type: 'image/png' });
  await assert.rejects(
    postOcrScreenshot(fakeBlob, 'en', 'eng+hin', { fetchImpl: rejectFetch }),
    /5 MB maximum upload limit/
  );

  assert.throws(() => validateOcrScanResponse({ invalid: true }), /schema validation/i);
  assert.throws(
    () => validateOcrScanResponse(sampleOcrResponse({ qrDecodeStatus: 'bogus' as 'decoded' })),
    /qrDecodeStatus/i
  );

  const unreadable = validateOcrScanResponse(
    sampleOcrResponse({ qrPayloads: [], qrDecodeStatus: 'unreadable' })
  );
  assert.equal(unreadable.qrDecodeStatus, 'unreadable');
});
