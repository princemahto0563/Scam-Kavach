import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeInputSync, detectInputType } from '../src/services/analyzerService.ts';
import { sampleMessages } from '../src/data/sampleMessages.ts';
import { LANGUAGE_STORAGE_KEY, migrateAndLoadLanguage } from '../src/hooks/useLanguage.ts';
import { HISTORY_STORAGE_KEY, migrateAndLoadHistory } from '../src/hooks/useScanHistory.ts';

function assertExactOffsets(text: string, annotations: ReturnType<typeof analyzeInputSync>['annotations']) {
  let prevEnd = 0;
  for (let i = 0; i < annotations.length; i++) {
    const ann = annotations[i];
    assert.equal(ann.indexNumber, i + 1, 'Index numbers must be 1-based and sequential');
    assert.ok(ann.startIndex >= prevEnd, 'Annotations must not overlap');
    assert.equal(
      text.slice(ann.startIndex, ann.endIndex),
      ann.phrase,
      `Slice mismatch for annotation "${ann.phrase}"`
    );
    prevEnd = ann.endIndex;
  }
}

test('Calibrated sample suite: none saturate at 100/100 and all have exact offsets', () => {
  const scores: number[] = [];
  for (const sample of sampleMessages) {
    const res = analyzeInputSync({ input: sample.text, language: 'en', sampleId: sample.id });
    assert.equal(res.verdict, 'DANGEROUS', `${sample.id} should classify as DANGEROUS`);
    assert.ok(res.riskScore >= 58 && res.riskScore <= 96, `${sample.id} score ${res.riskScore} must be calibrated (58..96)`);
    assert.ok(res.annotations.length >= 3, `${sample.id} should produce multiple red-pen marks`);
    assert.equal(res.mlStatus.status, 'pending_backend');
    assertExactOffsets(res.input, res.annotations);
    scores.push(res.riskScore);
  }
  assert.ok(scores.every((s) => s < 100), 'No rule-only sample score should saturate at 100/100');
});

test('Clearly safe messages & official domains classify SAFE without false positives or overclaiming', () => {
  const safeInputs = [
    'Please check account statements directly on https://sbi.co.in or in your verified bank app.',
    'Hey, tomorrow morning meeting is shifted to 10:30 AM in Conference Room B.',
    'https://cybercrime.gov.in',
    'नमस्ते, कल सुबह 10 बजे कार्यालय में बैठक है। कृपया समय पर आएं।',
    'सुरक्षा सलाह: अपना OTP या बैंक पिन कभी किसी को न बताएं।',
  ];

  for (const text of safeInputs) {
    const res = analyzeInputSync({ input: text, language: 'en' });
    assert.equal(res.verdict, 'SAFE', `Expected SAFE for: ${text}`);
    assert.equal(res.riskScore, 0, `Expected 0 rule score for safe input: ${text}`);
    assert.equal(res.annotations.length, 0);
    assert.match(res.summary.en, /not a guarantee of safety/i);
    assert.match(res.summary.hi, /गारंटी नहीं/);
  }
});

test('Mildly suspicious messages classify SUSPICIOUS in middle band (18..57)', () => {
  const suspiciousInputs = [
    'Check this new link before evening: https://bit.ly/3xYzDemo',
    'Read today promo details at http://unknown-deals-blog.com/sale',
    'Please update immediately via our support portal.',
    'Account update needed at https://verify-helpdesk.xyz',
  ];

  for (const text of suspiciousInputs) {
    const res = analyzeInputSync({ input: text, language: 'en' });
    assert.equal(res.verdict, 'SUSPICIOUS', `Expected SUSPICIOUS for: ${text}, got ${res.verdict} (${res.riskScore})`);
    assert.ok(res.riskScore >= 18 && res.riskScore < 58, `Score ${res.riskScore} out of SUSPICIOUS range for: ${text}`);
    assertExactOffsets(res.input, res.annotations);
  }
});

test('Strong phishing indicators (Punycode, raw IP, APK sideload) are detected cleanly', () => {
  const puny = analyzeInputSync({ input: 'Verify login at http://xn--pple-43d.com/auth', language: 'en' });
  assert.equal(puny.urlAnatomyList[0]?.isPunycode, true);
  assert.ok(puny.riskScore >= 40 && puny.verdict !== 'SAFE');

  const ipMsg = analyzeInputSync({ input: 'Your KYC is suspended today. Verify at http://192.168.1.44/sbi/login', language: 'en' });
  assert.equal(ipMsg.verdict, 'DANGEROUS');
  assert.equal(ipMsg.urlAnatomyList[0]?.isIpHost, true);

  const apkMsg = analyzeInputSync({ input: 'India Post Notice: Pay Rs. 25 redelivery fee and install http://courier-parcel.top/update.apk', language: 'en' });
  assert.equal(apkMsg.verdict, 'DANGEROUS');
  assert.equal(apkMsg.urlAnatomyList[0]?.hasApkExtension, true);
});

test('Hinglish and Devanagari Hindi scam messages trigger accurate annotations and offsets', () => {
  const hinglish =
    'Aapka SBI account band ho jayega, turant kyc update karo aur otp share karo http://sbi-kyc-check.xyz';
  const hinglishRes = analyzeInputSync({ input: hinglish, language: 'hi' });
  assert.equal(hinglishRes.verdict, 'DANGEROUS');
  assert.equal(hinglishRes.scamCategoryKey, 'fake_kyc');
  assertExactOffsets(hinglishRes.input, hinglishRes.annotations);

  const devanagariKyc =
    'प्रिय ग्राहक, आपका खाता 2 घंटे में बंद हो जाएगा। तुरंत अपडेट करें http://sbi-kyc-portal.xyz पर और OTP साझा करें।';
  const devKycRes = analyzeInputSync({ input: devanagariKyc, language: 'hi' });
  assert.equal(devKycRes.verdict, 'DANGEROUS');
  assert.equal(devKycRes.scamCategoryKey, 'fake_kyc');
  assert.ok(devKycRes.annotations.length >= 3);
  assertExactOffsets(devKycRes.input, devKycRes.annotations);

  const devanagariUpi =
    'कैशबैक सूचना: रिफंड पाने के लिए पिन डालें और कलेक्ट रिक्वेस्ट स्वीकार करें https://npci-cashback.top/refund';
  const devUpiRes = analyzeInputSync({ input: devanagariUpi, language: 'hi' });
  assert.equal(devUpiRes.verdict, 'DANGEROUS');
  assert.equal(devUpiRes.scamCategoryKey, 'upi_fraud');
  assertExactOffsets(devUpiRes.input, devUpiRes.annotations);

  const devanagariTrai =
    'TRAI सूचना: आपका सिम 2 घंटे में बंद कर दिया जाएगा। डिजिटल अरेस्ट से बचने के लिए 9 दबाएं।';
  const devTraiRes = analyzeInputSync({ input: devanagariTrai, language: 'hi' });
  assert.equal(devTraiRes.verdict, 'DANGEROUS');
  assert.equal(devTraiRes.scamCategoryKey, 'trai_scam');
  assertExactOffsets(devTraiRes.input, devTraiRes.annotations);

  const devanagariLottery =
    'बधाई हो! आपकी लॉटरी जीती है ₹25,00,000, इनाम की राशि पाने के लिए प्रोसेसिंग फीस जमा करें।';
  const devLotRes = analyzeInputSync({ input: devanagariLottery, language: 'hi' });
  assert.equal(devLotRes.verdict, 'DANGEROUS');
  assert.equal(devLotRes.scamCategoryKey, 'lottery_scam');
  assertExactOffsets(devLotRes.input, devLotRes.annotations);
});

test('Edge cases: URL-only, bare domain, multiple URLs, malformed URL, very long input', () => {
  assert.equal(detectInputType(''), 'empty');
  assert.equal(detectInputType('https://sbi.co.in'), 'url');
  assert.equal(detectInputType('sbi-kyc.xyz/login'), 'url');
  assert.equal(detectInputType('Hello normal message'), 'message');
  assert.equal(detectInputType('Check https://sbi.co.in for details'), 'mixed');

  const multiUrl = analyzeInputSync({
    input: 'Compare https://sbi.co.in with http://sbi-login.xyz/auth and http://sbi-login.xyz/auth',
    language: 'en',
  });
  assert.equal(multiUrl.urlAnatomyList.length, 2);
  assert.equal(multiUrl.annotations.length, 2, 'Both occurrences of deceptive URL should be highlighted');
  assertExactOffsets(multiUrl.input, multiUrl.annotations);

  const bareDomain = analyzeInputSync({ input: 'sbi-kyc-verify.xyz/login', language: 'en' });
  assert.equal(bareDomain.urlAnatomyList[0]?.scheme, 'unspecified');
  assert.equal(bareDomain.urlAnatomyList[0]?.isHttpOnly, false);
  assert.equal(bareDomain.verdict, 'DANGEROUS');

  const malformed = analyzeInputSync({ input: 'http://', language: 'en' });
  assert.equal(malformed.verdict, 'SUSPICIOUS');

  const longText = `${'Safe contextual filler sentence. '.repeat(55)}Update immediately at http://hdfc-kyc-alert.xyz/verify`;
  const longRes = analyzeInputSync({ input: longText, language: 'en' });
  assert.equal(longRes.verdict, 'DANGEROUS');
  assertExactOffsets(longRes.input, longRes.annotations);
});

test('Safe localStorage migration from legacy JAANCH keys to SCAM KAVACH keys', () => {
  const store = new Map<string, string>();
  const mockStorage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => {
      store.set(k, v);
    },
    removeItem: (k) => {
      store.delete(k);
    },
  };

  store.set('jaanch_language_v1', 'hi');
  const userScan = analyzeInputSync({ input: 'Test user scan https://sbi.co.in', language: 'hi' }, false);
  const oldDemo = { ...userScan, id: 'old-demo', isDemoRecord: true, riskScore: 100 };
  store.set('jaanch_scan_history_v1', JSON.stringify([userScan, oldDemo]));

  const migratedLang = migrateAndLoadLanguage(mockStorage);
  assert.equal(migratedLang, 'hi');
  assert.equal(store.get(LANGUAGE_STORAGE_KEY), 'hi');
  assert.equal(store.has('jaanch_language_v1'), false);

  const migratedHistory = migrateAndLoadHistory(mockStorage);
  assert.ok(migratedHistory.some((r) => r.id === userScan.id && !r.isDemoRecord), 'User scan must be preserved');
  assert.ok(migratedHistory.every((r) => r.riskScore < 100), 'Demo records should use calibrated scores');
  assert.ok(store.has(HISTORY_STORAGE_KEY));
  assert.equal(store.has('jaanch_scan_history_v1'), false);
});
import { translations } from '../src/data/translations.ts';

test('English UI copy contains natural English without leftover Hinglish sentences', () => {
  const forbiddenHinglish = /\b(tumhe|karo|karein|kahan|asli|shak|arre|thoda|dikhayega|tabhi|chhota|hai)\b/i;

  const walk = (obj: unknown, path = ''): void => {
    if (!obj || typeof obj !== 'object') return;
    const record = obj as Record<string, unknown>;
    if (typeof record.en === 'string' && typeof record.hi === 'string') {
      // Allow the official product tagline specifically
      if (path !== 'brand.tagline') {
        assert.equal(
          forbiddenHinglish.test(record.en),
          false,
          `Leftover Hinglish found in English string at ${path}: "${record.en}"`
        );
      }
      assert.ok(record.hi.trim().length > 0, `Missing Hindi string at ${path}`);
      return;
    }
    for (const [k, v] of Object.entries(record)) {
      if (Array.isArray(v)) {
        v.forEach((item, idx) => walk(item, `${path}.${k}[${idx}]`));
      } else {
        walk(v, path ? `${path}.${k}` : k);
      }
    }
  };

  walk(translations);
});
