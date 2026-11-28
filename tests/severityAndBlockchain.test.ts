import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { analyzeInputSync } from '../src/services/analyzerService.ts';
import { buildLocalFallbackScanResult, validateScanResult } from '../src/services/apiClient.ts';
import {
  computeRiskSeverity,
  deriveErrorSeverityAssessment,
  deriveOcrPreScanSeverityAssessment,
  SEVERITY_COPY,
} from '../src/utils/riskSeverity.ts';
import { buildFamilyAlertData } from '../src/utils/familyAlert.ts';
import { buildPlainTextReportSummary, buildScamReportData } from '../src/utils/reportKit.ts';
import {
  anchorWithBrowserWallet,
  buildCanonicalEvidenceReport,
  buildCanonicalEvidenceSnapshotV2,
  buildV2EvidenceBundle,
  buildV2EvidenceCommitment,
  buildValidAmoyExplorerUrl,
  decodeVerifyEvidenceHex,
  encodeAnchorCalldata,
  encodeVerifyCalldata,
  EVIDENCE_ANCHORED_TOPIC0,
  generateV2Secrets,
  MAX_V2_BUNDLE_BYTES,
  parseV2EvidenceBundle,
  SCHEMA_VERSION_V2,
  verifyV2BundleIntegrity,
  verifyWithBrowserWallet,
  ZERO_BYTES32_HEX,
} from '../src/utils/blockchainEvidence.ts';
import {
  applyRecordedScanToHistory,
  loadHistoryPersistencePref,
  sanitizeScanResultForHistoryPersistence,
  saveHistoryPersistencePref,
} from '../src/utils/historyState.ts';
import { checkWebsiteUrl, resolveExtensionSeverity } from '../browser-extension/src/api.js';
import type { RuleHit, ScanResult } from '../src/types/scan.ts';

test('Severity system covers LOW, MEDIUM, HIGH, high-risk overrides, and bilingual guidance', () => {
  const safeRes = analyzeInputSync({ input: 'https://sbi.co.in', language: 'en' });
  assert.equal(safeRes.verdict, 'SAFE');
  assert.equal(safeRes.severity?.level, 'LOW');
  assert.match(safeRes.severity!.scoreCaveat.en, /not fraud probability/i);
  assert.match(safeRes.severity!.scoreCaveat.hi, /गारंटी नहीं/);

  const mediumRes = analyzeInputSync({ input: 'Visit https://bit.ly/3xYzDemo', language: 'en' });
  assert.equal(mediumRes.verdict, 'SUSPICIOUS');
  assert.equal(mediumRes.severity?.level, 'MEDIUM');
  assert.equal(mediumRes.severity?.overrideTriggered, false);

  // High-risk override on single moderate-score credential/UPI/impersonation hits
  const otpHit: RuleHit = {
    id: 'otp-credential-ask',
    name: { en: 'OTP Ask', hi: 'OTP मांग' },
    source: 'language',
    severity: 'high',
    points: 28,
    explanation: { en: 'OTP requested', hi: 'OTP मांगा गया' },
  };
  const overrideSev = computeRiskSeverity({
    verdict: 'SUSPICIOUS',
    riskScore: 28,
    scamCategoryKey: 'otp_request',
    ruleHits: [otpHit],
  });
  assert.equal(overrideSev.level, 'HIGH');
  assert.equal(overrideSev.overrideTriggered, true);
  assert.deepEqual(overrideSev.overrideRuleIds, ['otp-credential-ask']);
  assert.ok(SEVERITY_COPY.HIGH.guidance.hi.includes('1930'));
});

test('Unknown, offline fallback, unsupported script, and error states never default to LOW', () => {
  const fallbackSafe = buildLocalFallbackScanResult({
    input: 'Team meeting is at 10 AM tomorrow in Hall B.',
    language: 'en',
  });
  assert.equal(fallbackSafe.scamCategoryKey, 'unverified_offline');
  assert.equal(fallbackSafe.severity?.level, 'UNKNOWN');

  // Offline fallback with real scam indicators must still flag HIGH
  const fallbackScam = buildLocalFallbackScanResult({
    input: 'Share your 6-digit OTP immediately right now to stop debit.',
    language: 'en',
  });
  assert.equal(fallbackScam.severity?.level, 'HIGH');

  const unsupportedScriptSev = computeRiskSeverity({
    verdict: 'SAFE',
    riskScore: 0,
    scamCategoryKey: 'safe_general',
    ruleHits: [],
    mlStatus: {
      status: 'active',
      label: { en: 'Active', hi: 'सक्रिय' },
      note: { en: 'OK', hi: 'ठीक' },
      plannedEndpoint: 'POST /api/v1/analyze',
      messageModel: {
        modelName: 'msg',
        modelVersion: '1.0.0',
        status: 'unsupported_script',
        topIndicators: [],
      },
    },
  });
  assert.equal(unsupportedScriptSev.level, 'UNKNOWN');

  const errorSev = deriveErrorSeverityAssessment();
  assert.equal(errorSev.level, 'UNAVAILABLE');

  const unreadableOcrSev = deriveOcrPreScanSeverityAssessment({
    extractedText: '',
    ocrLanguagesUsed: ['eng'],
    ocrConfidence: null,
    hindiTextDetected: false,
    detectedUrls: [],
    detectedUpiIds: [],
    detectedPhonesMasked: [],
    qrPayloads: [],
    qrDecodeStatus: 'unreadable',
    containsPaymentQr: false,
    warnings: [],
    processingMs: 10,
  });
  assert.equal(unreadableOcrSev.level, 'UNAVAILABLE');
});

test('Family Alert and Report Kit propagate severity cleanly while preserving PII masking', () => {
  const dangerous = analyzeInputSync({
    input: 'SBI YONO KYC expired! Share OTP 482910 or call 9876543210 http://sbi-kyc.invalid/login',
    language: 'en',
  });
  assert.equal(dangerous.severity?.level, 'HIGH');

  const familyEn = buildFamilyAlertData(dangerous, 'en');
  assert.equal(familyEn.severity, 'HIGH');
  assert.ok(familyEn.shareMessageText.includes('HIGH SEVERITY'));

  const familyHi = buildFamilyAlertData(dangerous, 'hi');
  assert.ok(familyHi.shareMessageText.includes('गंभीरता स्तर'));

  const report = buildScamReportData({ result: dangerous, language: 'en' });
  assert.equal(report.severity, 'HIGH');
  assert.equal(report.privacyMode, 'masked');
  const summary = buildPlainTextReportSummary(report);
  assert.ok(summary.includes('HIGH SEVERITY'));
  assert.equal(summary.includes('9876543210'), false);
});

test('Canonical digest is deterministic across JS and Python, sensitive to changes, and zero-PII on-chain', async () => {
  const mockScan: ScanResult = {
    ...analyzeInputSync({
      input:
        'Urgent SBI YONO KYC expired! Share OTP 482910 or send UPI to scammer@ybl http://sbi-kyc-fake.invalid/login +919876543210',
      language: 'en',
    }),
    id: 'scan-parity-1',
    timestamp: '2026-11-28T03:00:00Z',
  };

  const draftA = 'Complaint Draft A — Victim observed fake KYC SMS targeting SBI.';
  const built1 = await buildCanonicalEvidenceReport({
    result: mockScan,
    language: 'en',
    complaintDraftText: draftA,
  });
  const built2 = await buildCanonicalEvidenceReport({
    result: mockScan,
    language: 'en',
    complaintDraftText: draftA,
  });

  assert.equal(built1.canonicalJson, built2.canonicalJson);
  assert.equal(built1.sha256Digest, built2.sha256Digest);
  assert.match(built1.sha256Digest, /^0x[a-f0-9]{64}$/);
  assert.equal(built1.anchorCalldata, encodeAnchorCalldata(built1.sha256Digest));
  assert.equal((built1.anchorCalldata.length - 2) / 2, 36);

  // Zero raw sensitive data inside canonical JSON or on-chain calldata
  for (const sensitive of ['9876543210', 'scammer@ybl', '482910', 'sbi-kyc-fake.invalid', 'Complaint Draft A']) {
    assert.equal(built1.canonicalJson.includes(sensitive), false, `Must exclude ${sensitive}`);
    assert.equal(built1.anchorCalldata.includes(sensitive), false);
  }

  // Mutation sensitivity
  const builtEditedDraft = await buildCanonicalEvidenceReport({
    result: mockScan,
    language: 'en',
    complaintDraftText: draftA + ' Updated note.',
  });
  assert.notEqual(builtEditedDraft.sha256Digest, built1.sha256Digest);

  // Byte-for-byte SHA-256 parity check with Python backend (both EN and Devanagari HI flows)
  const pyCheck = execFileSync(
    'backend/.venv/bin/python',
    [
      '-c',
      [
        'import json, sys',
        'from app.core.blockchain_evidence import compute_canonical_digest_response',
        'from app.schemas.scan import CanonicalEvidenceReport',
        'raw = json.loads(sys.argv[1])',
        'res = compute_canonical_digest_response(CanonicalEvidenceReport(**raw))',
        'print(json.dumps({"canonicalJson": res.canonicalJson, "sha256Digest": res.sha256Digest}))',
      ].join('\n'),
      JSON.stringify(built1.report),
    ],
    {
      cwd: process.cwd(),
      env: { ...process.env, PYTHONPATH: `${process.cwd()}/backend` },
      encoding: 'utf8',
    }
  );
  const parsedPy = JSON.parse(pyCheck.trim()) as { canonicalJson: string; sha256Digest: string };
  assert.equal(parsedPy.canonicalJson, built1.canonicalJson);
  assert.equal(parsedPy.sha256Digest, built1.sha256Digest);
});

test('Browser wallet anchoring enforces consent, rejects unsigned/reverted tx, and verifies all 4 states', async () => {
  const testContract = '0x1111111111111111111111111111111111111111';
  const digestA = '0x' + 'a'.repeat(64);
  const digestB = '0x' + 'b'.repeat(64);
  const txHash = '0x' + 'd'.repeat(64);
  let providerCalled = false;

  const noConsent = await anchorWithBrowserWallet({
    provider: {
      async request() {
        providerCalled = true;
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: false,
    privacyAcknowledged: false,
  });
  assert.equal(noConsent.anchored, false);
  assert.equal(noConsent.status, 'consent_required');
  assert.equal(providerCalled, false);

  // Rejected MetaMask tx (4001) never reports success or explorer URL
  const rejected = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_sendTransaction') {
          const err = new Error('User denied') as Error & { code?: number };
          err.code = 4001;
          throw err;
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
  });
  assert.equal(rejected.anchored, false);
  assert.equal(rejected.status, 'failed');
  assert.equal(rejected.explorerUrl ?? null, null);

  // Confirmed receipt status 0x1 with matching contract destination and EvidenceAnchored log succeeds
  const ok = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_accounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_sendTransaction') return txHash;
        if (method === 'eth_getTransactionReceipt') {
          return {
            status: '0x1',
            to: testContract,
            blockNumber: '0x64',
            logs: [
              {
                address: testContract,
                topics: [EVIDENCE_ANCHORED_TOPIC0, digestA],
              },
            ],
          };
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
    pollIntervalMs: 1,
    maxPollAttempts: 1,
  });
  assert.equal(ok.anchored, true);
  assert.equal(ok.txHash, txHash);
  assert.equal(ok.explorerUrl, `https://amoy.polygonscan.com/tx/${txHash}`);
  assert.equal(buildValidAmoyExplorerUrl('invalid-hash'), null);

  const encodedTrue =
    '0x' +
    '0'.repeat(63) +
    '1' +
    '0'.repeat(24) +
    '7e5f4552091a69125d5dfcb7b8c2659029395bdf' +
    '0'.repeat(63) +
    '1' +
    '0'.repeat(63) +
    'a';
  assert.equal(decodeVerifyEvidenceHex(encodedTrue).anchored, true);
  assert.equal(encodeVerifyCalldata(digestA).length, 74);

  const verifiedRes = await verifyWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_getTransactionReceipt') {
          return {
            status: '0x1',
            to: testContract,
            blockNumber: '0x64',
            logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestA] }],
          };
        }
        if (method === 'eth_call') return encodedTrue;
        return null;
      },
    },
    contractAddress: testContract,
    recomputedDigest: digestA,
    expectedDigest: digestA,
    txHash,
  });
  assert.equal(verifiedRes.status, 'VERIFIED');
  assert.equal(verifiedRes.verified, true);
  assert.equal(verifiedRes.txHash, txHash);

  // Read-only digest check WITHOUT txHash works directly via eth_call
  const readOnlyVerified = await verifyWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return encodedTrue;
        return null;
      },
    },
    contractAddress: testContract,
    recomputedDigest: digestA,
  });
  assert.equal(readOnlyVerified.status, 'VERIFIED');
  assert.equal(readOnlyVerified.verified, true);
  assert.equal(readOnlyVerified.txHash, null);
  assert.equal(readOnlyVerified.explorerUrl, null);

  const mismatchRes = await verifyWithBrowserWallet({
    provider: { request: async () => '0x' },
    contractAddress: testContract,
    recomputedDigest: digestB,
    expectedDigest: digestA,
    txHash,
  });
  assert.equal(mismatchRes.status, 'MISMATCH');

  const notAnchoredRes = await verifyWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_chainId') return '0x13882';
        return '0x' + '0'.repeat(256);
      },
    },
    contractAddress: testContract,
    recomputedDigest: digestA,
  });
  assert.equal(notAnchoredRes.status, 'NOT_ANCHORED');

  const unavailableRes = await verifyWithBrowserWallet({
    provider: {
      async request() {
        throw new Error('RPC timeout');
      },
    },
    contractAddress: testContract,
    recomputedDigest: digestA,
  });
  assert.equal(unavailableRes.status, 'VERIFICATION_UNAVAILABLE');
});

test('Chrome extension computes severity levels including UNAVAILABLE and UNKNOWN on errors/mixed signals', async () => {
  const errRes = await checkWebsiteUrl({
    tabUrl: 'https://example.org',
    fetchImpl: async () => {
      throw new Error('offline');
    },
  });
  assert.equal(errRes.ok, false);
  assert.equal(errRes.severityLevel, 'UNAVAILABLE');

  const mixedSev = resolveExtensionSeverity(
    {
      verdict: 'SAFE',
      riskScore: 0,
      ruleHits: [],
    },
    true,
    'hi'
  );
  assert.equal(mixedSev.level, 'UNKNOWN');

  // validateScanResult preserves/backfills severity for legacy server objects cleanly
  const valid = validateScanResult(
    analyzeInputSync({ input: 'https://rbi.org.in', language: 'en' })
  );
  assert.equal(valid.severity?.level, 'LOW');

  // Extension parity: fake_kyc + urgent-block-window fallback override -> HIGH
  const fakeKycFallback = resolveExtensionSeverity(
    {
      verdict: 'SUSPICIOUS',
      riskScore: 44,
      scamCategoryKey: 'fake_kyc',
      ruleHits: [{ id: 'urgent-block-window' }],
    },
    false,
    'en'
  );
  assert.equal(fakeKycFallback.level, 'HIGH');
});

test('Wallet security audit regressions: post-switch chain lock, zero-address rejection, receipt destination & Amoy explorer lock', async () => {
  const { isValidContractAddress } = await import('../src/utils/blockchainEvidence.ts');
  assert.equal(isValidContractAddress('0x0000000000000000000000000000000000000000'), false);
  assert.equal(isValidContractAddress('0x0000000000000000000000000000000000000009'), false);
  assert.equal(isValidContractAddress('0x1111111111111111111111111111111111111111'), true);

  // Explorer URL lock must reject mainnet or arbitrary hosts cleanly and normalize to amoy.polygonscan.com
  const validTx = '0x' + 'e'.repeat(64);
  assert.equal(
    buildValidAmoyExplorerUrl(validTx, 'https://polygonscan.com'),
    `https://amoy.polygonscan.com/tx/${validTx}`
  );

  const testContract = '0x1111111111111111111111111111111111111111';
  const digestA = '0x' + 'a'.repeat(64);
  let sentTx = false;

  // Fail closed if wallet pretends to switch chain but stays on Polygon Mainnet (0x89)
  const stuckMainnet = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_chainId') return '0x89';
        if (method === 'wallet_switchEthereumChain') return null;
        if (method === 'eth_sendTransaction') {
          sentTx = true;
          return validTx;
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
  });
  assert.equal(stuckMainnet.anchored, false);
  assert.equal(sentTx, false, 'Must NEVER send transaction if post-switch chainId is not 0x13882');

  // Receipt targeting wrong contract must NOT mark transaction anchored
  const wrongTarget = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_accounts') return ['0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_sendTransaction') return validTx;
        if (method === 'eth_getTransactionReceipt') {
          return {
            status: '0x1',
            to: '0x2222222222222222222222222222222222222222',
            blockNumber: '0x64',
          };
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
    pollIntervalMs: 1,
    maxPollAttempts: 1,
  });
  assert.equal(wrongTarget.anchored, false);
  assert.equal(wrongTarget.status, 'failed');
});

test('Privacy v2 HMAC commitments: Python parity, default PII masking, tamper detection, and v1 compat', async () => {
  const rawInput =
    'प्रिय ग्राहक, KYC बंद होने वाला है! OTP 482910 साझा करें या +91 9876543210 / scammer@ybl पर भेजें https://sbi-kyc-fake.invalid 🚨';
  const scanRes = analyzeInputSync({ input: rawInput, language: 'hi' });
  const draftHindi = 'सेवा में, साइबर क्राइम सेल 1930 — +91 9876543210 और OTP 482910 के विरुद्ध शिकायत।';

  // 1. Default snapshot privacy mode MUST mask phone numbers, UPI IDs, and OTPs
  const maskedSnap = buildCanonicalEvidenceSnapshotV2({
    result: scanRes,
    language: 'hi',
    complaintDraftText: draftHindi,
    ocrEvidence: {
      sourceText: rawInput,
      ocrResult: {
        extractedText: 'QR UPI scammer@ybl OTP 482910',
        ocrLanguagesUsed: ['eng', 'hin'],
        ocrConfidence: 92,
        hindiTextDetected: false,
        detectedUrls: [],
        detectedUpiIds: ['scammer@ybl'],
        detectedPhonesMasked: [],
        qrPayloads: [
          {
            format: 'QR_CODE',
            rawContent: 'upi://pay?pa=scammer@ybl&am=5000',
            extractedUrls: [],
            isPaymentUri: true,
            isSensitive: true,
          },
        ],
        qrDecodeStatus: 'decoded',
        containsPaymentQr: true,
        warnings: [],
        processingMs: 12,
      },
    },
  });
  assert.equal(maskedSnap.privacyMode, 'masked');
  assert.equal(maskedSnap.submittedText.includes('9876543210'), false);
  assert.equal(maskedSnap.submittedText.includes('482910'), false);
  assert.equal(maskedSnap.submittedText.includes('scammer@ybl'), false);
  assert.equal(maskedSnap.complaintDraft.includes('9876543210'), false);
  assert.equal(maskedSnap.ocrText.includes('482910'), false);
  assert.ok(maskedSnap.urls.includes('https://sbi-kyc-fake.invalid'));

  // 2. CSRNG secrets produce unlinkable commitments across scans
  const secretsA = generateV2Secrets();
  const secretsB = generateV2Secrets();
  assert.notEqual(secretsA.bundleNonce, ZERO_BYTES32_HEX);
  assert.notEqual(secretsA.commitmentKey, ZERO_BYTES32_HEX);
  assert.notEqual(secretsA.bundleNonce, secretsB.bundleNonce);
  assert.notEqual(secretsA.commitmentKey, secretsB.commitmentKey);

  const commitA = await buildV2EvidenceCommitment(maskedSnap, secretsA);
  const commitB = await buildV2EvidenceCommitment(maskedSnap, secretsB);
  assert.notEqual(commitA.anchorDigest, commitB.anchorDigest);
  assert.notEqual(commitA.redactedEnvelope.urlsCommitment, commitB.redactedEnvelope.urlsCommitment);
  assert.equal(commitA.schemaVersion, SCHEMA_VERSION_V2);

  // Redacted envelope must contain zero URLs, zero urlDigests, zero draft hashes, zero keys
  for (const leaked of [
    'urlDigests',
    'complaintDraftSha256',
    'sbi-kyc-fake',
    '9876543210',
    '482910',
    'scammer@ybl',
    secretsA.commitmentKey.slice(2),
  ]) {
    assert.equal(commitA.redactedCanonicalJson.includes(leaked), false);
  }

  // 3. Cross-language byte-for-byte parity with backend Python compute_v2_commitments
  const pyOut = execFileSync(
    'backend/.venv/bin/python',
    [
      '-c',
      [
        'import json, sys',
        'from app.schemas.scan import CanonicalEvidenceSnapshotV2',
        'from app.core.blockchain_evidence import compute_v2_commitments, ANCHOR_EVIDENCE_SELECTOR',
        'payload = json.loads(sys.stdin.read())',
        'snap = CanonicalEvidenceSnapshotV2(**payload["snapshot"])',
        'env, env_json, digest = compute_v2_commitments(snap, payload["secrets"]["bundleNonce"], payload["secrets"]["commitmentKey"])',
        'print(json.dumps({"envelope": env.model_dump(), "envJson": env_json, "anchorDigest": digest, "calldata": "0x" + ANCHOR_EVIDENCE_SELECTOR + digest[2:]}))',
      ].join('\n'),
    ],
    {
      cwd: process.cwd(),
      env: { ...process.env, PYTHONPATH: `${process.cwd()}/backend` },
      input: JSON.stringify({ snapshot: maskedSnap, secrets: secretsA }),
      encoding: 'utf-8',
    },
  );
  const pyParsed = JSON.parse(pyOut);
  assert.equal(commitA.anchorDigest, pyParsed.anchorDigest);
  assert.equal(commitA.redactedCanonicalJson, pyParsed.envJson);
  assert.deepEqual(commitA.redactedEnvelope, pyParsed.envelope);
  assert.equal(commitA.contractCalldata, pyParsed.calldata);

  // 4. Default redacted-proof bundle: zero raw messages/URLs/phones/UPIs/OTPs/passwords/OCR/QR/draft in JSON
  const sensitivePasswordMsg = `${rawInput} password: MyBankPass@99`;
  const sensitiveScan = analyzeInputSync({ input: sensitivePasswordMsg, language: 'hi' });
  const sensitiveSnap = buildCanonicalEvidenceSnapshotV2({
    result: sensitiveScan,
    language: 'hi',
    complaintDraftText: `${draftHindi} password: MyBankPass@99`,
    ocrEvidence: {
      sourceText: sensitivePasswordMsg,
      ocrResult: {
        extractedText: 'OCR transcript password: OcrSecret!77 OTP 482910 scammer@ybl',
        ocrLanguagesUsed: ['eng', 'hin'],
        ocrConfidence: 91,
        hindiTextDetected: false,
        detectedUrls: ['https://sbi-kyc-fake.invalid'],
        detectedUpiIds: ['scammer@ybl'],
        detectedPhonesMasked: [],
        qrPayloads: [
          {
            format: 'QR_CODE',
            rawContent: 'upi://pay?pa=scammer@ybl&am=5000',
            extractedUrls: [],
            isPaymentUri: true,
            isSensitive: true,
          },
        ],
        qrDecodeStatus: 'decoded',
        containsPaymentQr: true,
        warnings: [],
        processingMs: 12,
      },
    },
  });
  assert.equal(sensitiveSnap.submittedText.includes('MyBankPass@99'), false);
  assert.equal(sensitiveSnap.ocrText.includes('OcrSecret!77'), false);
  assert.equal(sensitiveSnap.complaintDraft.includes('MyBankPass@99'), false);

  const commitSensitive = await buildV2EvidenceCommitment(sensitiveSnap, secretsA);
  const defaultBundle = buildV2EvidenceBundle({
    snapshot: sensitiveSnap,
    commitment: commitSensitive,
    chainRecord: { txHash: '0x' + 'a'.repeat(64), blockNumber: 42 },
  });
  assert.equal(defaultBundle.exportMode, 'redacted_proof');
  assert.equal(defaultBundle.snapshot, undefined);
  assert.match(defaultBundle.privacyWarning, /inspect/i);
  assert.match(defaultBundle.privacyWarning, /verify/i);
  assert.ok(defaultBundle.privacyWarning.includes('commitmentKey'));

  const serializedDefault = JSON.stringify(defaultBundle);
  for (const forbidden of [
    '9876543210',
    '3210',
    '482910',
    'scammer@ybl',
    'MyBankPass@99',
    'OcrSecret!77',
    'sbi-kyc-fake.invalid',
    'प्रिय ग्राहक',
    'साइबर क्राइम सेल',
    'upi://pay',
  ]) {
    assert.equal(
      serializedDefault.includes(forbidden),
      false,
      `Default v2 bundle unexpectedly contained sensitive string: ${forbidden}`,
    );
  }

  // Cross-device verification of default redacted_proof bundle (envelope + metadata + candidate checks)
  const parsedDefault = parseV2EvidenceBundle(serializedDefault);
  const redactedOk = await verifyV2BundleIntegrity({
    bundle: parsedDefault,
    expectedAnchorDigest: parsedDefault.anchorDigest,
    candidateUrls: sensitiveSnap.urls,
    candidateDraftText: `${draftHindi} password: MyBankPass@99`,
  });
  assert.equal(redactedOk.matched, true);
  assert.equal(redactedOk.verificationScope, 'redacted_proof_and_metadata');
  assert.equal(redactedOk.candidateUrlsMatched, true);
  assert.equal(redactedOk.candidateDraftMatched, true);

  // Tampering redactedMetadata or candidate inputs triggers MISMATCH
  const tamperedMeta = await verifyV2BundleIntegrity({
    bundle: {
      ...parsedDefault,
      redactedMetadata: { ...parsedDefault.redactedMetadata, riskScore: 1 },
    },
    expectedAnchorDigest: parsedDefault.anchorDigest,
  });
  assert.equal(tamperedMeta.matched, false);
  assert.ok(tamperedMeta.mismatchedSections.includes('metaCommitment'));

  const tamperedCandidateDraft = await verifyV2BundleIntegrity({
    bundle: parsedDefault,
    expectedAnchorDigest: parsedDefault.anchorDigest,
    candidateDraftText: 'Tampered unrelated draft',
  });
  assert.equal(tamperedCandidateDraft.matched, false);
  assert.equal(tamperedCandidateDraft.candidateDraftMatched, false);
  assert.ok(tamperedCandidateDraft.mismatchedSections.includes('draftCommitment'));

  // 5. Explicit opt-in portable_masked_snapshot enforces mask guard and detects any snapshot field tamper
  const unmaskedSnap = buildCanonicalEvidenceSnapshotV2({
    result: sensitiveScan,
    language: 'hi',
    privacyMode: 'unmasked',
    complaintDraftText: `${draftHindi} password: MyBankPass@99`,
  });
  const commitUnmasked = await buildV2EvidenceCommitment(unmaskedSnap, secretsA);
  assert.throws(
    () =>
      buildV2EvidenceBundle({
        snapshot: unmaskedSnap,
        commitment: commitUnmasked,
        exportMode: 'portable_masked_snapshot',
      }),
    /allowUnmaskedSnapshot/,
  );

  const portableBundle = buildV2EvidenceBundle({
    snapshot: maskedSnap,
    commitment: commitA,
    exportMode: 'portable_masked_snapshot',
    chainRecord: { txHash: '0x' + 'a'.repeat(64), blockNumber: 42 },
  });
  const parsedPortable = parseV2EvidenceBundle(JSON.stringify(portableBundle));
  const okCheck = await verifyV2BundleIntegrity({
    bundle: parsedPortable,
    expectedAnchorDigest: parsedPortable.anchorDigest,
  });
  assert.equal(okCheck.matched, true);
  assert.equal(okCheck.verificationScope, 'full_snapshot');
  assert.deepEqual(okCheck.mismatchedSections, []);

  // Tamper draft in portable snapshot -> MISMATCH
  const tamperedDraft = await verifyV2BundleIntegrity({
    snapshot: {
      ...parsedPortable.snapshot!,
      complaintDraft: `${parsedPortable.snapshot!.complaintDraft} +tamper`,
    },
    secrets: parsedPortable.secrets,
    expectedAnchorDigest: parsedPortable.anchorDigest,
    expectedEnvelope: parsedPortable.redactedEnvelope,
  });
  assert.equal(tamperedDraft.matched, false);
  assert.ok(tamperedDraft.mismatchedSections.includes('draftCommitment'));
  assert.ok(tamperedDraft.mismatchedSections.includes('anchorDigest'));

  // File size cap, prototype pollution, malformed JSON, and zero-key rejection in parseV2EvidenceBundle
  const oversized = '{"pad":"' + 'x'.repeat(MAX_V2_BUNDLE_BYTES + 100) + '"}';
  assert.throws(() => parseV2EvidenceBundle(oversized), /maximum allowed size/);
  assert.throws(() => parseV2EvidenceBundle('{not-valid-json'), /not valid JSON/);
  assert.throws(
    () =>
      parseV2EvidenceBundle(
        serializedDefault.replace('"redactedMetadata":{', '"redactedMetadata":{"__proto__":{},'),
      ),
    /forbidden prototype/,
  );
  await assert.rejects(
    () =>
      buildV2EvidenceCommitment(maskedSnap, {
        bundleNonce: ZERO_BYTES32_HEX,
        commitmentKey: secretsA.commitmentKey,
      }),
    /non-zero 32-byte/,
  );

  // 6. Legacy v1 report digest continues working identically
  const v1 = await buildCanonicalEvidenceReport({
    result: scanRes,
    language: 'hi',
    complaintDraftText: draftHindi,
  });
  assert.equal(v1.report.schemaVersion, 'scam-kavach.evidence-report.v1');
  assert.match(v1.sha256Digest, /^0x[a-f0-9]{64}$/);
});

test('Remediation: wallet account switch/disconnect/receipt-log fail-closed and local history privacy', async () => {
  const testContract = '0x1111111111111111111111111111111111111111';
  const digestA = '0x' + 'a'.repeat(64);
  const digestOther = '0x' + 'c'.repeat(64);
  const validTx = '0x' + 'f'.repeat(64);
  const addr1 = '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf';
  const addr2 = '0x2b5ad5c4795c026514f8317c7a215e218dccd6cf';

  // 1. Account disconnected mid-flow -> fail closed, never send transaction or fall back to stale account
  let sentOnDisconnect = false;
  const disconnected = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return [addr1];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_accounts') return [];
        if (method === 'eth_sendTransaction') {
          sentOnDisconnect = true;
          return validTx;
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
  });
  assert.equal(disconnected.anchored, false);
  assert.equal(disconnected.status, 'failed');
  assert.equal(sentOnDisconnect, false);

  // 2. Account switched mid-flow -> fail closed and require explicit re-confirmation
  let sentOnSwitch = false;
  const switched = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return [addr1];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_accounts') return [addr2];
        if (method === 'eth_sendTransaction') {
          sentOnSwitch = true;
          return validTx;
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
  });
  assert.equal(switched.anchored, false);
  assert.equal(switched.status, 'failed');
  assert.equal(sentOnSwitch, false);

  // 3. Receipt missing matching EvidenceAnchored event log must FAIL closed
  const missingEventLog = await anchorWithBrowserWallet({
    provider: {
      async request({ method }) {
        if (method === 'eth_requestAccounts') return [addr1];
        if (method === 'eth_accounts') return [addr1];
        if (method === 'eth_chainId') return '0x13882';
        if (method === 'eth_call') return '0x' + '0'.repeat(256);
        if (method === 'eth_sendTransaction') return validTx;
        if (method === 'eth_getTransactionReceipt') {
          return {
            status: '0x1',
            to: testContract,
            blockNumber: '0x64',
            logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestOther] }],
          };
        }
        return null;
      },
    },
    contractAddress: testContract,
    digest: digestA,
    userConsent: true,
    privacyAcknowledged: true,
    pollIntervalMs: 1,
    maxPollAttempts: 1,
  });
  assert.equal(missingEventLog.anchored, false);
  assert.equal(missingEventLog.status, 'failed');

  // 4. Local history persistence preference + masking without altering active scan
  const memoryStore = new Map<string, string>();
  const mockStorage = {
    getItem: (k: string) => memoryStore.get(k) ?? null,
    setItem: (k: string, v: string) => {
      memoryStore.set(k, v);
    },
  };
  assert.equal(loadHistoryPersistencePref(mockStorage), true);
  saveHistoryPersistencePref(mockStorage, false);
  assert.equal(loadHistoryPersistencePref(mockStorage), false);

  const liveScan = analyzeInputSync({
    input:
      'URGENT SBI KYC expired! OTP 458912, password: Secret@2026, Aadhaar 1234 5678 9012, pay fraudster@okicici or call +91 9876543210 http://sbi-kyc.xyz',
    language: 'en',
  });
  // Disabled persistence leaves prior history untouched
  const disabledRes = applyRecordedScanToHistory([], liveScan, false);
  assert.equal(disabledRes.history.length, 0);

  // Enabled persistence stores masked credentials while leaving live active ScanResult intact
  const enabledRes = applyRecordedScanToHistory([], liveScan, true);
  assert.equal(enabledRes.history.length, 1);
  const stored = enabledRes.history[0];
  for (const secret of ['458912', 'Secret@2026', 'fraudster@okicici', '9876543210', '1234 5678 9012']) {
    assert.equal(stored.input.includes(secret), false);
    assert.equal(liveScan.input.includes(secret), true);
  }
  const directSanitized = sanitizeScanResultForHistoryPersistence(liveScan);
  for (const ann of directSanitized.annotations) {
    assert.equal(directSanitized.input.slice(ann.startIndex, ann.endIndex), ann.phrase);
  }
});

test('Wallet verifyWithBrowserWallet receipt validation and local history migration/production privacy polish', async () => {
  const { readFileSync, readdirSync, statSync } = await import('node:fs');
  const { join } = await import('node:path');
  const {
    HISTORY_STORAGE_KEY,
    isSharedServerHistoryDisabledError,
    migrateAndLoadHistory,
  } = await import('../src/hooks/useScanHistory.ts');
  const {
    getServerHistoryDeleteRestrictedMessage,
    resolveClearHistoryScope,
    transitionHistoryOnSharedHistoryDisabled,
  } = await import('../src/utils/historyState.ts');
  const { ApiClientError } = await import('../src/services/apiClient.ts');

  const testContract = '0x1111111111111111111111111111111111111111';
  const digestA = '0x' + 'a'.repeat(64);
  const digestOther = '0x' + 'b'.repeat(64);
  const validTx = '0x' + 'd'.repeat(64);
  const encodedTrue =
    '0x' +
    '0'.repeat(63) +
    '1' +
    '0'.repeat(24) +
    '7e5f4552091a69125d5dfcb7b8c2659029395bdf' +
    '0'.repeat(63) +
    '1' +
    '0'.repeat(63) +
    'a';

  // Even when eth_call returns anchored=true, invalid/unrelated receipts MUST NOT return VERIFIED!
  const verifyWithMockReceipt = (receiptResult: unknown, overrideTx = validTx) =>
    verifyWithBrowserWallet({
      provider: {
        async request({ method }) {
          if (method === 'eth_chainId') return '0x13882';
          if (method === 'eth_getTransactionReceipt') return receiptResult;
          if (method === 'eth_call') return encodedTrue;
          return null;
        },
      },
      contractAddress: testContract,
      recomputedDigest: digestA,
      expectedDigest: digestA,
      txHash: overrideTx,
    });

  // 1a. Missing / null receipt
  const missingRcpt = await verifyWithMockReceipt(null);
  assert.equal(missingRcpt.verified, false);
  assert.equal(missingRcpt.status, 'NOT_ANCHORED');

  // 1b. Pending receipt (missing blockNumber)
  const pendingRcpt = await verifyWithMockReceipt({ status: '0x1', to: testContract, logs: [] });
  assert.equal(pendingRcpt.verified, false);
  assert.equal(pendingRcpt.status, 'NOT_ANCHORED');

  // 1c. Reverted receipt (status 0x0)
  const revertedRcpt = await verifyWithMockReceipt({
    status: '0x0',
    blockNumber: '0x10',
    to: testContract,
    logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestA] }],
  });
  assert.equal(revertedRcpt.verified, false);
  assert.equal(revertedRcpt.status, 'NOT_ANCHORED');

  // 1d. Wrong destination contract
  const wrongToRcpt = await verifyWithMockReceipt({
    status: '0x1',
    blockNumber: '0x10',
    to: '0x2222222222222222222222222222222222222222',
    logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestA] }],
  });
  assert.equal(wrongToRcpt.verified, false);
  assert.equal(wrongToRcpt.status, 'MISMATCH');

  // 1e. Missing / null receipt.to
  const nullToRcpt = await verifyWithMockReceipt({
    status: '0x1',
    blockNumber: '0x10',
    to: null,
    logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestA] }],
  });
  assert.equal(nullToRcpt.verified, false);
  assert.equal(nullToRcpt.status, 'MISMATCH');

  // 1f. Valid tx targeting registry contract WITHOUT matching EvidenceAnchored event log
  const noEventRcpt = await verifyWithMockReceipt({
    status: '0x1',
    blockNumber: '0x10',
    to: testContract,
    logs: [],
  });
  assert.equal(noEventRcpt.verified, false);
  assert.equal(noEventRcpt.status, 'MISMATCH');

  // 1g. Receipt emitting EvidenceAnchored for a DIFFERENT digest
  const diffDigestRcpt = await verifyWithMockReceipt({
    status: '0x1',
    blockNumber: '0x10',
    to: testContract,
    logs: [{ address: testContract, topics: [EVIDENCE_ANCHORED_TOPIC0, digestOther] }],
  });
  assert.equal(diffDigestRcpt.verified, false);
  assert.equal(diffDigestRcpt.status, 'MISMATCH');
  assert.equal(diffDigestRcpt.expectedDigest, digestOther);

  // 1h. Log emitted by wrong address
  const wrongLogAddrRcpt = await verifyWithMockReceipt({
    status: '0x1',
    blockNumber: '0x10',
    to: testContract,
    logs: [{ address: '0x3333333333333333333333333333333333333333', topics: [EVIDENCE_ANCHORED_TOPIC0, digestA] }],
  });
  assert.equal(wrongLogAddrRcpt.verified, false);
  assert.equal(wrongLogAddrRcpt.status, 'MISMATCH');

  // 1i. Malformed txHash fails closed cleanly
  const malformedTxRes = await verifyWithMockReceipt(null, '0xnot-valid-hash');
  assert.equal(malformedTxRes.verified, false);
  assert.equal(malformedTxRes.status, 'MISMATCH');

  // 2. Existing scam_kavach_scan_history_v1 records MUST be sanitized on load & re-persisted cleanly
  const sensitiveOldScan = analyzeInputSync({
    input:
      'SBI KYC blocked! Share OTP 458912, password: Secret@2026, Aadhaar 1234 5678 9012, pay fraudster@okicici or call +91 9876543210 http://sbi-kyc.xyz',
    language: 'en',
  });
  const oldStored = {
    ...sensitiveOldScan,
    id: 'legacy-current-v1-id',
    timestamp: '2026-11-01T10:15:00.000Z',
    analysisSource: 'local_fallback' as const,
    isDemoRecord: false,
  };
  const mem = new Map<string, string>([[HISTORY_STORAGE_KEY, JSON.stringify([oldStored])]]);
  const storageMock = {
    getItem: (k: string) => mem.get(k) ?? null,
    setItem: (k: string, v: string) => {
      mem.set(k, v);
    },
    removeItem: (k: string) => {
      mem.delete(k);
    },
  };
  const loaded = migrateAndLoadHistory(storageMock);
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].id, 'legacy-current-v1-id');
  assert.equal(loaded[0].timestamp, '2026-11-01T10:15:00.000Z');
  assert.equal(loaded[0].verdict, oldStored.verdict);
  for (const rawSecret of ['458912', 'Secret@2026', 'fraudster@okicici', '9876543210', '1234 5678 9012']) {
    assert.equal(loaded[0].input.includes(rawSecret), false);
    assert.equal((mem.get(HISTORY_STORAGE_KEY) ?? '').includes(rawSecret), false);
    // Active in-memory scan object remains untouched!
    assert.equal(sensitiveOldScan.input.includes(rawSecret), true);
  }
  for (const ann of loaded[0].annotations) {
    assert.equal(loaded[0].input.slice(ann.startIndex, ann.endIndex), ann.phrase);
  }

  // Empty cleared storage stays cleared
  mem.set(HISTORY_STORAGE_KEY, '[]');
  assert.deepEqual(migrateAndLoadHistory(storageMock), []);

  // 3 & 4. Production shared-history privacy state & Clear Browser History UX guarantees
  assert.equal(isSharedServerHistoryDisabledError(new ApiClientError('http', 'disabled', 403)), true);
  assert.equal(isSharedServerHistoryDisabledError(new ApiClientError('http', 'down', 503)), false);

  const prodTransition = transitionHistoryOnSharedHistoryDisabled([oldStored]);
  assert.equal(prodTransition.historySource, 'local_only_privacy');
  assert.equal(prodTransition.historyError, null);
  assert.equal(prodTransition.history[0].input.includes('Secret@2026'), false);

  const secondSensitiveScan = analyzeInputSync({
    input: 'URGENT HDFC KYC verify OTP 778899 or pay second@ybl http://hdfc-kyc.xyz',
    language: 'en',
  });
  const optOutProdRecorded = applyRecordedScanToHistory(
    prodTransition.history,
    { ...secondSensitiveScan, id: 'online-prod-optout', analysisSource: 'backend' },
    false,
    true,
  );
  assert.equal(optOutProdRecorded.historySource, 'local_only_privacy');
  assert.equal(optOutProdRecorded.history.length, 1);

  const onlineProdRecorded = applyRecordedScanToHistory(
    prodTransition.history,
    { ...secondSensitiveScan, id: 'online-prod-1', analysisSource: 'backend' },
    true,
    true,
  );
  assert.equal(onlineProdRecorded.historySource, 'local_only_privacy');
  assert.equal(onlineProdRecorded.history.length, 2);
  assert.equal(onlineProdRecorded.history[0].input.includes('778899'), false);
  assert.equal(onlineProdRecorded.history[0].input.includes('second@ybl'), false);

  assert.equal(resolveClearHistoryScope('local_only_privacy'), 'local_only');
  assert.equal(resolveClearHistoryScope('local_fallback'), 'local_only');
  assert.equal(resolveClearHistoryScope('backend'), 'server_dev');
  assert.ok(getServerHistoryDeleteRestrictedMessage('en').includes('local browser storage'));
  assert.ok(getServerHistoryDeleteRestrictedMessage('hi').length > 20);

  // Confirm ZERO admin tokens or X-Admin-Token header strings exist anywhere in src/
  const walkFiles = (dir: string): string[] =>
    readdirSync(dir).flatMap((entry) => {
      const full = join(dir, entry);
      return statSync(full).isDirectory() ? walkFiles(full) : [full];
    });
  for (const filePath of walkFiles(join(process.cwd(), 'src'))) {
    const content = readFileSync(filePath, 'utf-8');
    assert.equal(content.includes('X-Admin-Token'), false, `Admin header found in ${filePath}`);
    assert.equal(content.includes('ADMIN_HISTORY_TOKEN'), false, `Admin token env found in ${filePath}`);
  }
});
