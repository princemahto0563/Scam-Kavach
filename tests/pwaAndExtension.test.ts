import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_API_BASE_URL,
  buildReportDeepLink,
  checkWebsiteUrl,
  isInsecureNonLocalHttp,
  normalizeEndpointUrl,
  validateInspectableTabUrl,
} from '../browser-extension/src/api.js';

const ROOT = process.cwd();
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function readPngDimensions(filePath: string): { width: number; height: number } {
  const buf = fs.readFileSync(filePath);
  assert.equal(buf.subarray(0, 8).equals(PNG_MAGIC), true, `${filePath} must be a valid PNG`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

test('PWA web app manifest has SCAM KAVACH identity and valid icons', () => {
  const manifestPath = path.join(ROOT, 'public/manifest.webmanifest');
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const manifest = JSON.parse(raw) as {
    name: string;
    short_name: string;
    display: string;
    start_url: string;
    scope: string;
    background_color: string;
    theme_color: string;
    icons: Array<{ src: string; sizes: string; type: string; purpose?: string }>;
  };

  assert.equal(manifest.name, 'SCAM KAVACH');
  assert.equal(manifest.short_name, 'SCAM KAVACH');
  assert.equal(manifest.display, 'standalone');
  assert.equal(manifest.start_url, '/');
  assert.equal(manifest.scope, '/');
  assert.equal(manifest.background_color, '#FAF7F2');
  assert.equal(manifest.theme_color, '#14213D');
  assert.ok(manifest.icons.length >= 2);

  const has192 = manifest.icons.some((i) => i.sizes === '192x192');
  const has512 = manifest.icons.some((i) => i.sizes === '512x512');
  assert.equal(has192, true);
  assert.equal(has512, true);

  for (const icon of manifest.icons) {
    const cleanRel = icon.src.replace(/^\//, '');
    const fullPath = path.join(ROOT, 'public', cleanRel);
    assert.equal(fs.existsSync(fullPath), true, `Missing icon asset ${fullPath}`);
    const dims = readPngDimensions(fullPath);
    const [wStr, hStr] = icon.sizes.split('x');
    assert.equal(dims.width, Number(wStr));
    assert.equal(dims.height, Number(hStr));
  }

  const appleDims = readPngDimensions(path.join(ROOT, 'public/icons/apple-touch-icon-180.png'));
  assert.equal(appleDims.width, 180);
  assert.equal(appleDims.height, 180);
});

test('index.html references manifest, theme-color, and apple-touch-icon', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.ok(html.includes('<link rel="manifest" href="/manifest.webmanifest"'));
  assert.ok(html.includes('<meta name="theme-color" content="#14213D"'));
  assert.ok(html.includes('<link rel="apple-touch-icon" href="/icons/apple-touch-icon-180.png"'));
});

test('Service worker restricts caching strictly to app shell and static assets', () => {
  const sw = fs.readFileSync(path.join(ROOT, 'public/sw.js'), 'utf8');
  assert.ok(sw.includes("url.pathname.startsWith('/api/')"));
  assert.ok(sw.includes("request.method !== 'GET'"));
  assert.ok(sw.includes('url.origin !== self.location.origin'));
  assert.ok(sw.includes("url.searchParams.has('inspect')"));
});

test('Chrome extension manifest enforces Manifest V3 least-privilege permissions', () => {
  const manifestPath = path.join(ROOT, 'browser-extension/manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
    manifest_version: number;
    name: string;
    short_name: string;
    permissions: string[];
    host_permissions?: string[];
    content_scripts?: unknown[];
    icons: Record<string, string>;
  };

  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.name.includes('SCAM KAVACH'));
  assert.equal(manifest.short_name, 'SCAM KAVACH');

  const allowedPerms = new Set(['activeTab', 'storage']);
  assert.ok(manifest.permissions.includes('activeTab'));
  for (const perm of manifest.permissions) {
    assert.equal(allowedPerms.has(perm), true, `Unexpected permission: ${perm}`);
  }
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);

  for (const [sizeKey, relPath] of Object.entries(manifest.icons)) {
    const dims = readPngDimensions(path.join(ROOT, 'browser-extension', relPath));
    assert.equal(dims.width, Number(sizeKey));
    assert.equal(dims.height, Number(sizeKey));
  }
});

test('Extension API validates inspectable URLs and builds safe report deep-links', () => {
  assert.equal(validateInspectableTabUrl('chrome://extensions').ok, false);
  assert.equal(validateInspectableTabUrl('about:blank').ok, false);
  assert.equal(validateInspectableTabUrl('').ok, false);
  assert.equal(validateInspectableTabUrl(`https://example.com/${'a'.repeat(2005)}`).ok, false);
  assert.equal(validateInspectableTabUrl('https://sbi.co.in/personal-banking').ok, true);

  assert.equal(
    normalizeEndpointUrl('https://api.scamkavach.example.com/', ''),
    'https://api.scamkavach.example.com'
  );
  assert.equal(normalizeEndpointUrl('javascript:alert(1)', 'fallback'), 'fallback');
  assert.equal(isInsecureNonLocalHttp('http://api.example.com'), true);
  assert.equal(isInsecureNonLocalHttp(DEFAULT_API_BASE_URL), false);
  assert.equal(isInsecureNonLocalHttp('https://api.example.com'), false);

  assert.equal(
    buildReportDeepLink('https://scamkavach.example.com/', 'https://phish.test/kyc?id=1', 'hi'),
    'https://scamkavach.example.com/?inspect=https%3A%2F%2Fphish.test%2Fkyc%3Fid%3D1&lang=hi#analyze'
  );
});

test('Extension checkWebsiteUrl calls /api/v1/analyze with saveToHistory=false and fails closed when unavailable', async () => {
  let capturedBody: Record<string, unknown> | null = null;
  let capturedUrl = '';

  const dangerousMockFetch = async (input: string | URL | Request, init?: RequestInit) => {
    capturedUrl = String(input);
    capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
    return new Response(
      JSON.stringify({
        verdict: 'DANGEROUS',
        riskScore: 88,
        scamCategoryKey: 'kyc_phishing',
        scamCategory: { en: 'Bank KYC Phishing', hi: 'बैंक KYC फ़िशिंग' },
        summary: {
          en: 'Suspicious domain impersonating SBI KYC portal.',
          hi: 'SBI KYC पोर्टल की नकल करने वाला संदिग्ध डोमेन।',
        },
        ruleHits: [{ id: 'R1' }, { id: 'R2' }],
        recommendedActions: [{ en: 'Do not enter OTP or UPI PIN.', hi: 'OTP या UPI PIN न डालें।' }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const okRes = await checkWebsiteUrl({
    tabUrl: 'http://sbi-kyc-verify-now.top/login',
    apiBaseUrl: 'https://api.scamkavach.example.com/',
    language: 'en',
    fetchImpl: dangerousMockFetch as typeof fetch,
  });

  assert.equal(capturedUrl, 'https://api.scamkavach.example.com/api/v1/analyze');
  assert.deepEqual(capturedBody, {
    input: 'http://sbi-kyc-verify-now.top/login',
    language: 'en',
    saveToHistory: false,
  });
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.verdict, 'DANGEROUS');
    assert.equal(okRes.riskScore, 88);
    assert.equal(okRes.ruleCount, 2);
  }

  // Backend offline / network rejection MUST fail closed and never return SAFE
  const offlineRes = await checkWebsiteUrl({
    tabUrl: 'https://unknown-site.example/',
    apiBaseUrl: 'https://api.scamkavach.example.com',
    language: 'en',
    fetchImpl: (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch,
  });

  assert.equal(offlineRes.ok, false);
  if (!offlineRes.ok) {
    assert.equal(offlineRes.title, 'Unable to check right now');
    assert.equal('verdict' in offlineRes, false);
  }

  // Non-200 HTTP errors (502 / 503 SQLite unavailable) and timeouts MUST fail closed
  const serverErrRes = await checkWebsiteUrl({
    tabUrl: 'https://unknown-site.example/',
    apiBaseUrl: 'https://api.scamkavach.example.com',
    language: 'hi',
    fetchImpl: (async () => new Response('Bad Gateway', { status: 502 })) as typeof fetch,
  });
  assert.equal(serverErrRes.ok, false);
  if (!serverErrRes.ok) {
    assert.equal(serverErrRes.title, 'अभी जाँच नहीं हो सकी');
    assert.equal('verdict' in serverErrRes, false);
  }

  const db503Res = await checkWebsiteUrl({
    tabUrl: 'https://sbi.co.in/',
    apiBaseUrl: 'https://api.scamkavach.example.com',
    language: 'en',
    fetchImpl: (async () =>
      new Response(JSON.stringify({ detail: 'Database unavailable' }), { status: 503 })) as typeof fetch,
  });
  assert.equal(db503Res.ok, false);
  if (!db503Res.ok) {
    assert.equal('verdict' in db503Res, false);
  }
});

test('Production config and UI prevent localhost leakage and misleading offline SAFE stamps', () => {
  const apiClientSrc = fs.readFileSync(path.join(ROOT, 'src/services/apiClient.ts'), 'utf8');
  assert.ok(apiClientSrc.includes("IS_VITE_PROD ? '' : 'http://127.0.0.1:8000'"));
  assert.equal(fs.existsSync(path.join(ROOT, '.env')), false, 'Root .env must not bake dev URLs into vite build');
  assert.equal(fs.existsSync(path.join(ROOT, 'backend/Dockerfile')), true);
  assert.equal(fs.existsSync(path.join(ROOT, 'backend/entrypoint.sh')), true);
  assert.equal(fs.existsSync(path.join(ROOT, 'firebase.json')), true);
  assert.equal(fs.existsSync(path.join(ROOT, 'render.yaml')), true);

  const renderYaml = fs.readFileSync(path.join(ROOT, 'render.yaml'), 'utf8');
  assert.ok(renderYaml.includes('dockerfilePath: ./backend/Dockerfile'));
  assert.ok(renderYaml.includes('healthCheckPath: /api/v1/health'));
  assert.ok(renderYaml.includes('plan: free'));
  assert.equal(/^\s*disk\s*:/m.test(renderYaml), false, 'Free Render blueprint must not declare disk:');
  assert.equal(renderYaml.includes('mountPath:'), false, 'Free Render blueprint must not declare mountPath');
  assert.equal(/\bplan\s*:\s*starter\b/i.test(renderYaml), false, 'Paid starter plan must not be configured');

  const stampSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/verdict/RubberStampVerdict.tsx'),
    'utf8'
  );
  assert.ok(stampSrc.includes('isUnverifiedOfflineSafe'));
  assert.ok(stampSrc.includes("result.analysisSource === 'local_fallback' && result.verdict === 'SAFE'"));

  const homeSrc = fs.readFileSync(path.join(ROOT, 'src/pages/HomePage.tsx'), 'utf8');
  assert.ok(homeSrc.includes("window.addEventListener('online'"));
  assert.ok(homeSrc.includes("window.addEventListener('offline'"));

  const familySecSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/share/FamilyAlertSection.tsx'),
    'utf8'
  );
  assert.ok(familySecSrc.includes('writeText(scrubbedReviewText)'));
  assert.ok(familySecSrc.includes('buildWhatsAppShareUrl(scrubbedReviewText)'));
});

test('Extension and Verdict Stamp surface MIXED EVIDENCE and avoid misleading SAFE on disagreement', async () => {
  const stampSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/verdict/RubberStampVerdict.tsx'),
    'utf8'
  );
  assert.ok(stampSrc.includes('isMixedEvidenceSafe'));
  assert.ok(stampSrc.includes('translations.verdict.mixedEvidenceStamp'));

  const mixedFetch = async () =>
    new Response(
      JSON.stringify({
        verdict: 'SAFE',
        riskScore: 0,
        scamCategoryKey: 'safe_general',
        scamCategory: { en: 'No Strong Risk Indicators', hi: 'कोई बड़ा जोखिम संकेत नहीं' },
        summary: { en: 'No rule hits.', hi: 'कोई नियम नहीं।' },
        ruleHits: [],
        recommendedActions: [],
        evidenceAssessment: {
          status: 'mixed_evidence',
          requiresFurtherVerification: true,
          ruleSignal: 'SAFE',
          mlSignal: 'SUSPICIOUS',
          mlConfidenceLevel: 'medium',
          headline: {
            en: 'MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED',
            hi: 'मिश्रित संकेत — आगे की पुष्टि आवश्यक है',
          },
          explanation: {
            en: 'Rules found SAFE while ML flagged SUSPICIOUS.',
            hi: 'नियम SAFE और ML SUSPICIOUS दिखा रहा है।',
          },
          disagreeingSignals: [],
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );

  const mixedRes = await checkWebsiteUrl({
    tabUrl: 'https://ambiguous-site.example/',
    apiBaseUrl: 'https://api.scamkavach.example.com',
    language: 'en',
    fetchImpl: mixedFetch as typeof fetch,
  });
  assert.equal(mixedRes.ok, true);
  if (mixedRes.ok) {
    assert.equal(mixedRes.isMixedEvidence, true);
    assert.ok(mixedRes.mixedEvidenceNote.includes('MIXED EVIDENCE'));
  }
});
