import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { INDIAN_BENCHMARK_REPORT } from '../src/data/indianBenchmarkReport.ts';
import { pickText, translations } from '../src/data/translations.ts';

const ROOT = process.cwd();

test('Indian evaluation benchmark report JSON and TS wrapper stay mathematically consistent', () => {
  const rawJson = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'src/data/indianBenchmarkReport.json'), 'utf8')
  );
  assert.deepEqual(INDIAN_BENCHMARK_REPORT, rawJson);

  const m = INDIAN_BENCHMARK_REPORT.metrics;
  const cm = m.confusionMatrix;
  assert.equal(INDIAN_BENCHMARK_REPORT.provenance, 'synthetic/manual-authored');
  assert.equal(m.totalCases, 50);
  assert.equal(m.scamTotal, 30);
  assert.equal(m.genuineTotal, 20);
  assert.equal(cm.tp + cm.tn + cm.fp + cm.fn, m.decidedCases);
  assert.equal(m.decidedCases + m.unknownUnavailableCount, m.totalCases);
  assert.equal(m.unknownFromScamCount + m.unknownFromGenuineCount, m.unknownUnavailableCount);
  assert.equal(m.falsePositiveCount, cm.fp);
  assert.equal(m.falseNegativeCount, cm.fn);

  const expectedPrecision = cm.tp + cm.fp > 0 ? Number((cm.tp / (cm.tp + cm.fp)).toFixed(4)) : 0;
  const expectedRecall = cm.tp + cm.fn > 0 ? Number((cm.tp / (cm.tp + cm.fn)).toFixed(4)) : 0;
  const expectedAcc =
    m.decidedCases > 0 ? Number(((cm.tp + cm.tn) / m.decidedCases).toFixed(4)) : 0;
  assert.equal(m.precision, expectedPrecision);
  assert.equal(m.recall, expectedRecall);
  assert.equal(m.accuracy, expectedAcc);

  assert.equal(INDIAN_BENCHMARK_REPORT.categories.length, 10);
  assert.equal(INDIAN_BENCHMARK_REPORT.caseResults.length, 50);
});

test('How Reliable Is This? navigation, bilingual EN/HI UI, held-out model stats, and limitations are present', () => {
  assert.equal(pickText(translations.nav.reliability, 'en'), 'How Reliable Is This?');
  assert.ok(pickText(translations.nav.reliability, 'hi').length > 4);
  assert.equal(pickText(translations.reliability.title, 'en'), 'How Reliable Is Scam Kavach?');
  assert.equal(pickText(translations.reliability.practiceTitle, 'en'), 'What this means in practice');
  assert.equal(translations.reliability.limitations.length, 6);

  const urlEval = INDIAN_BENCHMARK_REPORT.existingModelEvaluation.urlModel;
  const msgEval = INDIAN_BENCHMARK_REPORT.existingModelEvaluation.messageModel;
  assert.equal(urlEval.accuracy, 0.9041);
  assert.equal(urlEval.precision, 0.9481);
  assert.equal(urlEval.recall, 0.8161);
  assert.equal(urlEval.f1Score, 0.8771);
  assert.equal(msgEval.accuracy, 0.9797);
  assert.equal(msgEval.precision, 0.9074);
  assert.equal(msgEval.recall, 0.9423);
  assert.equal(msgEval.f1Score, 0.9245);

  const sidebarSrc = fs.readFileSync(path.join(ROOT, 'src/components/layout/SectionSidebar.tsx'), 'utf8');
  const headerSrc = fs.readFileSync(path.join(ROOT, 'src/components/layout/HeaderBar.tsx'), 'utf8');
  const homeSrc = fs.readFileSync(path.join(ROOT, 'src/pages/HomePage.tsx'), 'utf8');
  const pageSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/reliability/ReliabilitySection.tsx'),
    'utf8'
  );
  const scanTypesSrc = fs.readFileSync(path.join(ROOT, 'src/types/scan.ts'), 'utf8');

  assert.ok(scanTypesSrc.includes("'reliability'"));
  assert.ok(sidebarSrc.includes("id: 'reliability'"));
  assert.ok(headerSrc.includes('reliability:'));
  assert.ok(headerSrc.includes('href="#reliability"'));
  assert.ok(homeSrc.includes("activeSection === 'reliability'"));
  assert.ok(pageSrc.includes('INDIAN_BENCHMARK_REPORT'));
  assert.ok(pageSrc.includes('copy.modelSectionBadge'));
  assert.ok(pageSrc.includes('copy.limitations'));
  assert.ok(pageSrc.includes('copy.privacyBullets'));
  assert.ok(pageSrc.includes('Direct scam catch rate:'));
  assert.ok(pageSrc.includes('प्रत्यक्ष स्कैम पकड़ दर:'));
  assert.ok(pageSrc.includes('Swipe table to view more'));
  assert.ok(pageSrc.includes('पूरी तालिका देखने के लिए स्वाइप करें'));
});
