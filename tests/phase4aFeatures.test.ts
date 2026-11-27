import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getQuizSummaryText,
  scoreQuizAnswers,
  spotTheScamScenarios,
} from '../src/data/quizScenarios.ts';
import {
  buildFamilyAlertData,
  buildWhatsAppShareUrl,
  stripSensitiveEntitiesFromAlertText,
} from '../src/utils/familyAlert.ts';
import { analyzeInputSync } from '../src/services/analyzerService.ts';

test('Spot the Scam Mini-Quiz provides 3 bilingual synthetic scenarios with complete explanations', () => {
  assert.equal(spotTheScamScenarios.length, 3);

  const ids = spotTheScamScenarios.map((s) => s.id);
  assert.deepEqual(ids, ['quiz-india-post', 'quiz-apk-trap', 'quiz-electricity-sms']);

  for (const scenario of spotTheScamScenarios) {
    assert.ok(scenario.categoryTitle.en && scenario.categoryTitle.hi);
    assert.ok(scenario.sampleMessage.en && scenario.sampleMessage.hi);
    // Ensure no real live malicious HTTP/HTTPS URLs are present
    assert.equal(/https?:\/\//i.test(scenario.sampleMessage.en), false);
    assert.equal(/https?:\/\//i.test(scenario.sampleMessage.hi), false);

    const correctOptions = scenario.options.filter((o) => o.isCorrect);
    assert.equal(correctOptions.length, 1, `Scenario ${scenario.id} must have 1 correct option`);
    assert.ok(scenario.options.length >= 3);

    for (const opt of scenario.options) {
      assert.ok(opt.label.en.trim().length > 0 && opt.label.hi.trim().length > 0);
      assert.ok(opt.explanation.en.trim().length > 0 && opt.explanation.hi.trim().length > 0);
    }
  }

  // Verify scoring helper & summary messages
  const perfectAnswers: Record<string, string> = {};
  for (const s of spotTheScamScenarios) {
    perfectAnswers[s.id] = s.options.find((o) => o.isCorrect)!.id;
  }
  const perfectScore = scoreQuizAnswers(perfectAnswers);
  assert.equal(perfectScore.correctCount, 3);
  assert.equal(perfectScore.totalCount, 3);
  assert.match(getQuizSummaryText(3, 3, 'en'), /all 3 scam signals/i);
  assert.match(getQuizSummaryText(3, 3, 'hi'), /सभी 3/);

  const zeroScore = scoreQuizAnswers({});
  assert.equal(zeroScore.correctCount, 0);
  assert.match(getQuizSummaryText(0, 3, 'en'), /0\/3/);
});

test('Family Alert generates EN/HI warnings, labels heuristic score, and excludes PII/raw content', () => {
  const sensitiveMessage =
    'Dear SBI Customer, call +91-9876543210 or pay to scammer@okicici at http://sbi-kyc-steal.xyz/login and share Aadhaar 1234 5678 9012';
  const scanResult = analyzeInputSync(
    { input: sensitiveMessage, language: 'en', sampleId: 'sbi-kyc' },
    false
  );

  const enAlert = buildFamilyAlertData(scanResult, 'en');
  assert.equal(enAlert.headerBrand, 'SCAM KAVACH');
  assert.equal(enAlert.tagline, 'Pehle Jaanch. Phir Vishwas.');
  assert.match(enAlert.warningParagraph, /WARNING:/);
  assert.match(enAlert.heuristicScoreLine, /Heuristic Risk Score:/);
  assert.match(enAlert.heuristicScoreLine, /not % probability/i);
  assert.match(enAlert.shareMessageText, /1930/);

  // Must NEVER include user phone numbers, UPI IDs, Aadhaar digits, raw links, or full message text
  assert.equal(enAlert.shareMessageText.includes('9876543210'), false);
  assert.equal(enAlert.shareMessageText.includes('scammer@okicici'), false);
  assert.equal(enAlert.shareMessageText.includes('1234 5678 9012'), false);
  assert.equal(enAlert.shareMessageText.includes('sbi-kyc-steal.xyz'), false);

  const hiAlert = buildFamilyAlertData(scanResult, 'hi');
  assert.match(hiAlert.warningParagraph, /चेतावनी:/);
  assert.match(hiAlert.heuristicScoreLine, /नियम-आधारित अनुमानित स्कोर/);
  assert.equal(hiAlert.shareMessageText.includes('9876543210'), false);
  assert.equal(hiAlert.shareMessageText.includes('sbi-kyc-steal.xyz'), false);

  // Verify WhatsApp URL format & URI encoding
  const waUrl = buildWhatsAppShareUrl(enAlert.shareMessageText);
  assert.ok(waUrl.startsWith('https://api.whatsapp.com/send?text='));
  assert.equal(waUrl.includes('9876543210'), false);

  // Verify SAFE scan handles reminder cleanly
  const safeResult = analyzeInputSync({ input: 'https://sbi.co.in', language: 'en' }, false);
  const safeAlert = buildFamilyAlertData(safeResult, 'en');
  assert.equal(safeAlert.verdict, 'SAFE');
  assert.match(safeAlert.warningParagraph, /REMINDER:/);

  // Verify direct PII scrubber masks phones, UPI IDs, URLs, and labeled OTP/PIN codes while keeping 1930 helpline
  const scrubbed = stripSensitiveEntitiesFromAlertText(
    'Call +91 9811122233, OTP is 482910, 654321 is your OTP, UPI PIN: 1234, pay fraud@ybl or visit https://evil.xyz/pay helpline 1930'
  );
  assert.equal(scrubbed.includes('9811122233'), false);
  assert.equal(scrubbed.includes('482910'), false);
  assert.equal(scrubbed.includes('654321'), false);
  assert.equal(scrubbed.includes('1234'), false);
  assert.equal(scrubbed.includes('fraud@ybl'), false);
  assert.equal(scrubbed.includes('evil.xyz'), false);
  assert.ok(scrubbed.includes('1930'), '4-digit helpline 1930 should stay intact');
});
