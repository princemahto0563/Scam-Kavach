import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { analyzeInputSync } from "../src/services/analyzerService.ts";
import {
  buildComplaintDraft,
  buildPdfFromJpegPages,
  buildPlainTextReportSummary,
  buildScamReportData,
  formatScanTimestampWithTimezone,
  maskPhoneValue,
  maskSensitiveEvidenceText,
  maskUpiValue,
  wrapCanvasLines,
} from "../src/utils/reportKit.ts";
import {
  EMERGENCY_QUESTIONS,
  buildEmergencyActionPlan,
} from "../src/utils/emergencyMode.ts";
import type {
  DomainIntelResponse,
  OcrScanResponse,
  ScanResult,
} from "../src/types/scan.ts";

const ROOT = process.cwd();

function makeScan(input: string, id = "scan-test-1"): ScanResult {
  const result = analyzeInputSync({ input, language: "en" }, false);
  return {
    ...result,
    id,
    timestamp: "2026-11-27T12:34:56.000Z",
    analysisSource: "backend",
    isDemoRecord: false,
  };
}

test("Report Kit generates complete URL-only report without inventing message or domain age", () => {
  const result = makeScan("http://sbi-kyc-update-alert.xyz/verify");
  const report = buildScamReportData({
    result,
    language: "en",
  });

  assert.equal(report.headerBrand, "SCAM KAVACH");
  assert.ok(report.scanTimestampFormatted.includes("2026"));
  assert.equal(report.scanTimestampFormatted.includes("T12:34:56.000Z"), false);
  assert.equal(report.submittedMessage, null);
  assert.deepEqual(report.extractedUrls, [
    "http://sbi-kyc-update-alert.xyz/verify",
  ]);
  assert.equal(report.ocrUsed, false);
  assert.equal(report.ocrTranscript, null);
  assert.equal(report.qrPayloads.length, 0);
  assert.equal(report.domainFindings.length, 1);
  assert.equal(report.domainFindings[0]?.ageDays, null);
  assert.equal(report.domainFindings[0]?.registrar, null);
  assert.ok(
    report.domainFindings[0]?.statusNote.toLowerCase().includes("unavailable"),
  );
  assert.equal(report.reportingGuidance.portalUrl, "https://cybercrime.gov.in");
  assert.equal(report.reportingGuidance.helpline, "1930");
  assert.ok(
    report.reportingGuidance.notSubmittedNotice
      .toLowerCase()
      .includes("not submitted"),
  );
  assert.ok(
    report.assessmentDisclaimer.toLowerCase().includes("not standalone proof"),
  );
  assert.ok(
    report.complaintDraft.includes("[Not provided — URL-only inspection]"),
  );
  assert.ok(report.complaintDraft.includes("[Not provided — enter manually]"));
});

test("Report Kit masks phone numbers, UPI IDs, OTP/PINs, and passwords by default and gates unmasked export behind confirmation", () => {
  const message =
    "URGENT SBI KYC expired! Pay INR 1 to fraudster@okicici or call 9876543210. Your OTP is 458912, password: Secret@2026 and Aadhaar 1234 5678 9012 via http://bit.ly/sbi-kyc";
  const result = makeScan(message);

  // Unit helpers
  assert.equal(maskPhoneValue("9876543210"), "******3210");
  assert.equal(maskUpiValue("fraudster@okicici"), "fr****@okicici");
  const maskedSnippet = maskSensitiveEvidenceText(message);
  assert.equal(maskedSnippet.includes("9876543210"), false);
  assert.equal(maskedSnippet.includes("fraudster@okicici"), false);
  assert.equal(maskedSnippet.includes("458912"), false);
  assert.equal(maskedSnippet.includes("Secret@2026"), false);
  assert.equal(maskedSnippet.includes("1234 5678 9012"), false);
  assert.ok(maskedSnippet.includes("******3210"));
  assert.ok(maskedSnippet.includes("fr****@okicici"));

  // Default report is masked
  const defaultReport = buildScamReportData({ result, language: "en" });
  assert.equal(defaultReport.privacyMode, "masked");
  assert.ok(defaultReport.extractedPhones.includes("******3210"));
  assert.ok(defaultReport.extractedUpiIds.includes("fr****@okicici"));
  assert.equal(defaultReport.submittedMessage?.includes("9876543210"), false);
  assert.equal(defaultReport.complaintDraft.includes("9876543210"), false);
  assert.equal(
    defaultReport.complaintDraft.includes("fraudster@okicici"),
    false,
  );

  // includeUnmasked=true WITHOUT unmaskedConfirmed=true MUST stay masked!
  const unconfirmedReport = buildScamReportData({
    result,
    language: "en",
    includeUnmasked: true,
    unmaskedConfirmed: false,
  });
  assert.equal(unconfirmedReport.privacyMode, "masked");
  assert.equal(
    unconfirmedReport.submittedMessage?.includes("9876543210"),
    false,
  );
  assert.equal(
    unconfirmedReport.extractedUpiIds.includes("fraudster@okicici"),
    false,
  );

  // Both includeUnmasked=true AND unmaskedConfirmed=true reveal raw evidence
  const confirmedReport = buildScamReportData({
    result,
    language: "en",
    includeUnmasked: true,
    unmaskedConfirmed: true,
  });
  assert.equal(confirmedReport.privacyMode, "unmasked_confirmed");
  assert.ok(confirmedReport.extractedPhones.includes("9876543210"));
  assert.ok(confirmedReport.extractedUpiIds.includes("fraudster@okicici"));
  assert.ok(confirmedReport.submittedMessage?.includes("9876543210"));
  assert.ok(confirmedReport.complaintDraft.includes("9876543210"));
});

test("Report Kit includes OCR transcript and QR payload only when OCR context matches active scan", () => {
  const ocrText =
    "Scan QR to receive cashback ₹5000 via upi://pay?pa=scam@ybl&am=5000 or visit https://xn--sb-lka.com";
  const result = makeScan(ocrText);

  const ocrResult: OcrScanResponse = {
    extractedText: ocrText,
    ocrLanguagesUsed: ["eng"],
    ocrConfidence: 88,
    hindiTextDetected: false,
    detectedUrls: ["https://xn--sb-lka.com"],
    detectedUpiIds: ["scam@ybl"],
    detectedPhonesMasked: ["******9911"],
    qrPayloads: [
      {
        format: "QR_CODE",
        rawContent: "upi://pay?pa=scam@ybl&am=5000",
        extractedUrls: [],
        isPaymentUri: true,
        isSensitive: true,
      },
    ],
    qrDecodeStatus: "decoded",
    containsPaymentQr: true,
    warnings: [],
    processingMs: 120,
  };

  const withOcr = buildScamReportData({
    result,
    language: "en",
    ocrEvidence: { sourceText: ocrText, ocrResult },
  });
  assert.equal(withOcr.ocrUsed, true);
  assert.ok(withOcr.ocrTranscript?.includes("sc****@ybl"));
  assert.equal(withOcr.qrPayloads.length, 1);
  assert.equal(withOcr.qrPayloads[0]?.isPaymentUri, true);
  assert.ok(withOcr.complaintDraft.includes("Screenshot OCR Transcript:"));

  // Stale OCR from a different scan must NOT be attached
  const mismatchedOcr = buildScamReportData({
    result,
    language: "en",
    ocrEvidence: { sourceText: "Different older scan text", ocrResult },
  });
  assert.equal(mismatchedOcr.ocrUsed, false);
  assert.equal(mismatchedOcr.ocrTranscript, null);
  assert.equal(mismatchedOcr.qrPayloads.length, 0);
});

test("Report Kit preserves missing RDAP domain age honestly and renders real RDAP age only when available", () => {
  const result = makeScan("https://sb1-verify.com/login");

  const unavailableIntel: DomainIntelResponse = {
    normalizedDomain: "sb1-verify.com",
    asciiDomain: "sb1-verify.com",
    rdap: {
      status: "unavailable",
      ageDays: 999, // Must be ignored if status !== 'available'
      isNewlyRegistered: false,
      registrar: "ShouldBeIgnored",
      cached: false,
      lastCheckedAt: "2026-11-27T12:00:00Z",
      note: { en: "RDAP lookup timed out", hi: "RDAP जाँच समय समाप्त" },
    },
    lookalike: {
      isOfficialVerified: false,
      isLookalike: true,
      suspiciousDomain: "sb1-verify.com",
      officialDomain: "sbi.co.in",
      matchedBrand: "SBI",
      punycodeDecoded: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      mutationTypes: ["character_substitution"],
      suspiciousTokens: [],
      officialTokens: [],
      similarityScore: 0.9,
      explanation: {
        en: "Looks like sbi.co.in",
        hi: "sbi.co.in जैसा नकली नाम",
      },
    },
    disclaimer: { en: "Indicative only", hi: "केवल संकेतक" },
  };

  const reportUnavailable = buildScamReportData({
    result,
    language: "en",
    domainIntelByUrl: { "https://sb1-verify.com/login": unavailableIntel },
  });
  assert.equal(reportUnavailable.domainFindings[0]?.ageDays, null);
  assert.equal(reportUnavailable.domainFindings[0]?.registrar, null);

  const availableIntel: DomainIntelResponse = {
    ...unavailableIntel,
    rdap: {
      status: "available",
      ageDays: 4,
      createdAt: "2026-11-23T00:00:00Z",
      registrar: "Example Registrar Ltd",
      isNewlyRegistered: true,
      cached: true,
      lastCheckedAt: "2026-11-27T12:00:00Z",
      note: { en: "Registered 4 days ago", hi: "4 दिन पहले पंजीकृत" },
    },
  };

  const reportAvailable = buildScamReportData({
    result,
    language: "hi",
    domainIntelByUrl: { "https://sb1-verify.com/login": availableIntel },
  });
  assert.equal(reportAvailable.domainFindings[0]?.ageDays, 4);
  assert.equal(
    reportAvailable.domainFindings[0]?.registrar,
    "Example Registrar Ltd",
  );
  assert.ok(reportAvailable.complaintDraft.includes("पंजीकरण आयु: 4 दिन"));
  assert.ok(reportAvailable.complaintDraft.includes("साइबर अपराध रिपोर्टिंग"));
  assert.ok(
    reportAvailable.reportingGuidance.notSubmittedNotice.includes("सबमिट"),
  );
});

test("Complaint draft never invents missing complainant fields in EN or HI and buildPlainTextReportSummary includes edits", () => {
  const enDraft = buildComplaintDraft({
    language: "en",
    scanTimestampFormatted: "Nov 27, 2026 IST",
    verdictLabel: "SUSPICIOUS",
    riskScore: 45,
    scamCategory: "KYC Phishing",
    submittedMessage: null,
    submittedUrls: [],
    extractedPhones: [],
    extractedUpiIds: [],
    ocrUsed: false,
    ocrTranscript: null,
    domainFindings: [],
  });
  assert.ok(enDraft.includes("[Not provided / none detected]"));
  assert.ok(enDraft.includes("[Your Name — enter manually]"));

  const result = makeScan("Check http://example-verify.xyz");
  const report = buildScamReportData({ result, language: "en" });
  const summary = buildPlainTextReportSummary(
    report,
    "Custom edited user statement",
  );
  assert.ok(summary.includes("Custom edited user statement"));
  assert.ok(summary.includes("https://cybercrime.gov.in"));
});

test("Local %PDF-1.4 assembly produces valid binary PDF bytes cleanly with zero network uploads", () => {
  const fakeJpeg = new Uint8Array([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9,
  ]);
  const pdf = buildPdfFromJpegPages([
    { widthPx: 1240, heightPx: 1754, jpegBytes: fakeJpeg },
  ]);
  const text = new TextDecoder().decode(pdf);

  assert.ok(text.startsWith("%PDF-1.4\n"));
  assert.ok(text.includes("/Type /Catalog /Pages 2 0 R"));
  assert.ok(text.includes("/Subtype /Image /Width 1240 /Height 1754"));
  assert.ok(text.includes("/Filter /DCTDecode"));
  assert.ok(text.trimEnd().endsWith("%%EOF"));

  // Zero upload/auto-submit in Report Kit utils or UI
  const reportUtilSrc = fs.readFileSync(
    path.join(ROOT, "src/utils/reportKit.ts"),
    "utf8",
  );
  const reportUiSrc = fs.readFileSync(
    path.join(ROOT, "src/components/reportKit/ReportKitPanel.tsx"),
    "utf8",
  );
  assert.equal(
    /\bfetch\b|XMLHttpRequest|axios|sendBeacon/i.test(reportUtilSrc),
    false,
  );
  assert.equal(
    /\bfetch\b|XMLHttpRequest|axios|sendBeacon/i.test(reportUiSrc),
    false,
  );
  assert.ok(
    reportUiSrc.includes("disabled={!previewApproved || isGeneratingPdf}"),
  );
  assert.ok(reportUiSrc.includes("disabled={!previewApproved}"));
});

test("Emergency Mode exposes exact 3 EN/HI questions and computes correct tailored checklists across all 8 combinations", () => {
  assert.equal(EMERGENCY_QUESTIONS.length, 3);
  assert.equal(EMERGENCY_QUESTIONS[0]?.en, "Did you open the suspicious link?");
  assert.equal(
    EMERGENCY_QUESTIONS[1]?.en,
    "Did you share an OTP, UPI PIN, password, card details, or banking credentials?",
  );
  assert.equal(EMERGENCY_QUESTIONS[2]?.en, "Did you transfer money?");
  assert.ok(EMERGENCY_QUESTIONS.every((q) => q.hi.trim().length > 0));

  for (const linkOpened of [false, true]) {
    for (const credentialsShared of [false, true]) {
      for (const moneyTransferred of [false, true]) {
        const planEn = buildEmergencyActionPlan(
          { linkOpened, credentialsShared, moneyTransferred },
          "en",
        );
        const planHi = buildEmergencyActionPlan(
          { linkOpened, credentialsShared, moneyTransferred },
          "hi",
        );

        const keys = planEn.sections.map((s) => s.key);

        if (moneyTransferred) {
          assert.equal(planEn.urgencyLevel, "critical");
          assert.equal(planEn.show1930Call, true);
          assert.equal(planEn.showPortalLink, true);
          assert.ok(keys.includes("money"));
          const moneyTexts =
            planEn.sections
              .find((s) => s.key === "money")
              ?.items.map((i) => i.text)
              .join("\n") ?? "";
          assert.ok(moneyTexts.includes("1930"));
          assert.ok(moneyTexts.includes("https://cybercrime.gov.in"));
          assert.ok(moneyTexts.includes("UTR"));
        } else {
          assert.equal(planEn.show1930Call, false);
          assert.equal(keys.includes("money"), false);
        }

        if (credentialsShared) {
          assert.ok(keys.includes("credentials"));
          assert.equal(planEn.showPortalLink, true);
        } else {
          assert.equal(keys.includes("credentials"), false);
        }

        if (linkOpened) {
          assert.ok(keys.includes("link"));
          assert.ok(keys.includes("device"));
        } else {
          assert.equal(keys.includes("link"), false);
          assert.equal(keys.includes("device"), false);
        }

        if (!linkOpened && !credentialsShared && !moneyTransferred) {
          assert.equal(planEn.urgencyLevel, "preventive");
          assert.deepEqual(keys, ["preventive"]);
        }

        // Every combination must carry the 4 critical safety warnings in both languages
        const warnEn = planEn.mandatoryWarnings.join("\n");
        const warnHi = planHi.mandatoryWarnings.join("\n");
        assert.ok(warnEn.includes("UPI PIN ONLY authorizes outgoing payments"));
        assert.ok(
          warnEn.includes("Never Call Numbers From Suspicious Messages"),
        );
        assert.ok(warnEn.includes("No Automatic Reporting"));
        assert.ok(warnEn.includes("No Recovery Guarantee"));
        assert.ok(warnHi.includes("UPI PIN"));
        assert.ok(warnHi.includes("स्वचालित कॉल/रिपोर्ट नहीं"));
        assert.ok(warnHi.includes("राशि वापसी की गारंटी नहीं"));
      }
    }
  }
});

test("UI components include exact required Report Kit / Emergency Mode labels and clickable tel:1930 without auto-opening evidence URLs", () => {
  const heroSrc = fs.readFileSync(
    path.join(ROOT, "src/components/scanner/HeroScannerSection.tsx"),
    "utf8",
  );
  const invSrc = fs.readFileSync(
    path.join(ROOT, "src/components/investigation/InvestigationSection.tsx"),
    "utf8",
  );
  const safetySrc = fs.readFileSync(
    path.join(ROOT, "src/components/investigation/SafetyActionPanel.tsx"),
    "utf8",
  );
  const homeSrc = fs.readFileSync(
    path.join(ROOT, "src/pages/HomePage.tsx"),
    "utf8",
  );
  const emergencySrc = fs.readFileSync(
    path.join(ROOT, "src/components/emergency/EmergencyModeSection.tsx"),
    "utf8",
  );
  const reportUiSrc = fs.readFileSync(
    path.join(ROOT, "src/components/reportKit/ReportKitPanel.tsx"),
    "utf8",
  );

  // Exact Report Kit labels
  for (const src of [invSrc, homeSrc, emergencySrc]) {
    assert.ok(src.includes("Generate Scam Report"));
    assert.ok(src.includes("इस स्कैम की रिपोर्ट बनाएं"));
  }

  // Exact Emergency Mode labels
  for (const src of [heroSrc, invSrc, safetySrc, homeSrc, emergencySrc]) {
    assert.ok(src.includes("I clicked or paid. What should I do?"));
    assert.ok(src.includes("मैंने लिंक खोला या पैसे भेज दिए। अब क्या करूँ?"));
  }

  // Clickable 1930 and cybercrime.gov.in present in EmergencyModeSection & ReportKitPanel
  assert.ok(emergencySrc.includes('href="tel:1930"'));
  assert.ok(emergencySrc.includes('href="https://cybercrime.gov.in"'));
  assert.ok(reportUiSrc.includes('href="tel:1930"'));
  assert.ok(reportUiSrc.includes("href={report.reportingGuidance.portalUrl}"));

  // Extracted suspicious URLs in ReportKitPanel must NEVER be rendered inside <a> links or use break-all
  assert.equal(reportUiSrc.includes("href={u}"), false);
  assert.equal(reportUiSrc.includes("window.open("), false);
  assert.equal(reportUiSrc.includes("break-all rounded bg-white"), false);
});

test("Chromium-compatible timestamp formatter outputs localized IST date/time cleanly and handles missing/invalid inputs safely", () => {
  const enIst = formatScanTimestampWithTimezone(
    "2026-11-27T19:01:19.918753Z",
    "en",
    "Asia/Kolkata",
  );
  const hiIst = formatScanTimestampWithTimezone(
    "2026-11-27T19:01:19.918753Z",
    "hi",
    "Asia/Kolkata",
  );

  assert.ok(enIst.includes("2026"));
  assert.ok(enIst.includes("IST"));
  assert.equal(enIst.includes("T19:01:19"), false);

  assert.ok(hiIst.includes("2026"));
  assert.ok(hiIst.includes("IST"));
  assert.equal(hiIst.includes("T19:01:19"), false);

  assert.equal(
    formatScanTimestampWithTimezone("", "en"),
    "Timestamp unavailable",
  );
  assert.equal(
    formatScanTimestampWithTimezone(undefined, "hi"),
    "दिनांक उपलब्ध नहीं",
  );
  assert.equal(
    formatScanTimestampWithTimezone("not-a-valid-date", "en"),
    "Timestamp unavailable (invalid date)",
  );
  assert.equal(
    formatScanTimestampWithTimezone("not-a-valid-date", "hi"),
    "समय उपलब्ध नहीं (अमान्य दिनांक)",
  );
});

test("Canvas URL wrapper splits cleanly at URL boundaries and avoids single-character dangling tails", () => {
  // Deterministic monospace-like mock context (each char = 10px wide)
  const mockCtx = {
    measureText: (str: string) => ({ width: str.length * 10 }),
  } as unknown as CanvasRenderingContext2D;

  const lines = wrapCanvasLines(
    mockCtx,
    "https://sbi-kyc-update-alert.xyz/verify?session=abcdefgh12345",
    360,
  );
  assert.ok(lines.length >= 2);
  assert.equal(
    lines.some((line) => line.length > 0 && line.length <= 2),
    false,
  );

  // Also test pure unbroken alphanumeric token with a length that would otherwise leave 1 dangling char
  const unbroken = wrapCanvasLines(mockCtx, "a".repeat(37), 360);
  assert.equal(unbroken.length, 2);
  assert.ok((unbroken[1]?.length ?? 0) >= 4);

  const sidebarSrc = fs.readFileSync(
    path.join(ROOT, "src/components/layout/SectionSidebar.tsx"),
    "utf8",
  );
  assert.ok(sidebarSrc.includes("aria-label={item.label}"));
  assert.ok(
    sidebarSrc.includes(
      "mobileLabel: pickText({ en: 'SOS', hi: 'मदद' }, language)",
    ),
  );
  assert.ok(sidebarSrc.includes("min-h-[44px]"));
});

test("Report Kit displays /96 risk scores consistently and wraps long domains cleanly", () => {
  const result = makeScan(
    "URGENT PAN KYC! Update at http://very-long-lookalike-sbi-yono-portal.invalid/verify",
  );
  const enReport = buildScamReportData({ result, language: "en" });
  const hiReport = buildScamReportData({ result, language: "hi" });
  const summary = buildPlainTextReportSummary(enReport);

  assert.ok(
    enReport.complaintDraft.includes(
      `(${result.riskScore}/96 heuristic score)`,
    ),
  );
  assert.ok(
    hiReport.complaintDraft.includes(`(${result.riskScore}/96 नियम स्कोर)`),
  );
  assert.ok(summary.includes(`(${result.riskScore}/96)`));
  assert.equal(enReport.complaintDraft.includes("/100"), false);
  assert.equal(hiReport.complaintDraft.includes("/100"), false);
  assert.equal(summary.includes("/100"), false);

  const reportPanelSrc = fs.readFileSync(
    path.join(ROOT, "src/components/reportKit/ReportKitPanel.tsx"),
    "utf8",
  );
  const reportKitSrc = fs.readFileSync(
    path.join(ROOT, "src/utils/reportKit.ts"),
    "utf8",
  );
  assert.ok(reportPanelSrc.includes("({report.riskScore}/96)"));
  assert.equal(reportPanelSrc.includes("/100"), false);
  assert.equal(reportKitSrc.includes("/100"), false);
  assert.ok(
    reportPanelSrc.includes(
      "max-w-full break-all font-mono font-bold text-[#14213D]",
    ),
  );
});
