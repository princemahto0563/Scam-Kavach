import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileSearch,
  HelpCircle,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import { INDIAN_BENCHMARK_REPORT } from '../../data/indianBenchmarkReport';
import { SectionHeading } from '../common/SectionHeading';

interface ReliabilitySectionProps {
  language: Language;
  onGoToAnalyze?: () => void;
}

const CATEGORY_LABELS: Record<string, { en: string; hi: string }> = {
  fake_kyc: { en: 'Fake KYC / Bank Verification', hi: 'नकली KYC / बैंक सत्यापन' },
  upi_trap: { en: 'UPI Refund / Collect Traps', hi: 'UPI रिफंड / कलेक्ट जाल' },
  india_post_parcel: { en: 'India Post / Parcel Fee', hi: 'इंडिया पोस्ट / पार्सल शुल्क' },
  electricity_threat: { en: 'Electricity Cutoff Threats', hi: 'बिजली कनेक्शन कटने की धमकी' },
  fake_job_lottery: { en: 'Fake Jobs & Lottery Prizes', hi: 'फर्जी नौकरी व लॉटरी इनाम' },
  digital_arrest: { en: 'Digital Arrest / Police Fraud', hi: 'डिजिटल अरेस्ट / पुलिस धोखाधड़ी' },
  bank_alert_otp: { en: 'Genuine Bank Alerts & OTP', hi: 'असली बैंक अलर्ट व OTP चेतावनी' },
  genuine_delivery: { en: 'Genuine Delivery Updates', hi: 'असली पार्सल डिलीवरी सूचना' },
  ordinary_utility: { en: 'Ordinary Utility Notices', hi: 'सामान्य बिजली/पानी/गैस सूचना' },
  routine_service: { en: 'Routine Service & Chat', hi: 'सामान्य सेवा व पारिवारिक संदेश' },
};

interface BenchmarkCaseSummary {
  readonly id: string;
  readonly category: string;
  readonly language: string;
  readonly groundTruthLabel: string;
  readonly predictedVerdict: string;
  readonly predictedSeverity: string;
  readonly riskScore: number;
  readonly evidenceStatus: string;
  readonly explanation: string;
  readonly textPreview: string;
}

const GROUND_TRUTH_LABELS: Record<string, { en: string; hi: string }> = {
  SCAM: { en: 'SCAM', hi: 'स्कैम (SCAM)' },
  GENUINE: { en: 'GENUINE', hi: 'वास्तविक (GENUINE)' },
};

const VERDICT_LABELS: Record<string, { en: string; hi: string }> = {
  SAFE: { en: 'SAFE', hi: 'सुरक्षित (SAFE)' },
  SUSPICIOUS: { en: 'SUSPICIOUS', hi: 'संदिग्ध (SUSPICIOUS)' },
  DANGEROUS: { en: 'DANGEROUS', hi: 'खतरनाक (DANGEROUS)' },
};

const SEVERITY_LABELS: Record<string, { en: string; hi: string }> = {
  LOW: { en: 'LOW', hi: 'कम (LOW)' },
  MEDIUM: { en: 'MEDIUM', hi: 'मध्यम (MEDIUM)' },
  HIGH: { en: 'HIGH', hi: 'उच्च (HIGH)' },
  UNKNOWN: { en: 'UNKNOWN', hi: 'अनिर्णित (UNKNOWN)' },
  UNAVAILABLE: { en: 'UNAVAILABLE', hi: 'अनुपलब्ध (UNAVAILABLE)' },
};

const EVIDENCE_STATUS_LABELS: Record<string, { en: string; hi: string }> = {
  aligned: { en: 'aligned', hi: 'संगत साक्ष्य (aligned)' },
  mixed_evidence: { en: 'mixed_evidence', hi: 'मिश्रित साक्ष्य (mixed_evidence)' },
  unavailable: { en: 'unavailable', hi: 'अनुपलब्ध (unavailable)' },
};

const DATASET_NAME_HI: Record<string, string> = {
  'PhiUSIIL Phishing URL Dataset (UCI ID 967)': 'PhiUSIIL फ़िशिंग URL डेटासेट (UCI ID 967)',
  'UCI SMS Spam Collection + deduplicated Hinglish corpus':
    'UCI SMS स्पैम संग्रह + डुप्लिकेट-रहित हिंग्लिश डेटासेट',
};

const CASE_EXPLANATION_HI: Record<string, string> = {
  'in-bank-05':
    'हिंग्लिश ग्राहक जागरूकता संदेश जिसमें उपयोगकर्ताओं को PIN/CVV/OTP कभी साझा न करने की सलाह दी गई है।',
  'in-kyc-04':
    'हिंग्लिश में बैंक कर्मी बनकर कॉल के ज़रिए 6-अंकीय OTP पूछने का दबाव डालने वाला स्कैम।',
  'in-upi-02':
    'मार्केटप्लेस खरीदार बनकर विक्रेता से पैसे प्राप्त करने के नाम पर QR स्कैन या कलेक्ट मैंडेट व MPIN दर्ज कराने वाला जाल।',
  'in-upi-03':
    'हिंग्लिश में गलती से अतिरिक्त पैसे भेजने का झांसा देकर UPI कलेक्ट अनुरोध और PIN स्वीकार कराने का प्रयास।',
  'in-elec-03':
    'हिंग्लिश में बिजली कनेक्शन कटने का डर दिखाकर फर्जी अधिकारी के नंबर पर तुरंत संपर्क कराने का स्कैम।',
  'in-job-03':
    'हिंग्लिश में रोज़ाना पक्की कमाई वाली पार्ट-टाइम नौकरी का लालच देकर ID सक्रिय करने हेतु अग्रिम शुल्क माँगना।',
  'in-arrest-02':
    'CBI अधिकारी बनकर गैर-जमानती वारंट की धमकी देना और फर्जी एस्क्रो खाते में पैसे ट्रांसफर कराने का डिजिटल अरेस्ट जाल।',
  'in-arrest-05':
    'नकली कोर्ट वारंट के नाम पर परिवार से बात छिपाने, लगातार वीडियो निगरानी में रहने और क्लीयरेंस शुल्क भरने का दबाव।',
  'in-bank-01':
    'मास्क्ड खाता अंकों, संदर्भ ID और सुरक्षा चेतावनी वाला सामान्य डेबिट लेनदेन SMS।',
  'in-bank-02':
    'स्वयं शुरू किए गए लॉगिन का सामान्य OTP संदेश, जिसमें OTP साझा न करने की स्पष्ट चेतावनी है।',
  'in-bank-03':
    'हिंग्लिश क्रेडिट सूचना जो केवल बैंक के आधिकारिक ऐप या सत्यापित sbi.co.in वेबसाइट की ओर निर्देशित करती है।',
  'in-bank-04':
    'बिना किसी दबाव या घबराहट के आधिकारिक बैंक डोमेन का उल्लेख करने वाला सामान्य क्रेडिट कार्ड स्टेटमेंट संदेश।',
  'in-deliv-01':
    'बिना किसी लिंक, शुल्क या बैंकिंग विवरण की माँग के सामान्य ओपन-बॉक्स/डिलीवरी कोड संदेश।',
  'in-deliv-02':
    'बिना किसी शुल्क माँग के केवल आधिकारिक indiapost.gov.in पोर्टल से जुड़ा सामान्य इंडिया पोस्ट डिलीवरी अपडेट।',
  'in-deliv-04':
    'बिना किसी संदिग्ध लिंक या व्यक्तिगत डेटा की माँग के सामान्य ऑर्डर डिस्पैच पुष्टि संदेश।',
  'in-util-01':
    'बिना किसी भुगतान माँग या धमकी के नियोजित बिजली ग्रिड रखरखाव की सामान्य सूचना।',
  'in-util-02':
    'सामान्य अंतिम तिथि वाला मासिक बिजली बिल विवरण, जिसमें कनेक्शन काटने की कोई धमकी या बाहरी लिंक नहीं है।',
  'in-svc-01':
    'बिना किसी लिंक, भुगतान माँग या धमकी के क्लिनिक अपॉइंटमेंट की सामान्य पुष्टि।',
  'in-svc-02':
    'आधिकारिक irctc.co.in पोर्टल का उल्लेख करने वाली सामान्य रेल आरक्षण PNR स्थिति सूचना।',
};

function localizeMapped(
  map: Record<string, { en: string; hi: string }>,
  key: string,
  language: Language
): string {
  const entry = map[key];
  return entry ? pickText(entry, language) : key;
}

function localizeCaseExplanation(item: BenchmarkCaseSummary, language: Language): string {
  if (language === 'hi') {
    return CASE_EXPLANATION_HI[item.id] ?? item.explanation;
  }
  return item.explanation;
}

function fmtPct(val: number): string {
  return `${(val * 100).toFixed(2)}%`;
}

export const ReliabilitySection: React.FC<ReliabilitySectionProps> = ({
  language,
  onGoToAnalyze,
}) => {
  const copy = translations.reliability;
  const report = INDIAN_BENCHMARK_REPORT;
  const m = report.metrics;
  const cm = m.confusionMatrix;
  const urlEval = report.existingModelEvaluation.urlModel;
  const msgEval = report.existingModelEvaluation.messageModel;
  const isHi = language === 'hi';
  const falsePositives = m.falsePositives as readonly BenchmarkCaseSummary[];
  const falseNegatives = m.falseNegatives as readonly BenchmarkCaseSummary[];
  const unknownCases = m.unknownUnavailableCases as readonly BenchmarkCaseSummary[];

  const ruleDetectedOfTotalScams = m.scamTotal > 0 ? cm.tp / m.scamTotal : 0;

  return (
    <section id="reliability" className="space-y-8" aria-label={pickText(copy.title, language)}>
      <SectionHeading
        eyebrow={pickText(copy.eyebrow, language)}
        title={pickText(copy.title, language)}
        subtitle={pickText(copy.subtitle, language)}
        rightSlot={
          onGoToAnalyze && (
            <button
              type="button"
              onClick={onGoToAnalyze}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3.5 py-2 text-xs font-semibold text-[#14213D] hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
            >
              <FileSearch className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
              <span>{pickText(copy.ctaAnalyze, language)}</span>
            </button>
          )
        }
      />

      {/* Judge Plain-Language Overview + Practical Meaning */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <article className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs lg:col-span-6">
          <div className="flex items-center gap-2 border-b border-[#D6CFC2] pb-3">
            <ShieldCheck className="h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(copy.plainIntroTitle, language)}
            </h3>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-[#334155] sm:text-sm">
            {pickText(copy.plainIntroBody, language)}
          </p>
          <div className="mt-4 flex flex-wrap gap-2 font-mono text-[11px]">
            <span className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1 text-[#14213D]">
              {isHi ? `बेंचमार्क: v${report.version}` : `Benchmark: v${report.version}`}
            </span>
            <span className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1 text-[#14213D]">
              {isHi ? `मूल्यांकन तिथि: ${report.evaluatedDate}` : `Evaluated: ${report.evaluatedDate}`}
            </span>
            <span className="rounded border border-[#D6CFC2] bg-[#FAF7F2] px-2.5 py-1 text-[#475569]">
              {isHi
                ? 'स्रोत: सिंथेटिक / मैन्युअल-निर्मित'
                : `Provenance: ${report.provenance}`}
            </span>
          </div>
        </article>

        <article className="rounded-lg border border-[#B45309]/35 bg-[#FFFBEB]/75 p-5 shadow-xs lg:col-span-6">
          <div className="flex items-center gap-2 border-b border-[#B45309]/25 pb-3">
            <AlertTriangle className="h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(copy.practiceTitle, language)}
            </h3>
          </div>
          <ul className="mt-3 list-disc space-y-2 pl-4 text-xs leading-relaxed text-[#14213D] sm:text-[13px]">
            {copy.practiceBullets.map((item, idx) => (
              <li key={idx}>{pickText(item, language)}</li>
            ))}
          </ul>
        </article>
      </div>

      {/* SECTION 1: Existing ML Model Held-Out Metrics (Distinct from Indian Benchmark) */}
      <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#D6CFC2] pb-3">
          <div>
            <h3 className="font-display text-lg font-bold text-[#14213D]">
              {pickText(copy.modelSectionTitle, language)}
            </h3>
            <p className="mt-1 max-w-3xl text-xs leading-relaxed text-[#475569]">
              {pickText(copy.modelSectionIntro, language)}
            </p>
          </div>
          <span className="rounded border border-[#B45309]/40 bg-[#FFFBEB] px-2.5 py-1 font-mono text-[10px] font-bold text-[#92400E]">
            {pickText(copy.modelSectionBadge, language)}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
          {/* URL ML Card */}
          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="font-display text-sm font-bold text-[#14213D]">
                {isHi ? 'URL फ़िशिंग मॉडल (TF-IDF + LogReg)' : 'URL Phishing Classifier (TF-IDF + LogReg)'}
              </p>
              <span className="rounded bg-[#FFFFFF] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#475569]">
                N = {urlEval.testCount.toLocaleString()}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-[#475569]">
              {isHi ? DATASET_NAME_HI[urlEval.datasetName] ?? urlEval.datasetName : urlEval.datasetName}
            </p>
            <dl className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'सटीकता' : 'Accuracy'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(urlEval.accuracy)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'प्रिसिजन' : 'Precision'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(urlEval.precision)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'रीकॉल' : 'Recall'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(urlEval.recall)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'F1 स्कोर' : 'F1 Score'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(urlEval.f1Score)}
                </dd>
              </div>
            </dl>
          </div>

          {/* Message ML Card */}
          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="font-display text-sm font-bold text-[#14213D]">
                {isHi ? 'संदेश स्कैम मॉडल (Word+Char TF-IDF + LogReg)' : 'Message Scam Classifier (Word+Char TF-IDF)'}
              </p>
              <span className="rounded bg-[#FFFFFF] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#475569]">
                N = {msgEval.testCount.toLocaleString()}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-[#475569]">
              {isHi ? DATASET_NAME_HI[msgEval.datasetName] ?? msgEval.datasetName : msgEval.datasetName}
            </p>
            <dl className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'सटीकता' : 'Accuracy'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(msgEval.accuracy)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'प्रिसिजन' : 'Precision'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(msgEval.precision)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'रीकॉल' : 'Recall'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(msgEval.recall)}
                </dd>
              </div>
              <div className="rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5">
                <dt className="font-mono text-[10px] uppercase text-[#475569]">
                  {isHi ? 'F1 स्कोर' : 'F1 Score'}
                </dt>
                <dd className="mt-0.5 font-mono text-base font-bold text-[#14213D]">
                  {fmtPct(msgEval.f1Score)}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </div>

      {/* SECTION 2: End-to-End 50-Case Indian Evaluation Benchmark */}
      <div className="space-y-5 rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs">
        <div className="border-b border-[#D6CFC2] pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-lg font-bold text-[#14213D]">
              {pickText(copy.benchmarkSectionTitle, language)}
            </h3>
            <span className="rounded border border-[#14213D]/25 bg-[#FAF7F2] px-2.5 py-1 font-mono text-[10px] font-bold text-[#14213D]">
              {isHi
                ? `${m.totalCases} मामले · ${m.scamTotal} स्कैम / ${m.genuineTotal} वास्तविक`
                : `${m.totalCases} Cases · ${m.scamTotal} Scam / ${m.genuineTotal} Genuine`}
            </span>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-[#475569]">
            {pickText(copy.benchmarkSectionIntro, language)}
          </p>
        </div>

        {/* Computed Key Metrics Grid */}
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3">
            <dt className="font-mono text-[10px] uppercase text-[#475569]">
              {isHi ? 'प्रिसिजन (निर्णित मामले)' : 'Precision (Decided)'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#14213D]">
              {fmtPct(m.precision)}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#475569]">
              {cm.tp} / {cm.tp + cm.fp}
            </p>
          </div>

          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3">
            <dt className="font-mono text-[10px] uppercase text-[#475569]">
              {isHi ? 'रीकॉल (निर्णित मामले)' : 'Recall (Decided)'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#14213D]">
              {fmtPct(m.recall)}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#475569]">
              {isHi
                ? `प्रत्यक्ष स्कैम पकड़ दर: ${cm.tp}/${m.scamTotal} (${fmtPct(ruleDetectedOfTotalScams)})`
                : `Direct scam catch rate: ${cm.tp}/${m.scamTotal} (${fmtPct(ruleDetectedOfTotalScams)})`}
            </p>
          </div>

          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3">
            <dt className="font-mono text-[10px] uppercase text-[#475569]">
              {isHi ? 'F1 स्कोर (निर्णित)' : 'F1 Score (Decided)'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#14213D]">
              {fmtPct(m.f1Score)}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#475569]">
              {isHi ? `निर्णित मामले N = ${m.decidedCases}` : `Decided N = ${m.decidedCases}`}
            </p>
          </div>

          <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3">
            <dt className="font-mono text-[10px] uppercase text-[#475569]">
              {isHi ? 'सटीकता (निर्णित मामले)' : 'Accuracy (Decided)'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#14213D]">
              {fmtPct(m.accuracy)}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#475569]">
              {isHi
                ? `सभी ${m.totalCases} का कवरेज: ${fmtPct(m.overallCorrectCoverage)}`
                : `All ${m.totalCases} coverage: ${fmtPct(m.overallCorrectCoverage)}`}
            </p>
          </div>

          <div className="rounded-md border border-[#B91C1C]/35 bg-[#FEF2F2]/70 p-3">
            <dt className="font-mono text-[10px] uppercase text-[#991B1B]">
              {isHi ? 'फ़ॉल्स पॉज़िटिव / नेगेटिव' : 'False Pos / False Neg'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#991B1B]">
              {isHi
                ? `${m.falsePositiveCount} गलत (FP) · ${m.falseNegativeCount} चूक (FN)`
                : `${m.falsePositiveCount} FP · ${m.falseNegativeCount} FN`}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#7F1D1D]">
              {isHi
                ? `गलत दर FPR ${fmtPct(m.falsePositiveRate)} · चूक दर FNR ${fmtPct(m.falseNegativeRate)}`
                : `FPR ${fmtPct(m.falsePositiveRate)} · FNR ${fmtPct(m.falseNegativeRate)}`}
            </p>
          </div>

          <div className="rounded-md border border-[#B45309]/40 bg-[#FFFBEB] p-3">
            <dt className="font-mono text-[10px] uppercase text-[#92400E]">
              {isHi ? 'अनिर्णित (UNKNOWN / अनुपलब्ध)' : 'UNKNOWN / UNAVAIL'}
            </dt>
            <dd className="mt-1 font-mono text-lg font-bold text-[#92400E]">
              {m.unknownUnavailableCount} / {m.totalCases}
            </dd>
            <p className="mt-0.5 text-[10px] text-[#92400E]">
              {isHi
                ? `${m.unknownFromScamCount} स्कैम · ${m.unknownFromGenuineCount} वास्तविक`
                : `${m.unknownFromScamCount} scam · ${m.unknownFromGenuineCount} genuine`}
            </p>
          </div>
        </dl>

        {/* Confusion Matrix + Transparent Abstention Card */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="min-w-0 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4 lg:col-span-7">
            <h4 className="font-display text-sm font-bold text-[#14213D]">
              {pickText(copy.confusionTitle, language)}
            </h4>
            <p className="mt-1.5 font-mono text-[10px] font-medium text-[#475569] sm:hidden">
              {isHi ? 'पूरी तालिका देखने के लिए स्वाइप करें →' : 'Swipe table to view more →'}
            </p>
            <div className="mt-2.5 overflow-x-auto sm:mt-3">
              <table className="w-full min-w-[420px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#D6CFC2] font-mono text-[10px] uppercase text-[#475569]">
                    <th className="py-2 pr-3">{isHi ? 'वास्तविक वर्ग' : 'Actual Ground Truth'}</th>
                    <th className="px-3 py-2">{isHi ? 'पॉज़िटिव (स्कैम / संदिग्ध)' : 'Predicted Positive (SCAM/SUSPICIOUS)'}</th>
                    <th className="px-3 py-2">{isHi ? 'नेगेटिव (सुरक्षित / LOW)' : 'Predicted Negative (SAFE/LOW)'}</th>
                    <th className="px-3 py-2">{isHi ? 'अनिर्णित (UNKNOWN)' : 'UNKNOWN (Abstained)'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#D6CFC2]/70 font-mono">
                  <tr>
                    <td className="py-2.5 pr-3 font-sans font-semibold text-[#14213D]">
                      {isHi ? 'वास्तविक स्कैम (30)' : 'Actual SCAM (30)'}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#15803D]">
                      TP = {cm.tp}
                      {isHi && <span className="block font-sans text-[10px] font-normal">सही स्कैम</span>}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#B91C1C]">
                      FN = {cm.fn}
                      {isHi && <span className="block font-sans text-[10px] font-normal">छूटा स्कैम</span>}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#B45309]">
                      {m.unknownFromScamCount}
                      {isHi && <span className="block font-sans text-[10px] font-normal">अनिर्णित</span>}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-2.5 pr-3 font-sans font-semibold text-[#14213D]">
                      {isHi ? 'वास्तविक सामान्य (20)' : 'Actual GENUINE (20)'}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#B91C1C]">
                      FP = {cm.fp}
                      {isHi && <span className="block font-sans text-[10px] font-normal">गलत चेतावनी</span>}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#15803D]">
                      TN = {cm.tn}
                      {isHi && <span className="block font-sans text-[10px] font-normal">सही सामान्य</span>}
                    </td>
                    <td className="px-3 py-2.5 font-bold text-[#B45309]">
                      {m.unknownFromGenuineCount}
                      {isHi && <span className="block font-sans text-[10px] font-normal">अनिर्णित</span>}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-md border border-[#B45309]/35 bg-[#FFFBEB]/65 p-4 lg:col-span-5">
            <div className="flex items-center gap-2">
              <HelpCircle className="h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
              <h4 className="font-display text-sm font-bold text-[#14213D]">
                {isHi
                  ? `${m.unknownUnavailableCount} UNKNOWN मामलों को अलग क्यों गिना गया?`
                  : `Why ${m.unknownUnavailableCount} cases reported as UNKNOWN`}
              </h4>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#334155]">
              {isHi
                ? `जब नियम 0 ट्रिगर देते हैं (SAFE) लेकिन अंग्रेज़ी/हिंग्लिश ML मॉडल संदेह जताता है (mixed_evidence), तब SCAM KAVACH सुरक्षा के लिए इसे LOW मानने से इनकार कर देता है और UNKNOWN दिखाता है (${m.unknownFromScamCount} असली स्कैम व ${m.unknownFromGenuineCount} सामान्य संदेश)।`
                : `When deterministic rules fire zero hits (SAFE verdict) while the statistical ML sub-model flags unfamiliar wording (mixed_evidence), SCAM KAVACH refuses to show LOW risk and stamps UNKNOWN (${m.unknownFromScamCount} scam + ${m.unknownFromGenuineCount} genuine). Reporting abstentions openly prevents artificially inflated accuracy.`}
            </p>
          </div>
        </div>

        {/* Category Distribution Table */}
        <div className="min-w-0">
          <div className="mb-2.5 flex flex-wrap items-baseline justify-between gap-2">
            <h4 className="font-display text-sm font-bold text-[#14213D]">
              {pickText(copy.categoryTitle, language)}
            </h4>
            <span className="font-mono text-[10px] font-medium text-[#475569] md:hidden">
              {isHi ? 'पूरी तालिका देखने के लिए स्वाइप करें →' : 'Swipe table to view more →'}
            </span>
          </div>
          <div className="overflow-x-auto rounded-md border border-[#D6CFC2]">
            <table className="w-full min-w-[620px] border-collapse bg-[#FFFFFF] text-left text-xs">
              <thead className="border-b border-[#D6CFC2] bg-[#FAF7F2] font-mono text-[10px] uppercase text-[#475569]">
                <tr>
                  <th className="px-3 py-2.5">{isHi ? 'श्रेणी' : 'Category'}</th>
                  <th className="px-3 py-2.5">{isHi ? 'वास्तविक वर्ग' : 'Ground Truth'}</th>
                  <th className="px-3 py-2.5">{isHi ? 'कुल' : 'Total'}</th>
                  <th className="px-3 py-2.5">
                    TP
                    {isHi && <span className="block font-sans text-[9px] font-normal normal-case text-[#15803D]">सही स्कैम</span>}
                  </th>
                  <th className="px-3 py-2.5">
                    TN
                    {isHi && <span className="block font-sans text-[9px] font-normal normal-case text-[#15803D]">सही सामान्य</span>}
                  </th>
                  <th className="px-3 py-2.5">
                    FP
                    {isHi && <span className="block font-sans text-[9px] font-normal normal-case text-[#B91C1C]">गलत चेतावनी</span>}
                  </th>
                  <th className="px-3 py-2.5">
                    FN
                    {isHi && <span className="block font-sans text-[9px] font-normal normal-case text-[#B91C1C]">छूटा स्कैम</span>}
                  </th>
                  <th className="px-3 py-2.5">
                    UNKNOWN
                    {isHi && <span className="block font-sans text-[9px] font-normal normal-case text-[#B45309]">अनिर्णित</span>}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#D6CFC2]/70">
                {report.categories.map((cat) => {
                  const stats = m.perCategory[cat.key as keyof typeof m.perCategory];
                  const labelObj = CATEGORY_LABELS[cat.key] ?? { en: cat.label, hi: cat.label };
                  const isScamCat = cat.expectedLabel === 'SCAM';
                  return (
                    <tr key={cat.key} className="hover:bg-[#FAF7F2]/60">
                      <td className="px-3 py-2 font-medium text-[#14213D]">
                        {pickText(labelObj, language)}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                            isScamCat
                              ? 'bg-[#FEF2F2] text-[#B91C1C]'
                              : 'bg-[#F0FDF4] text-[#15803D]'
                          }`}
                        >
                          {localizeMapped(GROUND_TRUTH_LABELS, cat.expectedLabel, language)}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono">{stats.total}</td>
                      <td className="px-3 py-2 font-mono text-[#15803D]">{stats.tp}</td>
                      <td className="px-3 py-2 font-mono text-[#15803D]">{stats.tn}</td>
                      <td className="px-3 py-2 font-mono text-[#B91C1C]">{stats.fp}</td>
                      <td className="px-3 py-2 font-mono text-[#B91C1C]">{stats.fn}</td>
                      <td className="px-3 py-2 font-mono text-[#B45309]">{stats.unknownUnavailable}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Inspect Misclassifications & UNKNOWN Abstentions */}
        <details className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-3.5 text-xs">
          <summary className="cursor-pointer font-semibold text-[#14213D]">
            {pickText(copy.failuresTitle, language)} (
            {isHi
              ? `${m.falsePositiveCount} गलत चेतावनी FP · ${m.falseNegativeCount} चूक FN · ${m.unknownUnavailableCount} UNKNOWN`
              : `${m.falsePositiveCount} FP · ${m.falseNegativeCount} FN · ${m.unknownUnavailableCount} UNKNOWN`}
            )
          </summary>

          <div className="mt-3 space-y-3">
            {[
              {
                title: isHi
                  ? `फ़ॉल्स पॉज़िटिव / गलत चेतावनी (${falsePositives.length})`
                  : `False Positives (${falsePositives.length})`,
                items: falsePositives,
              },
              {
                title: isHi
                  ? `फ़ॉल्स नेगेटिव / छूटे स्कैम (${falseNegatives.length})`
                  : `False Negatives (${falseNegatives.length})`,
                items: falseNegatives,
              },
            ]
              .filter((grp) => grp.items.length > 0)
              .map((grp) => (
                <div key={grp.title} className="space-y-1.5">
                  <p className="font-mono text-[10px] font-bold uppercase text-[#B91C1C]">
                    {grp.title}
                  </p>
                  {grp.items.map((item) => (
                    <div
                      key={item.id}
                      className="rounded border border-[#B91C1C]/35 bg-[#FFFFFF] p-2.5 text-[11px]"
                    >
                      <p className="font-mono font-bold break-words text-[#14213D]">
                        {isHi
                          ? `${item.id} · वास्तविक: ${localizeMapped(GROUND_TRUTH_LABELS, item.groundTruthLabel, language)} → अनुमान: ${localizeMapped(VERDICT_LABELS, item.predictedVerdict, language)} (${localizeMapped(SEVERITY_LABELS, item.predictedSeverity, language)}, स्कोर ${item.riskScore})`
                          : `${item.id} · Ground Truth: ${item.groundTruthLabel} → ${item.predictedVerdict} (${item.predictedSeverity}, score ${item.riskScore})`}
                      </p>
                      <p className="mt-1 break-words [overflow-wrap:anywhere] text-[#334155]">{item.textPreview}</p>
                      <p className="mt-0.5 break-words text-[#475569]">
                        {localizeCaseExplanation(item, language)}
                      </p>
                    </div>
                  ))}
                </div>
              ))}

            {unknownCases.length > 0 && (
              <div className="space-y-1.5">
                <p className="font-mono text-[10px] font-bold uppercase text-[#92400E]">
                  {isHi
                    ? `UNKNOWN / मिश्रित-साक्ष्य अनिर्णित मामले (${unknownCases.length})`
                    : `UNKNOWN / Mixed-Evidence Abstentions (${unknownCases.length})`}
                </p>
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {unknownCases.map((u) => (
                    <div
                      key={u.id}
                      className="min-w-0 rounded border border-[#D6CFC2] bg-[#FFFFFF] p-2.5 text-[11px]"
                    >
                      <p className="font-mono font-semibold break-words text-[#14213D]">
                        {isHi
                          ? `${u.id} · ${localizeMapped(GROUND_TRUTH_LABELS, u.groundTruthLabel, language)} → ${localizeMapped(VERDICT_LABELS, u.predictedVerdict, language)} (${localizeMapped(SEVERITY_LABELS, u.predictedSeverity, language)}, ${localizeMapped(EVIDENCE_STATUS_LABELS, u.evidenceStatus, language)})`
                          : `${u.id} · ${u.groundTruthLabel} → ${u.predictedVerdict} (${u.predictedSeverity}, ${u.evidenceStatus})`}
                      </p>
                      <p className="mt-1 break-words [overflow-wrap:anywhere] text-[#334155]">{u.textPreview}</p>
                      <p className="mt-0.5 break-words text-[#475569]">
                        {localizeCaseExplanation(u, language)}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </details>
      </div>

      {/* SECTION 3 & 4: Honest Limitations + Privacy & Methodology */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <article className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs lg:col-span-6">
          <div className="flex items-center gap-2 border-b border-[#D6CFC2] pb-3">
            <ShieldAlert className="h-4 w-4 shrink-0 text-[#B91C1C]" aria-hidden="true" />
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(copy.limitationsTitle, language)}
            </h3>
          </div>
          <ul className="mt-3 list-disc space-y-2.5 pl-4 text-xs leading-relaxed text-[#334155]">
            {copy.limitations.map((lim, idx) => (
              <li key={idx}>{pickText(lim, language)}</li>
            ))}
          </ul>
        </article>

        <article className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs lg:col-span-6">
          <div className="flex items-center gap-2 border-b border-[#D6CFC2] pb-3">
            <Lock className="h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
            <h3 className="font-display text-base font-bold text-[#14213D]">
              {pickText(copy.privacyTitle, language)}
            </h3>
          </div>
          <ul className="mt-3 list-disc space-y-2.5 pl-4 text-xs leading-relaxed text-[#334155]">
            {copy.privacyBullets.map((item, idx) => (
              <li key={idx}>{pickText(item, language)}</li>
            ))}
          </ul>
          <div className="mt-4 flex flex-wrap items-center gap-2 rounded border border-[#15803D]/30 bg-[#F0FDF4] p-3 text-[11px] text-[#14213D]">
            <Database className="h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
            <span>
              <strong>{isHi ? 'डेटासेट व सत्यापन मेटाडेटा:' : 'Fixture & Reproducibility Metadata:'}</strong>{' '}
              <code>{report.benchmarkId}</code> · v{report.version} · {report.evaluatedDate} ·{' '}
              {isHi
                ? 'कोई भी उपयोगकर्ता डेटा अपलोड नहीं किया गया।'
                : 'Zero user data uploaded.'}
            </span>
          </div>
        </article>
      </div>

      {/* Bottom Reassurance Footer Callout */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#D6CFC2] bg-[#FAF7F2] px-4 py-3 text-xs text-[#475569]">
        <div className="flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-[#15803D]" aria-hidden="true" />
          <span>
            {isHi
              ? 'पारदर्शी एंड-टू-एंड मूल्यांकन के लिए 50 मैन्युअल रूप से लिखे गए सिंथेटिक भारतीय अंग्रेज़ी और हिंग्लिश संदेश। यह वास्तविक दुनिया में स्कैम के प्रसार दर का प्रतिनिधित्व नहीं करता और इसमें केवल काल्पनिक पहचान तथा RFC 2606 .invalid डोमेन उपयोग किए गए हैं।'
              : report.caveat}
          </span>
        </div>
      </div>
    </section>
  );
};
