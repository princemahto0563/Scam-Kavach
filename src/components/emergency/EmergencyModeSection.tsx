import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckSquare,
  ExternalLink,
  FileText,
  PhoneCall,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Square,
} from 'lucide-react';
import type { Language, ScanResult } from '../../types/scan';
import {
  EMERGENCY_QUESTIONS,
  buildEmergencyActionPlan,
  type EmergencyAnswers,
} from '../../utils/emergencyMode';
import { resolveScanSeverity } from '../../utils/riskSeverity';
import { SeverityBadge } from '../common/SeverityBadge';

interface EmergencyModeSectionProps {
  language: Language;
  activeResult?: ScanResult | null;
  onBackToAnalyze?: () => void;
  onGoToReportKit?: () => void;
}

const DEFAULT_ANSWERS: EmergencyAnswers = {
  linkOpened: false,
  credentialsShared: false,
  moneyTransferred: false,
};

export function EmergencyModeSection({
  language,
  activeResult = null,
  onBackToAnalyze,
  onGoToReportKit,
}: EmergencyModeSectionProps) {
  const [answers, setAnswers] = useState<EmergencyAnswers>(DEFAULT_ANSWERS);
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>({});
  const isHi = language === 'hi';

  const plan = useMemo(
    () => buildEmergencyActionPlan(answers, language),
    [answers, language]
  );

  const hasApkHint = Boolean(
    activeResult?.urlAnatomyList.some((u) => u.hasApkExtension)
  );

  const totalItems = plan.sections.reduce((sum, sec) => sum + sec.items.length, 0);
  const completedCount = plan.sections.reduce(
    (sum, sec) => sum + sec.items.filter((item) => Boolean(completedSteps[item.id])).length,
    0
  );

  const toggleStep = (id: string) => {
    setCompletedSteps((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const setQuestionAnswer = (key: keyof EmergencyAnswers, value: boolean) => {
    setAnswers((prev) => ({
      ...prev,
      [key]: value,
    }));
  };

  const urgencyHeaderClass =
    plan.urgencyLevel === 'critical'
      ? 'border-[#B91C1C] bg-[#991B1B]'
      : plan.urgencyLevel === 'high'
        ? 'border-[#D97706] bg-[#78350F]'
        : 'border-[#D97706] bg-[#14213D]';

  return (
    <section
      id="emergency-mode"
      aria-label={isHi ? 'तत्काल सहायता मोड (Emergency Mode)' : 'Emergency Mode — Immediate Scam Response'}
      className="space-y-5"
    >
      {/* Header Dossier Card */}
      <div className="dossier-card overflow-hidden bg-[#FFFDF9]">
        <div
          className={`flex flex-wrap items-center justify-between gap-3 border-b-2 px-5 py-4 text-white ${urgencyHeaderClass}`}
        >
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-white/30 bg-white/15">
              <Siren className="h-5 w-5 text-[#FDE68A]" />
            </div>
            <div>
              <span className="font-mono text-[11px] font-bold uppercase tracking-widest text-[#FDE68A]">
                {isHi ? 'SCAM KAVACH · तत्काल सहायता (EMERGENCY MODE)' : 'SCAM KAVACH · EMERGENCY RESPONSE'}
              </span>
              <h2 className="mt-0.5 text-lg font-bold tracking-tight sm:text-xl">
                {isHi
                  ? 'मैंने लिंक खोला या पैसे भेज दिए। अब क्या करूँ?'
                  : 'I clicked or paid. What should I do?'}
              </h2>
              <p className="mt-1 text-xs text-slate-100">
                {isHi
                  ? 'शांत रहें। नीचे दिए 3 सरल प्रश्नों के उत्तर दें ताकि आपकी स्थिति के अनुसार सही सुरक्षा कदम तुरंत दिखें।'
                  : 'Stay calm. Answer the 3 quick questions below to get a prioritized action checklist for your exact situation.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {activeResult && onGoToReportKit && (
              <button
                type="button"
                onClick={onGoToReportKit}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-white/30 bg-white/15 px-3 py-1.5 text-xs font-bold text-white hover:bg-white/25 sm:min-h-[34px]"
              >
                <FileText className="h-3.5 w-3.5" />
                {isHi ? 'इस स्कैम की रिपोर्ट बनाएं' : 'Generate Scam Report'}
              </button>
            )}
            {onBackToAnalyze && (
              <button
                type="button"
                onClick={onBackToAnalyze}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-md border border-white/30 bg-white/10 px-3 py-1.5 text-xs font-semibold text-white hover:bg-white/20 sm:min-h-[34px]"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                {isHi ? 'जांच पर वापस जाएँ' : 'Back to Scanner'}
              </button>
            )}
          </div>
        </div>

        {activeResult && (() => {
          const activeSev = resolveScanSeverity(activeResult);
          return (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] bg-[#FAF7F2] px-5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge level={activeSev.level} language={language} compact />
                <span className="font-semibold text-[#14213D]">
                  {activeResult.scamCategory[language]} ({activeResult.riskScore}/96)
                </span>
              </div>
              <span className="text-[11px] text-[#475569]">{activeSev.guidance[language]}</span>
            </div>
          );
        })()}

        {/* Step 1: The Exact 3 Questions */}
        <div className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-[#14213D]">
              {isHi ? 'चरण 1: क्या हुआ? (इन 3 प्रश्नों का उत्तर चुनें)' : 'Step 1: What happened? (Answer these 3 questions)'}
            </h3>
            <span className="font-mono text-[11px] font-semibold text-[#475569]">
              {isHi ? 'कोई डेटा सर्वर पर नहीं भेजा जाता' : 'Processed locally · Nothing auto-reported'}
            </span>
          </div>

          <div className="space-y-3">
            {EMERGENCY_QUESTIONS.map((q) => {
              const selected = answers[q.key];
              return (
                <div
                  key={q.key}
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-md border p-3.5 transition-colors ${
                    selected
                      ? 'border-[#B91C1C]/45 bg-[#FEF2F2]/75'
                      : 'border-[#D6CFC2] bg-[#FAF8F3]'
                  }`}
                >
                  <div className="flex items-start gap-2.5 sm:max-w-[70%]">
                    <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[#14213D] font-mono text-xs font-bold text-white">
                      {q.number}
                    </span>
                    <p className="text-sm font-semibold text-[#14213D]">
                      {isHi ? q.hi : q.en}
                    </p>
                  </div>

                  <div
                    role="group"
                    aria-label={isHi ? q.hi : q.en}
                    className="inline-flex rounded-md border border-[#D6CFC2] bg-white p-0.5"
                  >
                    <button
                      type="button"
                      aria-pressed={selected}
                      onClick={() => setQuestionAnswer(q.key, true)}
                      className={`min-h-[40px] rounded px-3.5 py-1.5 text-xs font-bold transition-colors sm:min-h-[32px] ${
                        selected
                          ? 'bg-[#B91C1C] text-white'
                          : 'text-[#475569] hover:bg-[#FAF6EE]'
                      }`}
                    >
                      {isHi ? 'हाँ (Yes)' : 'Yes'}
                    </button>
                    <button
                      type="button"
                      aria-pressed={!selected}
                      onClick={() => setQuestionAnswer(q.key, false)}
                      className={`min-h-[40px] rounded px-3.5 py-1.5 text-xs font-bold transition-colors sm:min-h-[32px] ${
                        !selected
                          ? 'bg-[#14213D] text-white'
                          : 'text-[#475569] hover:bg-[#FAF6EE]'
                      }`}
                    >
                      {isHi ? 'नहीं (No)' : 'No'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {hasApkHint && (
            <div className="mt-3 flex items-start gap-2 rounded-md border border-[#D97706]/50 bg-[#FFFBEB] p-3 text-xs text-[#78350F]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#D97706]" />
              <p>
                {isHi
                  ? 'सक्रिय स्कैन में .apk फ़ाइल लिंक मिला है: यदि आपने संदिग्ध लिंक खोला या कोई फ़ाइल डाउनलोड की है, तो कृपया ऊपर प्रश्न 1 में "हाँ" चुनें ताकि डिवाइस/APK सुरक्षा कदम दिख सकें।'
                  : 'Your active scan detected an .apk download link: if you opened that link or downloaded anything, select "Yes" on Question 1 above for device containment steps.'}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Urgent Action Quick Bar (When money transferred or credentials shared) */}
      {(plan.show1930Call || plan.showPortalLink) && (
        <div className="rounded-md border-2 border-[#B91C1C] bg-[#FEF2F2] p-4 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#B91C1C]">
                {isHi ? 'आधिकारिक साइबर धोखाधड़ी सहायता (मैन्युअल संपर्क)' : 'Official Cyber Fraud Channels (Manual Action)'}
              </p>
              <p className="mt-0.5 text-sm font-bold text-[#7F1D1D]">{plan.headline}</p>
              <p className="mt-0.5 text-xs text-[#991B1B]">{plan.summary}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {plan.show1930Call && (
                <a
                  href="tel:1930"
                  className="inline-flex items-center gap-2 rounded-md bg-[#B91C1C] px-4 py-2.5 text-xs font-bold text-white shadow-sm hover:bg-[#991B1B]"
                >
                  <PhoneCall className="h-4 w-4" />
                  {isHi ? '1930 पर कॉल करें' : 'Call 1930 Helpline'}
                </a>
              )}
              {plan.showPortalLink && (
                <a
                  href="https://cybercrime.gov.in"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#B91C1C]/40 bg-white px-4 py-2.5 text-xs font-bold text-[#B91C1C] hover:bg-[#FFF5F5]"
                >
                  https://cybercrime.gov.in
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Step 2: Prioritized Interactive Checklist */}
      <div className="dossier-card bg-[#FFFDF9] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
          <div>
            <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
              {isHi ? 'चरण 2 · आपकी प्राथमिकता चेकलिस्ट' : 'Step 2 · Your Tailored Action Checklist'}
            </p>
            <h3 className="text-base font-bold text-[#14213D]">{plan.headline}</h3>
          </div>

          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1 rounded border border-[#15803D]/35 bg-[#15803D]/10 px-2.5 py-1 font-mono text-xs font-bold text-[#15803D]">
              <ShieldCheck className="h-3.5 w-3.5" />
              {completedCount}/{totalItems} {isHi ? 'पूर्ण' : 'checked'}
            </span>
            {completedCount > 0 && (
              <button
                type="button"
                onClick={() => setCompletedSteps({})}
                className="inline-flex min-h-[40px] items-center gap-1 rounded border border-[#D6CFC2] bg-white px-2.5 py-1 text-xs font-semibold text-[#475569] hover:bg-[#FAF6EE] sm:min-h-[30px]"
              >
                <RotateCcw className="h-3 w-3" />
                {isHi ? 'रीसेट' : 'Clear'}
              </button>
            )}
          </div>
        </div>

        <div className="space-y-4">
          {plan.sections.map((section) => {
            const badgeStyle =
              section.key === 'money'
                ? 'border-[#B91C1C]/40 bg-[#B91C1C]/10 text-[#B91C1C]'
                : section.key === 'credentials'
                  ? 'border-[#D97706]/45 bg-[#D97706]/10 text-[#92400E]'
                  : section.key === 'preventive'
                    ? 'border-[#15803D]/40 bg-[#15803D]/10 text-[#15803D]'
                    : 'border-[#14213D]/30 bg-[#14213D]/10 text-[#14213D]';

            return (
              <div
                key={section.key}
                className="rounded-md border border-[#D6CFC2] bg-white p-4"
              >
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-bold text-[#14213D]">{section.title}</h4>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${badgeStyle}`}
                  >
                    {section.badge}
                  </span>
                </div>

                <ul className="space-y-2">
                  {section.items.map((item) => {
                    const checked = Boolean(completedSteps[item.id]);
                    return (
                      <li key={item.id}>
                        <label
                          className={`flex min-h-[44px] cursor-pointer items-start gap-2.5 rounded border p-2.5 text-xs transition-colors sm:min-h-0 ${
                            checked
                              ? 'border-[#15803D]/35 bg-[#F0FDF4] text-[#14532D]'
                              : 'border-[#EFEAE0] bg-[#FAF8F3] text-[#14213D] hover:border-[#D97706]/40'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleStep(item.id)}
                            className="sr-only"
                          />
                          {checked ? (
                            <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-[#15803D]" />
                          ) : (
                            <Square className="mt-0.5 h-4 w-4 shrink-0 text-[#475569]" />
                          )}
                          <span className={`leading-relaxed ${checked ? 'line-through opacity-80' : 'font-medium'}`}>
                            {item.text}
                          </span>
                        </label>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </div>

        {/* Mandatory Critical Safety Notices */}
        <div className="mt-5 rounded-md border-2 border-[#D97706]/50 bg-[#FFFBEB] p-4">
          <div className="mb-2 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#B45309]" />
            <h4 className="text-xs font-bold uppercase tracking-wider text-[#92400E]">
              {isHi ? 'महत्वपूर्ण सुरक्षा व सीमा सूचनाएँ' : 'Critical Safety & Honest Capability Notices'}
            </h4>
          </div>
          <ul className="space-y-1.5 text-xs leading-relaxed text-[#78350F]">
            {plan.mandatoryWarnings.map((warn) => (
              <li key={warn} className="flex items-start gap-2">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-[#B45309]" />
                <span>{warn}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
