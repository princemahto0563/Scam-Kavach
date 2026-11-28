import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  BookOpenCheck,
  FileText,
  Lock,
  RefreshCw,
  Siren,
} from 'lucide-react';
import type {
  DomainIntelResponse,
  Language,
  RedPenMatch,
  ScanResult,
} from '../../types/scan';
import type {
  DomainIntelLookupMap,
  OcrEvidenceContext,
} from '../../utils/reportKit';
import { pickText, translations } from '../../data/translations';
import { SectionHeading } from '../common/SectionHeading';
import { RubberStampVerdict } from '../verdict/RubberStampVerdict';
import { AnnotatedMessageSheet } from '../annotations/AnnotatedMessageSheet';
import { AnnotationInspector } from '../annotations/AnnotationInspector';
import { UrlAnatomyPanel } from '../url/UrlAnatomyPanel';
import { RiskBreakdownPanel } from './RiskBreakdownPanel';
import { SafetyActionPanel } from './SafetyActionPanel';
import { FamilyAlertSection } from '../share/FamilyAlertSection';
import { ReportKitPanel } from '../reportKit/ReportKitPanel';
import { BlockchainEvidenceCard } from '../blockchain/BlockchainEvidenceCard';

interface InvestigationSectionProps {
  result: ScanResult | null;
  selectedAnnotation: RedPenMatch | null;
  isMobileSheetOpen: boolean;
  language: Language;
  senderLabel?: string;
  ocrEvidence?: OcrEvidenceContext | null;
  domainIntelByUrl?: DomainIntelLookupMap;
  onSelectAnnotation: (match: RedPenMatch) => void;
  onCloseMobileSheet: () => void;
  onGoToAnalyze: () => void;
  onRerunWithBackend?: () => void;
  onAnalyzeSandboxText?: (text: string) => void;
  onDomainIntelLoaded?: (rawUrl: string, intel: DomainIntelResponse) => void;
  onOpenEmergencyMode?: () => void;
}

export const InvestigationSection: React.FC<InvestigationSectionProps> = ({
  result,
  selectedAnnotation,
  isMobileSheetOpen,
  language,
  senderLabel,
  ocrEvidence,
  domainIntelByUrl,
  onSelectAnnotation,
  onCloseMobileSheet,
  onGoToAnalyze,
  onRerunWithBackend,
  onAnalyzeSandboxText,
  onDomainIntelLoaded,
  onOpenEmergencyMode,
}) => {
  const [liveReportDraft, setLiveReportDraft] = useState<string>('');
  if (!result) {
    return (
      <section
        className="w-full min-w-0"
        aria-label={pickText(translations.investigation.sectionTitle, language)}
      >
        <SectionHeading
          eyebrow="SCAM KAVACH REPORT"
          title={pickText(translations.investigation.sectionTitle, language)}
          subtitle={pickText(translations.investigation.sectionSubtitle, language)}
        />

        <div className="rounded-lg border border-dashed border-[#D6CFC2] bg-[#FFFFFF] p-8 text-center sm:p-12">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full border border-[#D6CFC2] bg-[#F1ECE3]">
            <BookOpenCheck className="h-6 w-6 text-[#14213D]" aria-hidden="true" />
          </div>
          <h3 className="font-display text-xl font-bold text-[#14213D]">
            {pickText(translations.investigation.emptyWorkspace.title, language)}
          </h3>
          <p className="mx-auto mt-2 max-w-xl text-sm leading-relaxed text-[#475569]">
            {pickText(translations.investigation.emptyWorkspace.body, language)}
          </p>
          <button
            type="button"
            onClick={onGoToAnalyze}
            className="mt-5 inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-5 py-2 text-sm font-semibold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
          >
            <ArrowLeft className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <span>{pickText(translations.investigation.goToAnalyzeBtn, language)}</span>
          </button>
        </div>
      </section>
    );
  }

  return (
    <section id="investigation-results" className="w-full min-w-0 space-y-6">
      <SectionHeading
        eyebrow="SCAM KAVACH REPORT"
        title={pickText(translations.investigation.sectionTitle, language)}
        subtitle={pickText(translations.investigation.sectionSubtitle, language)}
        actionsRow={
          <div className="no-print flex w-full flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onGoToAnalyze}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{pickText(translations.investigation.backToAnalyzeBtn, language)}</span>
            </button>
            <button
              type="button"
              onClick={() =>
                document.getElementById('scam-report-kit')?.scrollIntoView({ behavior: 'smooth' })
              }
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#14213D] bg-[#14213D] px-3 py-1.5 text-xs font-bold text-white transition-colors hover:bg-[#1E2F55] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
            >
              <FileText className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
              <span>
                {language === 'hi' ? 'इस स्कैम की रिपोर्ट बनाएं' : 'Generate Scam Report'}
              </span>
            </button>
            <button
              type="button"
              onClick={() =>
                document.getElementById('family-alert-share')?.scrollIntoView({ behavior: 'smooth' })
              }
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#D97706] bg-[#FFFBEB] px-3 py-1.5 text-xs font-semibold text-[#14213D] transition-colors hover:bg-[#FEF3C7] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
            >
              <span>{pickText(translations.familyAlert.jumpBtn, language)}</span>
            </button>
            {onOpenEmergencyMode && (
              <button
                type="button"
                onClick={onOpenEmergencyMode}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded border border-[#B91C1C] bg-[#FEF2F2] px-3 py-1.5 text-xs font-bold text-[#B91C1C] transition-colors hover:bg-[#FEE2E2] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] sm:min-h-[36px]"
              >
                <Siren className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {language === 'hi'
                    ? 'मैंने लिंक खोला या पैसे भेज दिए। अब क्या करूँ?'
                    : 'I clicked or paid. What should I do?'}
                </span>
              </button>
            )}
            <span className="inline-flex min-h-[36px] items-center gap-1.5 rounded border border-[#15803D]/35 bg-[#F0FDF4] px-2.5 py-1 font-mono text-[11px] font-medium text-[#15803D]">
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{pickText(translations.investigation.zeroFetchBadge, language)}</span>
            </span>
          </div>
        }
      />

      {/* Fallback Warning Banner if Backend was unreachable during this scan */}
      {result.analysisSource === 'local_fallback' && (
        <div
          role="status"
          className="flex flex-col gap-3 rounded-lg border border-[#B45309]/45 bg-[#FFFBEB] px-4 py-3 text-xs text-[#14213D] sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" aria-hidden="true" />
            <p className="leading-relaxed">
              {pickText(translations.breakdown.fallbackReportNotice, language)}
            </p>
          </div>
          {onRerunWithBackend && (
            <button
              type="button"
              onClick={onRerunWithBackend}
              className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded border border-[#14213D] bg-[#FFFFFF] px-3 py-1.5 font-semibold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-[#D97706] sm:min-h-[34px]"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{pickText(translations.backendStatus.rerunLiveBtn, language)}</span>
            </button>
          )}
        </div>
      )}

      {/* 1. Overall Verdict & Heuristic Risk Score */}
      <RubberStampVerdict result={result} language={language} />

      {/* 2 & 3. Red-Pen Annotated Message Sheet + Margin Note Explanations */}
      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-7">
          <AnnotatedMessageSheet
            inputText={result.input}
            annotations={result.annotations}
            selectedId={selectedAnnotation?.id ?? null}
            language={language}
            senderLabel={senderLabel}
            onSelectAnnotation={onSelectAnnotation}
          />
        </div>
        <div className="min-w-0 lg:col-span-5">
          <AnnotationInspector
            annotations={result.annotations}
            selectedAnnotation={selectedAnnotation}
            isMobileSheetOpen={isMobileSheetOpen}
            language={language}
            onSelectAnnotation={onSelectAnnotation}
            onCloseMobileSheet={onCloseMobileSheet}
          />
        </div>
      </div>

      {/* 4. URL Anatomy & Domain Comparison */}
      <UrlAnatomyPanel
        urls={result.urlAnatomyList}
        language={language}
        onAnalyzeSandboxText={onAnalyzeSandboxText}
        onDomainIntelLoaded={onDomainIntelLoaded}
      />

      {/* 5 & 6. Rule-Based Risk Breakdown & Pending ML Integration Status */}
      <RiskBreakdownPanel result={result} language={language} />

      {/* 7. Report Kit / Evidence Pack (Local Browser PDF & Complaint Draft) */}
      <ReportKitPanel
        key={result.id}
        result={result}
        language={language}
        ocrEvidence={ocrEvidence}
        domainIntelByUrl={domainIntelByUrl}
        onOpenEmergencyMode={onOpenEmergencyMode}
        onComplaintDraftChange={setLiveReportDraft}
      />

      {/* 8. Privacy-Preserving Blockchain Evidence Integrity Verification (Polygon Amoy) */}
      <BlockchainEvidenceCard
        key={`chain-${result.id}`}
        result={result}
        language={language}
        complaintDraftText={liveReportDraft}
        ocrEvidence={ocrEvidence}
        sectionId="blockchain-evidence-verification"
      />

      {/* 9. Family Alert: One-Tap Share Warning Card */}
      <FamilyAlertSection key={`family-${result.id}`} result={result} language={language} />

      {/* 9. Recommended Safety Next Steps & Official Reporting Channels */}
      <SafetyActionPanel
        language={language}
        onOpenEmergencyMode={onOpenEmergencyMode}
      />
    </section>
  );
};
