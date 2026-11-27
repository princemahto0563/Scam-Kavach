import React, { useEffect, useRef } from 'react';
import { ChevronLeft, ChevronRight, PenLine, ShieldAlert, X } from 'lucide-react';
import type { Language, RedPenMatch } from '../../types/scan';
import { pickText, translations } from '../../data/translations';

interface AnnotationInspectorProps {
  annotations: RedPenMatch[];
  selectedAnnotation: RedPenMatch | null;
  isMobileSheetOpen: boolean;
  language: Language;
  onSelectAnnotation: (match: RedPenMatch) => void;
  onCloseMobileSheet: () => void;
}

export const AnnotationInspector: React.FC<AnnotationInspectorProps> = ({
  annotations,
  selectedAnnotation,
  isMobileSheetOpen,
  language,
  onSelectAnnotation,
  onCloseMobileSheet,
}) => {
  const mobileCloseBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!isMobileSheetOpen) return;
    mobileCloseBtnRef.current?.focus();
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseMobileSheet();
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [isMobileSheetOpen, onCloseMobileSheet]);

  const currentIdx = selectedAnnotation
    ? annotations.findIndex((a) => a.id === selectedAnnotation.id)
    : -1;

  const goPrev = () => {
    if (annotations.length === 0) return;
    const prevIdx = currentIdx <= 0 ? annotations.length - 1 : currentIdx - 1;
    onSelectAnnotation(annotations[prevIdx]);
  };

  const goNext = () => {
    if (annotations.length === 0) return;
    const nextIdx = currentIdx >= annotations.length - 1 ? 0 : currentIdx + 1;
    onSelectAnnotation(annotations[nextIdx]);
  };

  const renderCardBody = (showCloseButton: boolean) => {
    if (!selectedAnnotation) {
      return (
        <div className="p-5 text-center sm:text-left">
          <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-[#D6CFC2] bg-[#F1ECE3] sm:mx-0">
            <PenLine className="h-5 w-5 text-[#B91C1C]" aria-hidden="true" />
          </div>
          <h4 className="font-display text-base font-bold text-[#14213D]">
            {pickText(translations.investigation.inspector.emptyTitle, language)}
          </h4>
          <p className="mt-1.5 text-sm leading-relaxed text-[#475569]">
            {pickText(translations.investigation.inspector.emptyBody, language)}
          </p>
        </div>
      );
    }

    return (
      <div className="p-4 sm:p-5">
        {/* Header with mark number & prev/next controls */}
        <div className="flex items-center justify-between gap-2 border-b border-[#D6CFC2] pb-3">
          <div className="flex items-center gap-2">
            <span className="inline-flex h-6 w-6 items-center justify-center rounded-full bg-[#B91C1C] font-mono text-xs font-bold text-[#FFFFFF]">
              {selectedAnnotation.indexNumber}
            </span>
            <div>
              <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#B91C1C]">
                {pickText(translations.investigation.inspector.title, language)}
              </p>
              <p className="text-sm font-bold text-[#14213D]">
                {pickText(selectedAnnotation.categoryLabel, language)}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1">
            {annotations.length > 1 && (
              <>
                <span className="mr-1 font-mono text-[11px] font-semibold tabular-nums text-[#475569]">
                  {currentIdx + 1}/{annotations.length}
                </span>
                <button
                  type="button"
                  onClick={goPrev}
                  aria-label={pickText(translations.investigation.inspector.prevMark, language)}
                  className="inline-flex h-9 w-9 items-center justify-center rounded border border-[#D6CFC2] bg-[#FAF7F2] text-[#14213D] hover:border-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706]"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  onClick={goNext}
                  aria-label={pickText(translations.investigation.inspector.nextMark, language)}
                  className="inline-flex h-9 w-9 items-center justify-center rounded border border-[#D6CFC2] bg-[#FAF7F2] text-[#14213D] hover:border-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706]"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </>
            )}
            {showCloseButton && (
              <button
                ref={mobileCloseBtnRef}
                type="button"
                onClick={onCloseMobileSheet}
                aria-label={pickText(translations.investigation.inspector.close, language)}
                className="ml-1 inline-flex h-9 w-9 items-center justify-center rounded border border-[#D6CFC2] bg-[#FAF7F2] text-[#14213D] hover:border-[#14213D] focus-visible:outline-2 focus-visible:outline-[#D97706]"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>

        {/* 5 structured inspection details */}
        <dl className="mt-4 space-y-3 text-sm">
          <div>
            <dt className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(translations.investigation.inspector.phrase, language)}
            </dt>
            <dd className="mt-1 rounded border border-[#B91C1C]/35 bg-[#FEF2F2] px-2.5 py-1.5 font-mono text-xs break-all text-[#991B1B]">
              "{selectedAnnotation.phrase}"
            </dd>
          </div>

          <div>
            <dt className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(translations.investigation.inspector.why, language)}
            </dt>
            <dd className="mt-1 leading-relaxed text-[#14213D]">
              {pickText(selectedAnnotation.whySuspicious, language)}
            </dd>
          </div>

          <div>
            <dt className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
              {pickText(translations.investigation.inspector.impact, language)}
            </dt>
            <dd className="mt-1 leading-relaxed text-[#475569]">
              {pickText(selectedAnnotation.potentialImpact, language)}
            </dd>
          </div>

          <div className="rounded-md border border-[#15803D]/35 bg-[#F0FDF4] p-3">
            <dt className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#15803D]">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{pickText(translations.investigation.inspector.action, language)}</span>
            </dt>
            <dd className="mt-1 text-xs font-medium leading-relaxed text-[#14213D] sm:text-sm">
              {pickText(selectedAnnotation.recommendedAction, language)}
            </dd>
          </div>
        </dl>
      </div>
    );
  };

  return (
    <>
      {/* Desktop & Inline Persistent Margin Inspector */}
      <aside
        id="scam-kavach-annotation-inspector"
        aria-live="polite"
        className="rounded-lg border border-[#B91C1C]/40 bg-[#FFFFFF] shadow-xs lg:sticky lg:top-20"
      >
        {renderCardBody(false)}
      </aside>

      {/* Mobile Bottom Sheet Disclosure when a red-pen mark is tapped on smaller screens */}
      {isMobileSheetOpen && selectedAnnotation && (
        <div
          className="fixed inset-0 z-50 flex items-end bg-[#14213D]/45 lg:hidden"
          onClick={onCloseMobileSheet}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={pickText(translations.investigation.inspector.title, language)}
            onClick={(e) => e.stopPropagation()}
            className="max-h-[82vh] w-full overflow-y-auto rounded-t-xl border-t-2 border-[#B91C1C] bg-[#FFFFFF] pb-6 shadow-xl"
          >
            <div className="mx-auto mt-2.5 h-1 w-10 rounded-full bg-[#D6CFC2]" />
            {renderCardBody(true)}
          </div>
        </div>
      )}
    </>
  );
};
