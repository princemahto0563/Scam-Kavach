import React from 'react';
import { MessageSquare, PenLine } from 'lucide-react';
import type { Language, RedPenMatch } from '../../types/scan';
import { pickText, translations } from '../../data/translations';

interface AnnotatedMessageSheetProps {
  inputText: string;
  annotations: RedPenMatch[];
  selectedId: string | null;
  language: Language;
  senderLabel?: string;
  onSelectAnnotation: (match: RedPenMatch) => void;
}

export const AnnotatedMessageSheet: React.FC<AnnotatedMessageSheetProps> = ({
  inputText,
  annotations,
  selectedId,
  language,
  senderLabel,
  onSelectAnnotation,
}) => {
  const segments: React.ReactNode[] = [];
  let cursor = 0;

  annotations.forEach((ann) => {
    if (ann.startIndex > cursor) {
      segments.push(
        <span key={`plain-${cursor}`}>{inputText.slice(cursor, ann.startIndex)}</span>
      );
    }

    const isSelected = selectedId === ann.id;
    segments.push(
      <button
        key={ann.id}
        type="button"
        onClick={() => onSelectAnnotation(ann)}
        aria-expanded={isSelected}
        aria-controls="scam-kavach-annotation-inspector"
        aria-label={`${pickText(ann.categoryLabel, language)}: ${ann.phrase}`}
        className={`red-pen-mark inline cursor-pointer rounded-xs px-0.5 text-left font-medium text-[#14213D] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#B91C1C] ${
          isSelected ? 'red-pen-mark-active' : ''
        }`}
      >
        <span>{inputText.slice(ann.startIndex, ann.endIndex)}</span>
        <sup className="ml-0.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#B91C1C] px-1 font-mono text-[10px] font-bold text-[#FFFFFF]">
          {ann.indexNumber}
        </sup>
      </button>
    );

    cursor = ann.endIndex;
  });

  if (cursor < inputText.length) {
    segments.push(<span key={`plain-end`}>{inputText.slice(cursor)}</span>);
  }

  return (
    <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] shadow-xs">
      {/* Answer-sheet top bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] bg-[#F1ECE3] px-4 py-3">
        <div className="flex items-center gap-2">
          <PenLine className="h-4 w-4 text-[#B91C1C]" aria-hidden="true" />
          <h3 className="font-display text-sm font-bold text-[#14213D]">
            {pickText(translations.investigation.sheetHeader, language)}
          </h3>
        </div>
        <span className="font-mono text-[11px] font-semibold text-[#B91C1C]">
          {annotations.length}{' '}
          {language === 'hi'
            ? 'लाल कलम निशान'
            : annotations.length === 1
              ? 'red-pen mark'
              : 'red-pen marks'}
        </span>
      </div>

      {/* Notebook margin & Phone-message container */}
      <div className="relative p-4 sm:p-5">
        <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4 sm:p-5">
          {/* Phone SMS / Message header */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#D6CFC2] pb-2.5 text-xs text-[#475569]">
            <div className="flex min-w-0 items-center gap-2">
              <MessageSquare className="h-3.5 w-3.5 shrink-0 text-[#14213D]" aria-hidden="true" />
              <span className="min-w-0 break-words font-semibold text-[#14213D]">
                {senderLabel ?? pickText(translations.investigation.senderCaption, language)}
              </span>
            </div>
            <span className="shrink-0 font-mono text-[11px]">
              {language === 'hi' ? 'गैर-क्लिक करने योग्य' : 'Plain Text · Non-Clickable'}
            </span>
          </div>

          {/* Red notebook left margin line + checked message body */}
          <div className="answer-sheet-lines relative border-l-2 border-[#B91C1C]/45 pl-3.5 sm:pl-4">
            <p className="text-[15px] leading-8 text-[#14213D] [overflow-wrap:anywhere] sm:text-base sm:leading-8">
              {segments}
            </p>
          </div>
        </div>

        <p className="mt-3 text-xs leading-relaxed text-[#475569]">
          {annotations.length > 0
            ? pickText(translations.investigation.tapHint, language)
            : pickText(translations.investigation.cleanMessageNote, language)}
        </p>

        {/* Quick mark index pills for rapid keyboard or mobile selection */}
        {annotations.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Red-pen mark index">
            {annotations.map((ann) => {
              const active = selectedId === ann.id;
              return (
                <button
                  key={`pill-${ann.id}`}
                  type="button"
                  onClick={() => onSelectAnnotation(ann)}
                  aria-pressed={active}
                  className={`inline-flex min-h-[40px] items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-[#B91C1C] sm:min-h-[34px] ${
                    active
                      ? 'border-[#B91C1C] bg-[#FEF2F2] font-semibold text-[#B91C1C]'
                      : 'border-[#D6CFC2] bg-[#FFFFFF] text-[#14213D] hover:border-[#B91C1C]/60'
                  }`}
                >
                  <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-[#B91C1C] font-mono text-[10px] font-bold text-[#FFFFFF]">
                    {ann.indexNumber}
                  </span>
                  <span>{pickText(ann.categoryLabel, language)}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
