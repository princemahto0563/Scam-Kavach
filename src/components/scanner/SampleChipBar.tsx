import React from 'react';
import type { Language, SampleMessage } from '../../types/scan';
import { pickText, translations } from '../../data/translations';

interface SampleChipBarProps {
  samples: SampleMessage[];
  activeSampleId?: string;
  language: Language;
  onSelectSample: (sample: SampleMessage) => void;
}

export const SampleChipBar: React.FC<SampleChipBarProps> = ({
  samples,
  activeSampleId,
  language,
  onSelectSample,
}) => {
  return (
    <div className="mt-4">
      <p className="mb-2 text-xs font-semibold tracking-wide text-[#475569]">
        {pickText(translations.hero.sampleHeading, language)}
      </p>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Synthetic sample scam messages">
        {samples.map((sample) => {
          const isActive = activeSampleId === sample.id;
          return (
            <button
              key={sample.id}
              type="button"
              onClick={() => onSelectSample(sample)}
              aria-pressed={isActive}
              className={`min-h-[38px] rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] ${
                isActive
                  ? 'border-[#D97706] bg-[#FFFBEB] text-[#14213D] underline decoration-[#D97706] decoration-2 underline-offset-4'
                  : 'border-[#D6CFC2] bg-[#FFFFFF] text-[#14213D] hover:border-[#14213D] hover:bg-[#F1ECE3]'
              }`}
            >
              {pickText(sample.chipLabel, language)}
            </button>
          );
        })}
      </div>
    </div>
  );
};
