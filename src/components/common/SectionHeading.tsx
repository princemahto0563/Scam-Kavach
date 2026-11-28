import React from 'react';

interface SectionHeadingProps {
  eyebrow?: string;
  title: string;
  subtitle?: string;
  rightSlot?: React.ReactNode;
  actionsRow?: React.ReactNode;
  stackActions?: boolean;
}

export const SectionHeading: React.FC<SectionHeadingProps> = ({
  eyebrow,
  title,
  subtitle,
  rightSlot,
  actionsRow,
  stackActions = false,
}) => {
  const rowLayoutClass = stackActions
    ? ''
    : 'md:flex-row md:flex-wrap md:items-end md:justify-between';

  return (
    <div className="mb-6 w-full min-w-0 border-b border-[#D6CFC2] pb-4">
      <div className={`flex flex-col gap-3 ${rowLayoutClass}`}>
        <div
          className={`w-full min-w-0 ${
            stackActions ? '' : 'md:flex-[1_1_20rem] md:min-w-[18rem]'
          }`}
        >
          {eyebrow && (
            <p className="mb-1 font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-[#B45309]">
              {eyebrow}
            </p>
          )}
          <h2 className="font-display text-2xl font-bold tracking-tight text-[#14213D] sm:text-3xl">
            {title}
          </h2>
          {subtitle && (
            <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-[#475569]">{subtitle}</p>
          )}
        </div>
        {rightSlot && (
          <div
            className={`w-full min-w-0 max-w-full ${
              stackActions ? '' : 'md:w-auto md:max-w-[50%]'
            }`}
          >
            {rightSlot}
          </div>
        )}
      </div>
      {actionsRow && <div className="mt-4 w-full min-w-0">{actionsRow}</div>}
    </div>
  );
};
