import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { Language, RiskLevel } from '../../types/scan';
import { translations, pickText } from '../../data/translations';

interface RiskBadgeProps {
  verdict: RiskLevel;
  language: Language;
  className?: string;
  unverifiedFallback?: boolean;
  unverifiedSafeLabel?: boolean;
}

const VERDICT_STYLES: Record<
  RiskLevel,
  {
    icon: React.ElementType;
    classes: string;
  }
> = {
  DANGEROUS: {
    icon: AlertOctagon,
    classes: 'bg-[#FEF2F2] text-[#991B1B] border-[#B91C1C]',
  },
  SUSPICIOUS: {
    icon: AlertTriangle,
    classes: 'bg-[#FFFBEB] text-[#92400E] border-[#B45309]',
  },
  SAFE: {
    icon: CheckCircle2,
    classes: 'bg-[#F0FDF4] text-[#166534] border-[#15803D]',
  },
};

export const RiskBadge: React.FC<RiskBadgeProps> = ({
  verdict,
  language,
  className = '',
  unverifiedFallback = false,
  unverifiedSafeLabel = false,
}) => {
  const showUnverifiedOffline =
    (unverifiedFallback && verdict === 'SAFE') ||
    (unverifiedSafeLabel && verdict !== 'DANGEROUS');
  const effectiveKey: RiskLevel = showUnverifiedOffline ? 'SUSPICIOUS' : verdict;
  const { icon: Icon, classes } = VERDICT_STYLES[effectiveKey];
  const label = showUnverifiedOffline
    ? pickText(translations.verdict.unverifiedOffline, language)
    : pickText(translations.verdict.labels[verdict], language);

  return (
    <span
      role="status"
      aria-label={label}
      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-semibold tracking-wide ${classes} ${className}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
};
