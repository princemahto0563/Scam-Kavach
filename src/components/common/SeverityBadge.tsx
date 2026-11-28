import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  HelpCircle,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import type { Language, SeverityLevel } from '../../types/scan';
import { pickText } from '../../data/translations';
import { SEVERITY_COPY } from '../../utils/riskSeverity';

interface SeverityBadgeProps {
  level: SeverityLevel;
  language: Language;
  compact?: boolean;
  className?: string;
}

const SEVERITY_STYLE: Record<
  SeverityLevel,
  {
    icon: React.ElementType;
    classes: string;
  }
> = {
  HIGH: {
    icon: AlertOctagon,
    classes: 'border-[#B91C1C] bg-[#FEF2F2] text-[#991B1B]',
  },
  MEDIUM: {
    icon: AlertTriangle,
    classes: 'border-[#B45309] bg-[#FFFBEB] text-[#92400E]',
  },
  LOW: {
    icon: ShieldCheck,
    classes: 'border-[#15803D] bg-[#F0FDF4] text-[#166534]',
  },
  UNKNOWN: {
    icon: HelpCircle,
    classes: 'border-[#475569] bg-[#F1ECE3] text-[#1E293B]',
  },
  UNAVAILABLE: {
    icon: WifiOff,
    classes: 'border-[#64748B] bg-[#F8FAFC] text-[#334155]',
  },
};

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({
  level,
  language,
  compact = false,
  className = '',
}) => {
  const { icon: Icon, classes } = SEVERITY_STYLE[level];
  const label = pickText(SEVERITY_COPY[level].label, language);

  return (
    <span
      role="status"
      aria-label={label}
      data-severity-level={level}
      className={`inline-flex items-center gap-1.5 rounded border font-mono font-bold tracking-wide ${
        compact ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-1 text-xs'
      } ${classes} ${className}`}
    >
      <Icon className={compact ? 'h-3 w-3 shrink-0' : 'h-3.5 w-3.5 shrink-0'} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
};
