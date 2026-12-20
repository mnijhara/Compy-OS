import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Info,
  ShieldAlert,
  Activity,
  XOctagon,
} from 'lucide-react';
import type { FindingCategory, FindingSeverity, GateVerdict } from '../engine/types';

export function SeverityText({ severity }: { severity: FindingSeverity }) {
  switch (severity) {
    case 'critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#DC2626] whitespace-nowrap">
          <AlertOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Critical
        </span>
      );
    case 'high':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#C2410C] whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          High
        </span>
      );
    case 'medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#B45309] whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Medium
        </span>
      );
    case 'low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#475569] whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Low
        </span>
      );
  }
}

export function CategoryText({ category }: { category: FindingCategory }) {
  if (category === 'security') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#334155] whitespace-nowrap">
        <ShieldAlert className="h-3.5 w-3.5 text-[#1D4ED8] shrink-0" aria-hidden="true" />
        Security
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#334155] whitespace-nowrap">
      <Activity className="h-3.5 w-3.5 text-[#0F766E] shrink-0" aria-hidden="true" />
      Disruption
    </span>
  );
}

export function VerdictText({ verdict }: { verdict: GateVerdict }) {
  if (verdict === 'block') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#DC2626] whitespace-nowrap">
        <XOctagon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        Block Rollout
      </span>
    );
  }
  if (verdict === 'warn') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#B45309] whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        Pass with Warnings
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#16A34A] whitespace-nowrap">
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      Pass Rollout
    </span>
  );
}
