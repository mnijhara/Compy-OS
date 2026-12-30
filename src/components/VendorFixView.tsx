import { useState } from 'react';
import { CalendarClock, Check, CheckCircle2, Copy, Globe2, ShieldCheck } from 'lucide-react';
import type { VendorFixAssignment } from '../engine/vendorLink';
import type { FindingSeverity } from '../engine/types';

export interface VendorFixViewProps {
  /** Assignment decoded from the vendor link. */
  assignment: VendorFixAssignment;
  /** True when the link has expired — shown honestly, fix details still readable. */
  expired?: boolean;
  /** Called when the vendor/IT head wants to rescan to confirm the fix. */
  onRescan: () => void;
}

const SEVERITY_PILL: Record<FindingSeverity, string> = {
  critical: 'bg-[#fef2f2] text-[#b91c1c] ring-[#fecaca]',
  high: 'bg-[#fff7ed] text-[#c2410c] ring-[#fed7aa]',
  medium: 'bg-[#fffbeb] text-[#b45309] ring-[#fde68a]',
  low: 'bg-[#f1f5f9] text-[#475569] ring-[#e2e8f0]',
};

function formatDate(iso: string | undefined): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return null;
  return new Intl.DateTimeFormat('en-IN', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(new Date(parsed));
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * No-login vendor fix page. The vendor opens the link the IT head sent,
 * copies the exact record, applies it, and marks it done. The fix is
 * closed only when a rescan confirms it — marking done never closes it.
 */
export function VendorFixView({ assignment, expired = false, onRescan }: VendorFixViewProps) {
  const [done, setDone] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const due = formatDate(assignment.dueDate);
  const severity = (assignment.severity ?? 'medium') as FindingSeverity;
  const doneMessage = `Done: ${assignment.title} for ${assignment.domain} — please rescan to confirm`;

  const handleCopy = async (key: string, text: string) => {
    if (await copyText(text)) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 2500);
    }
  };

  return (
    <section className="mx-auto w-full max-w-[640px] px-1 py-8 sm:py-12" aria-label="Vendor fix">
      <div className="overflow-hidden rounded-3xl border border-[#e2e8f0] bg-white shadow-[0_24px_60px_rgba(15,23,42,0.10)]">
        <div className="border-b border-[#eef2f7] bg-gradient-to-r from-[#eff4ff] to-white px-5 py-5 sm:px-7">
          <p className="flex items-center gap-2 text-[12.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" /> Comply OS · Fix request
          </p>
          <h1 className="mt-2 text-[24px] font-bold leading-tight tracking-[-0.02em] text-[#0f172a] sm:text-[28px]">
            {assignment.vendorName ? `Hello ${assignment.vendorName},` : 'Hello,'} one fix
            {assignment.assignedBy ? ` from ${assignment.assignedBy}` : ''}
          </h1>
          <p className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[14.5px] leading-relaxed text-[#475569]">
            <span className="inline-flex min-w-0 items-center gap-1.5 font-semibold text-[#0f172a]">
              <Globe2 className="h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />
              <span className="truncate">{assignment.domain}</span>
            </span>
            <span>No login needed. Apply the fix below, then mark it done.</span>
          </p>
          {due && (
            <p className="mt-2 inline-flex items-center gap-1.5 rounded-full bg-white px-3 py-1 text-[13px] font-semibold text-[#334155] ring-1 ring-[#e2e8f0]">
              <CalendarClock className="h-3.5 w-3.5 text-[#1d4ed8]" aria-hidden="true" />
              Due {due}
            </p>
          )}
        </div>

        <div className="px-5 py-5 sm:px-7 sm:py-6">
          {expired && (
            <p role="alert" className="mb-4 rounded-xl bg-[#fffbeb] px-4 py-3 text-[14px] font-medium leading-relaxed text-[#92400e] ring-1 ring-[#fde68a]">
              This link has expired. The fix below is still readable, but please ask the IT
              head to send a fresh link so the rescan is tracked against the right request.
            </p>
          )}

          <div className="flex flex-wrap items-start gap-3">
            <h2 className="min-w-0 flex-1 text-[19px] font-bold leading-snug tracking-tight text-[#0f172a]">
              {assignment.title}
            </h2>
            <span
              className={`shrink-0 rounded-full px-2.5 py-1 text-[12px] font-bold capitalize ring-1 ${SEVERITY_PILL[severity] ?? SEVERITY_PILL.medium}`}
            >
              {severity}
            </span>
          </div>

          {assignment.fixRecord && (
            <div className="mt-4">
              <p className="text-[13px] font-bold uppercase tracking-[0.06em] text-[#64748b]">
                Exact record to add
              </p>
              <div className="mt-2 overflow-hidden rounded-xl border border-[#e2e8f0] bg-[#0f172a]">
                <pre className="overflow-x-auto whitespace-pre-wrap break-all px-4 py-3.5 font-mono text-[13.5px] leading-relaxed text-[#e2e8f0]">
                  {assignment.fixRecord}
                </pre>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('record', assignment.fixRecord ?? '')}
                className="mt-2 inline-flex min-h-[48px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-[#dbe3ee] bg-white px-5 text-[15px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 sm:w-auto"
              >
                {copiedKey === 'record' ? (
                  <>
                    <Check className="h-4 w-4 text-[#15803d]" aria-hidden="true" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" aria-hidden="true" /> Copy record
                  </>
                )}
              </button>
            </div>
          )}

          {assignment.remediation && (
            <div className="mt-5">
              <p className="text-[13px] font-bold uppercase tracking-[0.06em] text-[#64748b]">
                How to apply it
              </p>
              <p className="mt-2 whitespace-pre-line text-[15px] leading-relaxed text-[#334155]">
                {assignment.remediation}
              </p>
            </div>
          )}

          {!done ? (
            <button
              type="button"
              onClick={() => setDone(true)}
              className="mt-6 inline-flex min-h-[52px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-6 text-[15.5px] font-semibold text-white shadow-[0_12px_28px_rgba(29,78,216,0.28)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px"
            >
              <CheckCircle2 className="h-5 w-5" aria-hidden="true" /> Mark as done
            </button>
          ) : (
            <div className="mt-6 rounded-2xl border border-[#bbf7d0] bg-[#f0fdf4] px-4 py-4 sm:px-5">
              <p className="flex items-center gap-2 text-[16px] font-bold text-[#15803d]">
                <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" /> Marked as done
              </p>
              <p className="mt-1.5 text-[14.5px] leading-relaxed text-[#334155]">
                Send this message to the IT head. The fix is closed only when a rescan
                confirms it — marking done here does not close it by itself.
              </p>
              <div className="mt-3 rounded-xl border border-[#e2e8f0] bg-white px-4 py-3 text-[14.5px] font-medium leading-relaxed text-[#0f172a]">
                {doneMessage}
              </div>
              <div className="mt-3 flex flex-col gap-2 sm:flex-row">
                <button
                  type="button"
                  onClick={() => void handleCopy('done', doneMessage)}
                  className="inline-flex min-h-[48px] flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl border border-[#dbe3ee] bg-white px-5 text-[15px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
                >
                  {copiedKey === 'done' ? (
                    <>
                      <Check className="h-4 w-4 text-[#15803d]" aria-hidden="true" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4" aria-hidden="true" /> Copy message
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={onRescan}
                  className="inline-flex min-h-[48px] flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-5 text-[15px] font-semibold text-white transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35"
                >
                  Rescan to confirm
                </button>
              </div>
            </div>
          )}

          <p className="mt-5 text-center text-[13px] leading-relaxed text-[#64748b]">
            This page shows only this one fix for {assignment.domain}. Nothing here needs an
            account, and no other findings are shared.
          </p>
        </div>
      </div>
    </section>
  );
}
