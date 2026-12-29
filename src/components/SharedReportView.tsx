import { ArrowRight, CalendarClock, Globe2, ShieldCheck } from 'lucide-react';
import type { ShareReportSummary } from '../engine/shareLink';
import type { FindingSeverity } from '../engine/types';

export interface SharedReportViewProps {
  /** Redacted summary from parseShareLink().summary */
  summary: ShareReportSummary;
  /** ISO expiry from parseShareLink().expiresAt, if available */
  expiresAt?: string;
  /** True when parseShareLink() reported the link as expired */
  expired?: boolean;
  /** Called when the visitor wants to run their own free scan */
  onScanOwnSite: () => void;
}

function gradeTileClass(grade: string): string {
  if (grade.startsWith('A')) return 'bg-[#f0fdf4] text-[#15803d] ring-[#bbf7d0]';
  if (grade.startsWith('B')) return 'bg-[#eff4ff] text-[#1d4ed8] ring-[#bfdbfe]';
  if (grade.startsWith('C')) return 'bg-[#fffbeb] text-[#b45309] ring-[#fde68a]';
  return 'bg-[#fef2f2] text-[#b91c1c] ring-[#fecaca]';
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

export function SharedReportView({
  summary,
  expiresAt,
  expired = false,
  onScanOwnSite,
}: SharedReportViewProps) {
  const reportDate = formatDate(summary.date);
  const expiryDate = formatDate(expiresAt);
  const score = Math.min(100, Math.max(0, Math.round(summary.score)));

  return (
    <section className="mx-auto w-full max-w-[640px] px-1 py-6 sm:py-10">
      <div className="overflow-hidden rounded-3xl border border-[#e2e8f0] bg-white shadow-[0_24px_60px_rgba(15,23,42,0.10)]">
        <div className="border-b border-[#eef2f7] bg-gradient-to-r from-[#eff4ff] to-white px-5 py-4 sm:px-7">
          <p className="flex items-center gap-2 text-[12.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">
            <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
            Shared report
          </p>
          <p className="mt-1 text-[13.5px] leading-snug text-[#64748b]">
            Shared summary — redacted{expiryDate ? `, expires ${expiryDate}` : ''}. Only the
            domain, grade, score and top finding titles are included; no headers, secrets or
            raw data.
          </p>
        </div>

        <div className="px-5 py-6 sm:px-7">
          {expired && (
            <p
              role="alert"
              className="mb-5 rounded-xl bg-[#fffbeb] px-4 py-3 text-[14px] font-medium leading-snug text-[#b45309] ring-1 ring-[#fde68a]"
            >
              This report link has expired{expiryDate ? ` (${expiryDate})` : ''}. The summary
              below is shown for reference only — run a fresh scan for current results.
            </p>
          )}

          <div className="flex flex-wrap items-center gap-4">
            <div
              className={`grid h-[76px] w-[76px] shrink-0 place-items-center rounded-2xl text-[34px] font-bold ring-1 ${gradeTileClass(summary.grade)}`}
              aria-label={`Overall grade ${summary.grade || 'unknown'}`}
            >
              {summary.grade || '—'}
            </div>
            <div className="min-w-0 flex-1 basis-44">
              <h1 className="flex min-w-0 items-center gap-2 text-[20px] font-bold tracking-tight text-[#0f172a] sm:text-[22px]">
                <Globe2 className="h-5 w-5 shrink-0 text-[#1d4ed8]" aria-hidden="true" />
                <span className="truncate">{summary.domain || 'Shared website'}</span>
              </h1>
              <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13.5px] text-[#64748b]">
                <span>
                  Score{' '}
                  <strong className="font-bold tabular-nums text-[#0f172a]">{score}</strong>
                  {' / 100'}
                </span>
                {reportDate && (
                  <span className="inline-flex items-center gap-1">
                    <CalendarClock className="h-3.5 w-3.5" aria-hidden="true" />
                    {reportDate}
                  </span>
                )}
              </p>
            </div>
          </div>

          <div
            className="mt-5 h-2 overflow-hidden rounded-full bg-[#eef2f7]"
            role="progressbar"
            aria-valuenow={score}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={`Score ${score} out of 100`}
          >
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#2563eb] to-[#0284c7]"
              style={{ width: `${score}%` }}
            />
          </div>

          <h2 className="mt-7 text-[13px] font-bold uppercase tracking-[0.08em] text-[#64748b]">
            Top findings
          </h2>
          {summary.topFindings.length > 0 ? (
            <ul className="mt-3 divide-y divide-[#eef2f7] rounded-2xl border border-[#eef2f7]">
              {summary.topFindings.map((finding, index) => (
                <li
                  key={`${finding.title}-${index}`}
                  className="flex min-w-0 items-center gap-3 px-4 py-3.5"
                >
                  <span
                    className={`shrink-0 rounded-full px-2.5 py-0.5 text-[11.5px] font-bold uppercase tracking-wide ring-1 ${SEVERITY_PILL[finding.severity]}`}
                  >
                    {finding.severity}
                  </span>
                  <span className="min-w-0 flex-1 text-[14.5px] font-medium leading-snug text-[#0f172a]">
                    {finding.title}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3 rounded-2xl border border-[#eef2f7] bg-[#f8fafc] px-4 py-3.5 text-[14px] text-[#475569]">
              No top findings were included in this shared summary.
            </p>
          )}

          <button
            type="button"
            onClick={onScanOwnSite}
            className="mt-7 inline-flex min-h-[52px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-gradient-to-b from-[#2563eb] to-[#1d4ed8] px-6 text-[15.5px] font-semibold text-white shadow-[0_12px_28px_rgba(29,78,216,0.32)] transition hover:from-[#1d4ed8] hover:to-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px"
          >
            Scan your own website free
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </button>
          <p className="mt-3 text-center text-[13px] leading-snug text-[#64748b]">
            Free quick scan — grade A–F in seconds, exact fixes, no signup, nothing stored.
          </p>
        </div>
      </div>
    </section>
  );
}
