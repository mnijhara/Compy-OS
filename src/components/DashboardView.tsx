import { useMemo, useState } from 'react';
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  Clock3,
  Copy,
  Globe2,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import {
  buildVendorFixLink,
  loadFixAssignments,
  updateFixStatus,
  type FixStatus,
  type VendorFixAssignment,
} from '../engine/vendorLink';

export interface DashboardViewProps {
  /** Start a new website scan */
  onScan: () => void;
  /** Open the organisation scan (all sites, worst first) */
  onOpenOrg: () => void;
}

/**
 * Returning SME IT-head dashboard: every fix assigned to a vendor, grouped
 * by domain, with the loop state visible — open, vendor says done (awaiting
 * rescan), or confirmed by rescan. A fix is closed only when a rescan
 * confirms it, so "confirmed" is an explicit action after rescanning,
 * never implied by the vendor marking it done.
 *
 * Records come from ../engine/vendorLink (loadFixAssignments /
 * updateFixStatus). Field access is defensive: assignment records may carry
 * the domain/vendor/title/link under slightly different names depending on
 * how they were created, so each is read through fallbacks.
 */

type Bucket = 'open' | 'awaiting' | 'confirmed';

interface DashboardFix {
  id: string;
  domain: string;
  vendor: string;
  title: string;
  severity: string | null;
  link: string | null;
  status: string;
  bucket: Bucket;
  createdAt: string | null;
  assignment: VendorFixAssignment | null;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function pickString(record: Record<string, unknown>, keys: string[]): string | null {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return null;
}

function bucketFor(status: string): Bucket {
  const s = status.toLowerCase();
  if (s.includes('confirm') || s.includes('closed') || s.includes('verified')) return 'confirmed';
  if (s.includes('done') || s.includes('vendor') || s.includes('await') || s.includes('rescan')) {
    return 'awaiting';
  }
  return 'open';
}

function statusLabel(fix: DashboardFix): string {
  const s = fix.status.toLowerCase();
  if (fix.bucket === 'confirmed') return 'Confirmed by rescan';
  if (fix.bucket === 'awaiting') return 'Vendor done — rescan to confirm';
  if (s.includes('still')) return 'Still open after rescan';
  return 'Open — with vendor';
}

const STATUS_PILL: Record<Bucket, string> = {
  open: 'bg-[#fffbeb] text-[#b45309] ring-[#fde68a]',
  awaiting: 'bg-[#eff4ff] text-[#1d4ed8] ring-[#bfdbfe]',
  confirmed: 'bg-[#f0fdf4] text-[#15803d] ring-[#bbf7d0]',
};

const SEVERITY_PILL: Record<string, string> = {
  critical: 'bg-[#fef2f2] text-[#b91c1c] ring-[#fecaca]',
  high: 'bg-[#fff7ed] text-[#c2410c] ring-[#fed7aa]',
  medium: 'bg-[#fffbeb] text-[#b45309] ring-[#fde68a]',
  low: 'bg-[#f1f5f9] text-[#475569] ring-[#e2e8f0]',
};

function normalize(raw: unknown, index: number): DashboardFix | null {
  const record = asRecord(raw);
  // Assignment fields may be nested under `assignment` or flat on the record.
  const assignment = asRecord(record.assignment);
  const merged: Record<string, unknown> = { ...assignment, ...record };
  const id = pickString(merged, ['id', 'assignmentId']) ?? `fix-${index}`;
  const status = pickString(merged, ['status']) ?? 'open';
  return {
    id,
    domain: pickString(merged, ['domain', 'hostname', 'site', 'targetUrl']) ?? 'Unknown site',
    vendor: pickString(merged, ['vendor', 'vendorName', 'assignee', 'assignedTo']) ?? 'Vendor',
    title:
      pickString(merged, ['title', 'findingTitle', 'finding', 'name']) ?? 'Assigned fix',
    severity: pickString(merged, ['severity'])?.toLowerCase() ?? null,
    link: pickString(merged, ['link', 'vendorLink', 'url', 'href']),
    status,
    bucket: bucketFor(status),
    createdAt: pickString(merged, ['createdAt', 'assignedAt', 'date']),
    assignment:
      assignment.domain && assignment.title
        ? (assignment as unknown as VendorFixAssignment)
        : null,
  };
}

function loadFixes(): DashboardFix[] {
  try {
    const raw = loadFixAssignments() as unknown;
    if (!Array.isArray(raw)) return [];
    return raw
      .map((item, i) => normalize(item, i))
      .filter((fix): fix is DashboardFix => fix !== null)
      .sort((a, b) => {
        const order: Record<Bucket, number> = { awaiting: 0, open: 1, confirmed: 2 };
        if (order[a.bucket] !== order[b.bucket]) return order[a.bucket] - order[b.bucket];
        return (b.createdAt ?? '').localeCompare(a.createdAt ?? '');
      });
  } catch {
    return [];
  }
}

function formatDate(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return null;
  return new Intl.DateTimeFormat('en-IN', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(new Date(parsed));
}

export function DashboardView({ onScan, onOpenOrg }: DashboardViewProps) {
  const [fixes, setFixes] = useState<DashboardFix[]>(() => loadFixes());
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const counts = useMemo(
    () => ({
      open: fixes.filter((f) => f.bucket === 'open').length,
      awaiting: fixes.filter((f) => f.bucket === 'awaiting').length,
      confirmed: fixes.filter((f) => f.bucket === 'confirmed').length,
    }),
    [fixes]
  );

  const byDomain = useMemo(() => {
    const groups = new Map<string, DashboardFix[]>();
    for (const fix of fixes) {
      const list = groups.get(fix.domain) ?? [];
      list.push(fix);
      groups.set(fix.domain, list);
    }
    return [...groups.entries()];
  }, [fixes]);

  function applyStatus(fix: DashboardFix, status: FixStatus) {
    try {
      const result = updateFixStatus(fix.id, status) as unknown;
      if (Array.isArray(result)) {
        setFixes(
          result
            .map((item, i) => normalize(item, i))
            .filter((f): f is DashboardFix => f !== null)
        );
        return;
      }
    } catch {
      // Fall through to reload; the stored record is the source of truth.
    }
    setFixes(loadFixes());
  }

  async function copyLink(fix: DashboardFix) {
    // Stored link if present; otherwise rebuild a fresh 14-day link from
    // the stored assignment (the assignment itself is what we persist).
    const link =
      fix.link ??
      (fix.assignment
        ? buildVendorFixLink(window.location.origin + window.location.pathname, fix.assignment)
        : null);
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link);
      setCopiedId(fix.id);
      window.setTimeout(() => setCopiedId((current) => (current === fix.id ? null : current)), 2500);
    } catch {
      setCopiedId(null);
    }
  }

  const tiles = [
    {
      label: 'Open fixes',
      value: counts.open,
      hint: 'With vendors, not yet done',
      icon: Wrench,
      tone: 'text-[#b45309] bg-[#fffbeb] ring-[#fde68a]',
    },
    {
      label: 'Awaiting your rescan',
      value: counts.awaiting,
      hint: 'Vendor says done — verify it',
      icon: Clock3,
      tone: 'text-[#1d4ed8] bg-[#eff4ff] ring-[#bfdbfe]',
    },
    {
      label: 'Confirmed fixed',
      value: counts.confirmed,
      hint: 'Closed by a rescan',
      icon: CheckCircle2,
      tone: 'text-[#15803d] bg-[#f0fdf4] ring-[#bbf7d0]',
    },
  ];

  return (
    <section className="mx-auto w-full max-w-[880px] px-1 py-6 sm:py-10">
      <p className="flex items-center gap-2 text-[12.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">
        <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
        Your dashboard
      </p>
      <h1 className="mt-2 text-[26px] font-bold leading-tight tracking-tight text-[#0f172a] sm:text-[32px]">
        Fixes with your vendors
      </h1>
      <p className="mt-2 max-w-[620px] text-[15px] leading-relaxed text-[#475569]">
        Every fix you assigned, in one place. A fix closes only when a rescan
        confirms it — vendor “done” is a claim, your rescan is the proof.
      </p>

      <div className="mt-6 grid grid-cols-1 gap-3 min-[520px]:grid-cols-3">
        {tiles.map((tile) => {
          const Icon = tile.icon;
          return (
            <div
              key={tile.label}
              className="rounded-2xl border border-[#e2e8f0] bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.04)]"
            >
              <div className="flex items-center justify-between gap-2">
                <p className="text-[12.5px] font-semibold uppercase tracking-wide text-[#64748b]">
                  {tile.label}
                </p>
                <span className={`grid h-8 w-8 shrink-0 place-items-center rounded-full ring-1 ${tile.tone}`}>
                  <Icon className="h-4 w-4" aria-hidden="true" />
                </span>
              </div>
              <p className="mt-1 text-[30px] font-bold leading-none tabular-nums text-[#0f172a]">
                {tile.value}
              </p>
              <p className="mt-1.5 text-[13px] leading-snug text-[#64748b]">{tile.hint}</p>
            </div>
          );
        })}
      </div>

      {fixes.length === 0 ? (
        <div className="mt-6 rounded-3xl border border-dashed border-[#cbd5e1] bg-white px-5 py-10 text-center sm:px-8">
          <span className="mx-auto grid h-12 w-12 place-items-center rounded-full bg-[#eff4ff] text-[#1d4ed8] ring-1 ring-[#bfdbfe]">
            <Wrench className="h-5 w-5" aria-hidden="true" />
          </span>
          <h2 className="mt-4 text-[18px] font-bold tracking-tight text-[#0f172a]">
            No fixes assigned yet
          </h2>
          <p className="mx-auto mt-2 max-w-[440px] text-[14.5px] leading-relaxed text-[#475569]">
            Scan a website, then send each fix to the vendor who owns it —
            website, email or hosting. They open a link with the exact record,
            mark it done, and your rescan confirms it here.
          </p>
          <div className="mt-6 flex flex-col justify-center gap-3 min-[480px]:flex-row">
            <button
              type="button"
              onClick={onScan}
              className="inline-flex min-h-[52px] items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-6 text-[15px] font-semibold text-white shadow-[0_10px_24px_rgba(29,78,216,0.28)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px"
            >
              Scan a website
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={onOpenOrg}
              className="inline-flex min-h-[52px] items-center justify-center gap-2 rounded-xl border border-[#dbe3ee] bg-white px-6 text-[15px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 active:translate-y-px"
            >
              <Building2 className="h-4 w-4" aria-hidden="true" />
              Scan all our sites
            </button>
          </div>
        </div>
      ) : (
        <div className="mt-6 space-y-6">
          {byDomain.map(([domain, domainFixes]) => (
            <div key={domain}>
              <h2 className="flex min-w-0 items-center gap-2 text-[15px] font-bold tracking-tight text-[#0f172a]">
                <Globe2 className="h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />
                <span className="truncate">{domain}</span>
                <span className="shrink-0 text-[12.5px] font-medium text-[#94a3b8]">
                  {domainFixes.length} {domainFixes.length === 1 ? 'fix' : 'fixes'}
                </span>
              </h2>
              <ul className="mt-3 space-y-3">
                {domainFixes.map((fix) => {
                  const assigned = formatDate(fix.createdAt);
                  return (
                    <li
                      key={fix.id}
                      className="rounded-2xl border border-[#e2e8f0] bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.04)] sm:p-5"
                    >
                      <div className="flex flex-wrap items-start gap-x-3 gap-y-2">
                        <div className="min-w-0 flex-1 basis-56">
                          <p className="text-[15.5px] font-semibold leading-snug text-[#0f172a]">
                            {fix.title}
                          </p>
                          <p className="mt-1 text-[13px] leading-snug text-[#64748b]">
                            With {fix.vendor}
                            {assigned ? ` · assigned ${assigned}` : ''}
                          </p>
                        </div>
                        <div className="flex shrink-0 flex-wrap gap-1.5">
                          {fix.severity && SEVERITY_PILL[fix.severity] && (
                            <span
                              className={`rounded-full px-2.5 py-1 text-[11.5px] font-semibold capitalize ring-1 ${SEVERITY_PILL[fix.severity]}`}
                            >
                              {fix.severity}
                            </span>
                          )}
                          <span
                            className={`rounded-full px-2.5 py-1 text-[11.5px] font-semibold ring-1 ${STATUS_PILL[fix.bucket]}`}
                          >
                            {statusLabel(fix)}
                          </span>
                        </div>
                      </div>

                      {fix.bucket !== 'confirmed' && (
                        <div className="mt-4 flex flex-col gap-2 min-[560px]:flex-row min-[560px]:flex-wrap">
                          {(fix.link || fix.assignment) && (
                            <button
                              type="button"
                              onClick={() => void copyLink(fix)}
                              className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-xl border border-[#dbe3ee] bg-white px-4 text-[14px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 min-[560px]:flex-none"
                            >
                              <Copy className="h-4 w-4" aria-hidden="true" />
                              {copiedId === fix.id ? 'Vendor link copied' : 'Copy vendor link'}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={onScan}
                            className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-xl border border-[#dbe3ee] bg-white px-4 text-[14px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 min-[560px]:flex-none"
                          >
                            <RefreshCw className="h-4 w-4" aria-hidden="true" />
                            Rescan to verify
                          </button>
                          <button
                            type="button"
                            onClick={() => applyStatus(fix, 'confirmed' as FixStatus)}
                            className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-[#15803d] px-4 text-[14px] font-semibold text-white transition hover:bg-[#166534] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#15803d]/35 min-[560px]:flex-none"
                          >
                            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                            Rescan confirms — close it
                          </button>
                          <button
                            type="button"
                            onClick={() => applyStatus(fix, 'still-open' as FixStatus)}
                            className="inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 whitespace-nowrap rounded-xl border border-[#fecaca] bg-white px-4 text-[14px] font-semibold text-[#b91c1c] transition hover:bg-[#fef2f2] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#b91c1c]/25 min-[560px]:flex-none"
                          >
                            Still open after rescan
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}

          <div className="flex flex-col gap-3 min-[480px]:flex-row">
            <button
              type="button"
              onClick={onScan}
              className="inline-flex min-h-[52px] flex-1 items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-6 text-[15px] font-semibold text-white shadow-[0_10px_24px_rgba(29,78,216,0.28)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px"
            >
              Scan another website
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={onOpenOrg}
              className="inline-flex min-h-[52px] flex-1 items-center justify-center gap-2 rounded-xl border border-[#dbe3ee] bg-white px-6 text-[15px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 active:translate-y-px"
            >
              <Building2 className="h-4 w-4" aria-hidden="true" />
              All our sites, worst first
            </button>
          </div>
        </div>
      )}

      <p className="mt-6 text-center text-[12.5px] leading-relaxed text-[#94a3b8]">
        Stored in this browser until account sync is switched on — open this
        dashboard on the same device and browser where you assigned the fixes.
      </p>
    </section>
  );
}
