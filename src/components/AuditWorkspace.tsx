import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  EyeOff,
  FolderOpen,
  Printer,
  RotateCcw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuditFinding,
  AuditPolicy,
  AuditReport,
  FindingCategory,
  FindingSeverity,
  SkippedFileInfo,
} from '../engine/types';
import { exportAuditJson, exportAuditMarkdown, exportAuditSarif, exportFindingsCsv, redactSecrets } from '../engine/export';
import { exportCycloneDxSbomJson, scanDependenciesAndSbom } from '../engine/sbom';
import { triggerLocalDownload } from '../utils/localFileReader';
import { CategoryText, SeverityText } from './SeverityLabel';

interface AuditWorkspaceProps {
  report: AuditReport;
  policy?: AuditPolicy;
  skippedInfo?: { count: number; files: SkippedFileInfo[] } | null;
  onDismissSkippedInfo?: () => void;
  onOpenIntake: () => void;
  onSuppressFinding: (
    finding: AuditFinding,
    reason: string,
    owner?: string,
    expiresAt?: string
  ) => void;
  onRestoreFinding: (fingerprint: string) => void;
}

export function AuditWorkspace({
  report,
  policy,
  skippedInfo,
  onDismissSkippedInfo,
  onOpenIntake,
  onSuppressFinding,
  onRestoreFinding,
}: AuditWorkspaceProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);
  const slashGuardUntilRef = useRef<number>(0);
  const slashPrevValueRef = useRef<string>('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | FindingCategory>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(
    report.findings[0]?.id ?? null
  );
  const [suppressReason, setSuppressReason] = useState('');
  const [suppressOwner, setSuppressOwner] = useState('');
  const [suppressExpiry, setSuppressExpiry] = useState('');
  const [suppressError, setSuppressError] = useState<string | null>(null);
  const [showSuppressForm, setShowSuppressForm] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [copiedTicket, setCopiedTicket] = useState(false);
  const [showSkippedDetails, setShowSkippedDetails] = useState(false);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (!showSuppressed && f.suppressed) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.filePath.toLowerCase().includes(q) ||
        f.snippet.toLowerCase().includes(q)
      );
    });
  }, [report.findings, showSuppressed, categoryFilter, severityFilter, searchQuery]);

  const selectedFinding = useMemo(() => {
    return (
      filteredFindings.find((f) => f.id === selectedId) ??
      filteredFindings[0] ??
      null
    );
  }, [filteredFindings, selectedId]);

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      const target = e.target as HTMLElement | null;
      const isEditing =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      if (isEditing || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === '/') {
        e.preventDefault();
        e.stopPropagation();
        const el = searchInputRef.current;
        slashPrevValueRef.current = el?.value ?? '';
        slashGuardUntilRef.current = Date.now() + 180;
        // Defer focus past the current keydown/keypress cycle so browsers do not insert '/'
        setTimeout(() => {
          const input = searchInputRef.current;
          if (!input) return;
          input.focus();
          if (input.value === `${slashPrevValueRef.current}/`) {
            setSearchQuery(slashPrevValueRef.current);
          }
        }, 0);
      } else if ((e.key === 'j' || e.key === 'k') && filteredFindings.length > 0) {
        e.preventDefault();
        const curIdx = filteredFindings.findIndex((f) => f.id === selectedFinding?.id);
        const nextIdx =
          e.key === 'j'
            ? (curIdx + 1) % filteredFindings.length
            : (curIdx - 1 + filteredFindings.length) % filteredFindings.length;
        setSelectedId(filteredFindings[nextIdx].id);
        setShowSuppressForm(false);
        setSuppressError(null);
      }
    }
    window.addEventListener('keydown', handleKeyDown, true);
    return () => window.removeEventListener('keydown', handleKeyDown, true);
  }, [filteredFindings, selectedFinding]);

  function handleSearchChange(e: React.ChangeEvent<HTMLInputElement>) {
    const val = e.target.value;
    if (
      Date.now() <= slashGuardUntilRef.current &&
      val === `${slashPrevValueRef.current}/`
    ) {
      slashGuardUntilRef.current = 0;
      return;
    }
    setSearchQuery(val);
  }

  function handleCopyFix(code: string) {
    navigator.clipboard?.writeText(code).catch(() => {});
    setCopiedFix(true);
    setTimeout(() => setCopiedFix(false), 1800);
  }

  function handleCopyTicket(finding: AuditFinding) {
    const ticket = [
      `### [${finding.severity.toUpperCase()}] ${finding.ruleId} — ${finding.title}`,
      `- **Category:** ${finding.category === 'security' ? 'Security / Breach Risk' : 'Service Disruption'}`,
      `- **Location:** \`${finding.filePath}:${finding.line}:${finding.column}\``,
      `- **Reference:** ${finding.cweOrPattern}`,
      `- **Code (redacted):** \`${redactSecrets(finding.snippet)}\``,
      `- **Blast Radius:** ${finding.blastRadius}`,
      `- **Remediation:** ${finding.remediation}`,
    ].join('\n');
    navigator.clipboard?.writeText(ticket).catch(() => {});
    setCopiedTicket(true);
    setTimeout(() => setCopiedTicket(false), 1800);
  }

  function handleSuppressSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFinding) return;
    const trimmed = suppressReason.trim();
    if (trimmed.length < 15) {
      setSuppressError(
        'Provide an audit-grade rationale (at least 15 characters, e.g. ticket ID, compensating control, and owner).'
      );
      return;
    }
    onSuppressFinding(selectedFinding, trimmed, suppressOwner, suppressExpiry);
    setSuppressReason('');
    setSuppressOwner('');
    setSuppressExpiry('');
    setSuppressError(null);
    setShowSuppressForm(false);
  }

  const slug = report.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-');

  return (
    <div className="space-y-6">
      {skippedInfo && skippedInfo.count > 0 && (
        <div className="bg-amber-50/80 border border-amber-200 rounded-lg px-4 py-3 text-xs text-amber-950 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>
              Skipped <strong className="font-mono">{skippedInfo.count}</strong> file(s) during local intake (ignored folders, binaries, &gt; 512 KB, or 400-file cap).
            </span>
            <div className="flex items-center gap-3">
              {skippedInfo.files.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowSkippedDetails((v) => !v)}
                  className="font-medium text-[#B45309] hover:text-amber-900 whitespace-nowrap"
                >
                  {showSkippedDetails ? 'Hide list' : 'View skipped'}
                </button>
              )}
              {onDismissSkippedInfo && (
                <button
                  type="button"
                  onClick={onDismissSkippedInfo}
                  className="text-amber-700 hover:text-amber-950 whitespace-nowrap"
                >
                  Dismiss
                </button>
              )}
            </div>
          </div>
          {showSkippedDetails && skippedInfo.files.length > 0 && (
            <ul className="max-h-36 overflow-y-auto bg-white/80 border border-amber-200/80 rounded p-2.5 space-y-1 font-mono text-[11px] text-slate-700">
              {skippedInfo.files.map((item, idx) => (
                <li key={`${item.path}-${idx}`} className="flex items-center justify-between gap-3">
                  <span className="truncate">{item.path}</span>
                  <span className="text-slate-500 shrink-0">{item.reason}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Top Workspace Header & Summary Metrics */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 px-4 sm:px-6 py-4 bg-gradient-to-r from-[#F3F7FF] via-white to-[#F0FDFA] border-b border-slate-200/80">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] sm:text-xs text-slate-600">
              <span className="tabular-nums">{report.summary.totalFilesScanned} files</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">{report.summary.totalLinesScanned.toLocaleString()} lines</span>
              <span aria-hidden="true">·</span>
              <span className="text-[#0F766E] font-medium">0 bytes uploaded</span>
            </div>
            <h1 className="mt-0.5 text-lg sm:text-xl font-semibold text-slate-900 truncate">
              {report.projectName}
            </h1>
          </div>

          <div className="no-print flex flex-wrap items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:border-[#93C5FD] hover:bg-[#EFF6FF]/60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Printer className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
              PDF
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  `${slug}-audit.md`,
                  exportAuditMarkdown(report, policy),
                  'text/markdown'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:border-[#93C5FD] hover:bg-[#EFF6FF]/60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
              .md
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  `${slug}-findings.csv`,
                  exportFindingsCsv(filteredFindings),
                  'text/csv'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:border-[#93C5FD] hover:bg-[#EFF6FF]/60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
              CSV
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  `${slug}-audit.json`,
                  exportAuditJson(report, policy),
                  'application/json'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:border-[#93C5FD] hover:bg-[#EFF6FF]/60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#4338CA]" aria-hidden="true" />
              JSON
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  `${slug}-audit.sarif.json`,
                  exportAuditSarif(report, policy),
                  'application/json'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:border-[#93C5FD] hover:bg-[#EFF6FF]/60 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
              Export SARIF
            </button>
          </div>
        </div>

        {/* Clean 5-column flat KPI strip with subtle light color washes */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/80">
          <div className="px-6 py-4 bg-gradient-to-br from-[#F5F8FF] to-white">
            <p className="text-xs font-medium text-[#3730A3]">Active Findings</p>
            <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
              {report.summary.activeFindings}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
              {report.summary.suppressedFindings} suppressed
            </p>
          </div>
          <div
            className={`px-6 py-4 bg-gradient-to-br ${
              report.summary.bySeverity.critical > 0
                ? 'from-[#FFF5F5] to-white'
                : 'from-[#ECFDF5] to-white'
            }`}
          >
            <p className="text-xs font-medium text-[#991B1B]">Critical Risks</p>
            <p
              className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
                report.summary.bySeverity.critical > 0
                  ? 'text-[#DC2626]'
                  : 'text-[#16A34A]'
              }`}
            >
              {report.summary.bySeverity.critical}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Immediate blocker</p>
          </div>
          <div className="px-6 py-4 bg-gradient-to-br from-[#FFF8EE] to-white">
            <p className="text-xs font-medium text-[#9A3412]">High Risks</p>
            <p
              className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
                report.summary.bySeverity.high > 0
                  ? 'text-[#C2410C]'
                  : 'text-slate-900'
              }`}
            >
              {report.summary.bySeverity.high}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">
              {report.summary.bySeverity.medium} medium · {report.summary.bySeverity.low} low
            </p>
          </div>
          <div className="px-6 py-4 bg-gradient-to-br from-[#EFF6FF] to-white">
            <p className="text-xs font-medium text-[#1E40AF]">Hack / Security</p>
            <p className="mt-1 text-2xl font-semibold text-[#1E3A8A] font-mono tabular-nums">
              {report.summary.byCategory.security}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Secrets, Auth, Injection</p>
          </div>
          <div className="px-6 py-4 col-span-2 sm:col-span-1 bg-gradient-to-br from-[#F0FDFA] to-white">
            <p className="text-xs font-medium text-[#0F766E]">Service Disruption</p>
            <p className="mt-1 text-2xl font-semibold text-[#115E59] font-mono tabular-nums">
              {report.summary.byCategory.disruption}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">SPOFs, Timeouts, Rollout</p>
          </div>
        </div>

        {/* Interactive Severity Distribution Bar */}
        {report.summary.activeFindings > 0 && (
          <div className="px-6 py-3 bg-white border-t border-slate-200/80 space-y-2">
            <div
              className="h-2 w-full rounded-full overflow-hidden flex bg-slate-100"
              role="img"
              aria-label={`Severity distribution: ${report.summary.bySeverity.critical} critical, ${report.summary.bySeverity.high} high, ${report.summary.bySeverity.medium} medium, ${report.summary.bySeverity.low} low`}
            >
              {(
                [
                  ['critical', '#DC2626'],
                  ['high', '#EA580C'],
                  ['medium', '#D97706'],
                  ['low', '#2563EB'],
                ] as const
              ).map(([sev, color]) => {
                const count = report.summary.bySeverity[sev];
                if (count === 0) return null;
                const pct = (count / report.summary.activeFindings) * 100;
                return (
                  <button
                    key={sev}
                    type="button"
                    title={`Filter ${sev} (${count})`}
                    aria-label={`Filter by ${sev} severity (${count})`}
                    onClick={() =>
                      setSeverityFilter((prev) => (prev === sev ? 'all' : sev))
                    }
                    style={{ width: `${pct}%`, backgroundColor: color }}
                    className={`h-full transition-opacity hover:opacity-85 ${
                      severityFilter !== 'all' && severityFilter !== sev ? 'opacity-30' : ''
                    }`}
                  />
                );
              })}
            </div>
            <div className="no-print flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600">
              {(
                [
                  ['critical', 'Critical', 'bg-[#DC2626]'],
                  ['high', 'High', 'bg-[#EA580C]'],
                  ['medium', 'Medium', 'bg-[#D97706]'],
                  ['low', 'Low', 'bg-[#2563EB]'],
                ] as const
              ).map(([sev, label, dotClass]) => {
                const count = report.summary.bySeverity[sev];
                const active = severityFilter === sev;
                return (
                  <button
                    key={sev}
                    type="button"
                    onClick={() =>
                      setSeverityFilter((prev) => (prev === sev ? 'all' : sev))
                    }
                    className={`inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 transition-colors tabular-nums ${
                      active
                        ? 'bg-slate-100 text-slate-900 font-semibold ring-1 ring-slate-300'
                        : 'hover:text-slate-900'
                    }`}
                  >
                    <span className={`h-2 w-2 rounded-full ${dotClass}`} aria-hidden="true" />
                    <span>{label}</span>
                    <span className="font-mono">{count}</span>
                  </button>
                );
              })}
              {severityFilter !== 'all' && (
                <button
                  type="button"
                  onClick={() => setSeverityFilter('all')}
                  className="text-[#1D4ED8] hover:text-[#1E40AF] font-medium"
                >
                  Show all
                </button>
              )}
            </div>
          </div>
        )}

        {/* Executive Compliance & Release Posture Strip */}
        <div className="px-6 py-3 bg-[#F8FAFF] border-t border-slate-200/80 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600">
            <span className="font-semibold text-slate-800">Control Mapping:</span>
            <span>
              NIST SSDF PW.7:{' '}
              <strong
                className={
                  report.summary.byCategory.security > 0
                    ? 'text-[#DC2626] font-semibold'
                    : 'text-[#16A34A] font-semibold'
                }
              >
                {report.summary.byCategory.security > 0
                  ? `${report.summary.byCategory.security} open`
                  : 'Clear'}
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-300">·</span>
            <span>
              EU DORA Art. 9 (Resilience):{' '}
              <strong
                className={
                  report.summary.byCategory.disruption > 0
                    ? 'text-[#C2410C] font-semibold'
                    : 'text-[#16A34A] font-semibold'
                }
              >
                {report.summary.byCategory.disruption > 0
                  ? `${report.summary.byCategory.disruption} hazards`
                  : 'Clear'}
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-300">·</span>
            <span>
              SOC 2 CC8.1 Change Gate:{' '}
              <strong
                className={
                  report.summary.bySeverity.critical > 0
                    ? 'text-[#DC2626] font-semibold'
                    : report.summary.bySeverity.high > 0
                      ? 'text-[#C2410C] font-semibold'
                      : 'text-[#16A34A] font-semibold'
                }
              >
                {report.summary.bySeverity.critical > 0
                  ? 'Remediation Required'
                  : report.summary.bySeverity.high > 0
                    ? 'Review Required'
                    : 'Ready for Sign-off'}
              </strong>
            </span>
          </div>
          <span className="font-mono text-[11px] text-slate-500 tabular-nums">
            Scan time {report.summary.durationMs}ms · On-device
          </span>
        </div>
      </section>

      {/* Filter & Search Toolbar */}
      <section className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative w-full sm:w-72">
            <Search
              className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="finding-search" className="sr-only">
              Search findings by rule, file, or code snippet
            </label>
            <input
              ref={searchInputRef}
              id="finding-search"
              type="search"
              value={searchQuery}
              onChange={handleSearchChange}
              placeholder="Filter by file, rule ID, or code... (/)"
              className="w-full pl-9 pr-3 py-2 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>

          {/* Segmented Category Filter */}
          <div
            className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md"
            role="group"
            aria-label="Filter by risk category"
          >
            {(
              [
                ['all', 'All Risks'],
                ['security', 'Security'],
                ['disruption', 'Disruption'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setCategoryFilter(val)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  categoryFilter === val
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* Segmented Severity Filter */}
          <div
            className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md"
            role="group"
            aria-label="Filter by severity"
          >
            {(
              [
                ['all', 'Any Severity'],
                ['critical', 'Critical'],
                ['high', 'High'],
                ['medium', 'Medium'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSeverityFilter(val)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  severityFilter === val
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer select-none whitespace-nowrap">
          <input
            type="checkbox"
            checked={showSuppressed}
            onChange={(e) => setShowSuppressed(e.target.checked)}
            className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
          />
          Show suppressed ({report.summary.suppressedFindings})
        </label>
      </section>

      {/* Master-Detail Findings Table + Code Inspector */}
      {filteredFindings.length === 0 ? (
        <section className="bg-white border border-slate-200 rounded-lg px-6 py-12 text-center">
          <ShieldCheck
            className="h-8 w-8 mx-auto text-[#16A34A]"
            aria-hidden="true"
          />
          <h2 className="mt-3 text-base font-semibold text-slate-900">
            {report.summary.activeFindings === 0
              ? 'Zero active security or outage findings'
              : 'No findings match your active filters'}
          </h2>
          <p className="mt-1 text-xs text-slate-600 max-w-md mx-auto">
            {report.summary.activeFindings === 0
              ? 'All enabled local rules passed across the scanned files. Scan another local directory or compare a feature rollout.'
              : 'Clear your search query or switch category and severity filters to inspect all detected items.'}
          </p>
          <div className="mt-4 flex items-center justify-center gap-3">
            {report.summary.activeFindings > 0 ? (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setCategoryFilter('all');
                  setSeverityFilter('all');
                }}
                className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap"
              >
                Reset Filters
              </button>
            ) : (
              <button
                type="button"
                onClick={onOpenIntake}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap"
              >
                <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                Scan Another Local Folder
              </button>
            )}
          </div>
        </section>
      ) : (
        <section className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.2fr)_minmax(380px,0.95fr)] gap-6 items-start">
          {/* Findings Table */}
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-medium text-slate-600">
                    <th className="py-2.5 pl-4 pr-3 whitespace-nowrap">Severity</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Category</th>
                    <th className="py-2.5 px-3">Finding &amp; File</th>
                    <th className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">Line</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {filteredFindings.map((finding) => {
                    const isSelected = selectedFinding?.id === finding.id;
                    return (
                      <tr
                        key={finding.id}
                        className={`transition-colors ${
                          isSelected
                            ? 'bg-[#1D4ED8]/[0.06]'
                            : 'hover:bg-slate-50/90'
                        } ${finding.suppressed ? 'opacity-60' : ''}`}
                      >
                        <td className="py-3 pl-4 pr-3 align-top">
                          <SeverityText severity={finding.severity} />
                        </td>
                        <td className="py-3 px-3 align-top">
                          <CategoryText category={finding.category} />
                        </td>
                        <td className="py-3 px-3 align-top min-w-[220px]">
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedId(finding.id);
                              setShowSuppressForm(false);
                              setSuppressError(null);
                            }}
                            className="text-left w-full group focus-visible:outline-none focus-visible:underline"
                          >
                            <div className="font-medium text-slate-900 group-hover:text-[#1D4ED8] transition-colors">
                              {finding.title}
                              {finding.suppressed && (
                                <span className="ml-2 text-slate-500 font-normal">
                                  (Suppressed)
                                </span>
                              )}
                            </div>
                            {finding.detail && (
                              <div className="mt-0.5 text-[11px] text-slate-600 line-clamp-1">
                                {finding.detail}
                              </div>
                            )}
                            <div className="mt-0.5 flex items-center gap-1.5 text-[11px] font-mono text-slate-500 truncate">
                              <span>{finding.ruleId}</span>
                              <span aria-hidden="true">·</span>
                              <span className="truncate">{finding.filePath}</span>
                            </div>
                          </button>
                        </td>
                        <td className="py-3 pl-3 pr-4 align-top text-right font-mono tabular-nums text-slate-500">
                          :{finding.line}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Finding Detail Inspector */}
          {selectedFinding && (
            <aside
              aria-label="Finding inspector"
              className="bg-white border border-slate-200 rounded-lg overflow-hidden xl:sticky xl:top-20"
            >
              <div className="px-5 py-4 border-b border-slate-200">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 text-xs">
                    <SeverityText severity={selectedFinding.severity} />
                    <span className="text-slate-300" aria-hidden="true">/</span>
                    <CategoryText category={selectedFinding.category} />
                    <span className="text-slate-300" aria-hidden="true">/</span>
                    <span className="font-mono text-slate-600">
                      {selectedFinding.ruleId} · {selectedFinding.cweOrPattern}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopyTicket(selectedFinding)}
                    className="no-print inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                  >
                    {copiedTicket ? (
                      <>
                        <Check className="h-3 w-3 text-[#16A34A]" aria-hidden="true" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Copy Ticket
                      </>
                    )}
                  </button>
                </div>
                <h2 className="mt-2 text-base font-semibold text-slate-900">
                  {selectedFinding.title}
                </h2>
                <p className="mt-1 text-xs font-mono text-slate-600 break-all">
                  {selectedFinding.filePath}:{selectedFinding.line}:{selectedFinding.column}
                </p>
              </div>

              <div className="p-5 space-y-5 text-xs">
                {selectedFinding.suppressed && (
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-md flex items-start justify-between gap-3">
                    <div className="space-y-0.5">
                      <p className="font-semibold text-slate-800">Suppressed locally</p>
                      <p className="text-slate-600">
                        Reason: {selectedFinding.suppressionReason}
                      </p>
                      {(selectedFinding.suppressionOwner || selectedFinding.suppressionExpiresAt) && (
                        <p className="text-[11px] font-mono text-slate-500">
                          {selectedFinding.suppressionOwner ? `Owner: ${selectedFinding.suppressionOwner}` : ''}
                          {selectedFinding.suppressionOwner && selectedFinding.suppressionExpiresAt ? ' · ' : ''}
                          {selectedFinding.suppressionExpiresAt ? `Expires: ${selectedFinding.suppressionExpiresAt}` : ''}
                        </p>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => onRestoreFinding(selectedFinding.fingerprint)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded whitespace-nowrap shrink-0"
                    >
                      <RotateCcw className="h-3 w-3" aria-hidden="true" />
                      Restore
                    </button>
                  </div>
                )}

                {selectedFinding.suppressionExpired && !selectedFinding.suppressed && (
                  <div
                    role="alert"
                    className="p-3 bg-red-50 border border-red-200 rounded-md text-[#991B1B] space-y-0.5"
                  >
                    <p className="font-semibold">Expired risk acceptance — reactivated</p>
                    <p className="text-[11px]">
                      Previous suppression expired on{' '}
                      <span className="font-mono font-medium">{selectedFinding.suppressionExpiresAt}</span>
                      {selectedFinding.suppressionOwner ? ` (owner: ${selectedFinding.suppressionOwner})` : ''}. Remediate or renew with an updated rationale.
                    </p>
                  </div>
                )}

                {/* Code Snippet with Context Lines */}
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 mb-2">
                    Detected Code Context
                  </h3>
                  <div className="bg-slate-50 border border-slate-200 text-slate-800 rounded-md overflow-x-auto font-mono text-[11px] leading-relaxed py-2.5">
                    {selectedFinding.contextBefore.map((lineText, idx) => {
                      const lineNum =
                        selectedFinding.line - selectedFinding.contextBefore.length + idx;
                      return (
                        <div key={`b-${lineNum}`} className="flex px-3 text-slate-500">
                          <span className="w-8 shrink-0 select-none text-right pr-3 tabular-nums text-slate-400">
                            {lineNum}
                          </span>
                          <span className="whitespace-pre">{lineText}</span>
                        </div>
                      );
                    })}
                    <div className="flex px-3 bg-red-50 text-[#991B1B]">
                      <span className="w-8 shrink-0 select-none text-right pr-3 tabular-nums text-[#DC2626] font-semibold">
                        {selectedFinding.line}
                      </span>
                      <span className="whitespace-pre font-medium">
                        {selectedFinding.rawLine ?? selectedFinding.snippet}
                      </span>
                    </div>
                    {selectedFinding.contextAfter.map((lineText, idx) => {
                      const lineNum = selectedFinding.line + idx + 1;
                      return (
                        <div key={`a-${lineNum}`} className="flex px-3 text-slate-500">
                          <span className="w-8 shrink-0 select-none text-right pr-3 tabular-nums text-slate-400">
                            {lineNum}
                          </span>
                          <span className="whitespace-pre">{lineText}</span>
                        </div>
                      );
                    })}
                  </div>
                  {selectedFinding.detail && (
                    <p className="mt-2 text-xs text-slate-600">{selectedFinding.detail}</p>
                  )}
                </div>

                {/* Blast Radius & Summary */}
                <div className="space-y-2.5 pt-1 border-t border-slate-100">
                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">
                      Outage / Breach Blast Radius
                    </h3>
                    <p className="mt-1 text-slate-600 leading-relaxed">
                      {selectedFinding.blastRadius}
                    </p>
                  </div>
                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">
                      Recommended Remediation
                    </h3>
                    <p className="mt-1 text-slate-600 leading-relaxed">
                      {selectedFinding.remediation}
                    </p>
                  </div>
                </div>

                {/* Safe Replacement Example */}
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <h3 className="text-xs font-semibold text-slate-900">
                      Safe Pattern Reference
                    </h3>
                    <button
                      type="button"
                      onClick={() => handleCopyFix(selectedFinding.safeExample)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                    >
                      {copiedFix ? (
                        <>
                          <Check className="h-3.5 w-3.5" aria-hidden="true" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                          Copy Pattern
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md overflow-x-auto font-mono text-[11px] text-slate-800 leading-relaxed">
                    <code>{selectedFinding.safeExample}</code>
                  </pre>
                </div>

                {/* Local Suppression Control */}
                {!selectedFinding.suppressed && (
                  <div className="pt-3 border-t border-slate-200">
                    {!showSuppressForm ? (
                      <button
                        type="button"
                        onClick={() => setShowSuppressForm(true)}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 transition-colors"
                      >
                        <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                        Suppress finding locally with rationale
                      </button>
                    ) : (
                      <form onSubmit={handleSuppressSubmit} className="space-y-2.5">
                        <label
                          htmlFor="suppress-reason-input"
                          className="block text-xs font-medium text-slate-800"
                        >
                          Local Suppression Rationale
                        </label>
                        <input
                          id="suppress-reason-input"
                          type="text"
                          value={suppressReason}
                          onChange={(e) => {
                            setSuppressReason(e.target.value);
                            setSuppressError(null);
                          }}
                          placeholder="e.g. Ticket SEC-412 — mitigated by WAF rule, owner @alice"
                          className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                        />
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                          <div>
                            <label
                              htmlFor="suppress-owner-input"
                              className="block text-[11px] font-medium text-slate-700 mb-1"
                            >
                              Approver / Owner (optional)
                            </label>
                            <input
                              id="suppress-owner-input"
                              type="text"
                              value={suppressOwner}
                              onChange={(e) => setSuppressOwner(e.target.value)}
                              placeholder="e.g. @alice or secops@company.com"
                              className="w-full px-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                            />
                          </div>
                          <div>
                            <label
                              htmlFor="suppress-expiry-input"
                              className="block text-[11px] font-medium text-slate-700 mb-1"
                            >
                              Review / Expiry Date (optional)
                            </label>
                            <input
                              id="suppress-expiry-input"
                              type="date"
                              value={suppressExpiry}
                              onChange={(e) => setSuppressExpiry(e.target.value)}
                              className="w-full px-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                            />
                          </div>
                        </div>
                        {suppressError && (
                          <p role="alert" className="text-xs text-[#DC2626]">
                            {suppressError}
                          </p>
                        )}
                        <div className="flex items-center gap-2">
                          <button
                            type="submit"
                            className="px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
                          >
                            Confirm Suppression
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setShowSuppressForm(false);
                              setSuppressError(null);
                            }}
                            className="px-3 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    )}
                  </div>
                )}
              </div>
            </aside>
          )}
        </section>
      )}

      {/* Local Offline SBOM & Vulnerable Third-Party Libraries */}
      {(() => {
        const sbom = scanDependenciesAndSbom(report.files);
        if (sbom.components.length === 0 && sbom.manifestsScanned.length === 0) return null;
        return (
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 bg-slate-50/70 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Third-Party Libraries &amp; SBOM ({sbom.components.length} components)
                </h2>
                <p className="text-[11px] text-slate-500">
                  Manifests: {sbom.manifestsScanned.join(', ')} · {sbom.findings.length} known vulnerable match(es)
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload(
                    `comply-os-sbom-${report.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.cdx.json`,
                    exportCycloneDxSbomJson(sbom, report.projectName),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Export CycloneDX SBOM
              </button>
            </div>
            {sbom.findings.length > 0 && (
              <div className="divide-y divide-slate-100">
                {sbom.findings.map((df) => (
                  <div key={df.id} className="px-5 py-3 flex flex-wrap items-start justify-between gap-2 text-xs">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityText severity={df.severity} />
                        <span className="font-mono text-[10px] font-semibold text-[#1E40AF] bg-[#EFF6FF] border border-[#BFDBFE] px-1.5 py-0.5 rounded">
                          {df.ruleCode} · {df.cve}
                        </span>
                        <span className="font-mono font-semibold text-slate-900">
                          {df.packageName}@{df.installedVersion}
                        </span>
                        <span className="text-[11px] text-slate-500">({df.ecosystem})</span>
                      </div>
                      <p className="text-slate-600">{df.summary} Upgrade to <strong>&gt;= {df.fixedIn}</strong>.</p>
                    </div>
                    <span className="font-mono text-[10px] text-slate-400 shrink-0">{df.manifestPath}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="px-5 py-2.5 bg-[#F8FAFF] border-t border-slate-100 text-[11px] text-slate-500">
              {sbom.disclaimer} (Advisory snapshot: {sbom.advisorySnapshotDate})
            </div>
          </section>
        );
      })()}
    </div>
  );
}
