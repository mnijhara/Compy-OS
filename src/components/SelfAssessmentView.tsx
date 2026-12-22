import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Download,
  Lock,
  Printer,
  ShieldCheck,
} from 'lucide-react';
import type { AuditReport } from '../engine/types';
import {
  SAMPLE_HARDENED_HEADERS,
  SAMPLE_WEAK_HEADERS,
  SECURITY_REVIEW_CONTROLS,
  auditSecurityHeaders,
  exportSelfAssessmentJson,
  exportSelfAssessmentMarkdown,
  getRelatedCodeFindings,
  summarizeChecklist,
  type ChecklistStateMap,
  type ReviewStatus,
  type ScopeCharter,
} from '../engine/selfAssessment';
import { triggerLocalDownload } from '../utils/localFileReader';
import { SeverityText } from './SeverityLabel';

interface SelfAssessmentViewProps {
  activeReport: AuditReport;
  charter: ScopeCharter;
  rawHeaders: string;
  checklistState: ChecklistStateMap;
  onChangeCharter: (next: ScopeCharter) => void;
  onChangeRawHeaders: (next: string) => void;
  onChangeChecklistState: (next: ChecklistStateMap) => void;
  onOpenCodeAudit: () => void;
}

type StatusFilter = 'all' | ReviewStatus | 'flagged';

const STATUS_LABELS: Record<ReviewStatus, string> = {
  unreviewed: 'Unreviewed',
  verified: 'Verified',
  needs_fix: 'Needs Fix',
  na: 'Not Applicable',
};

export function SelfAssessmentView({
  activeReport,
  charter,
  rawHeaders,
  checklistState,
  onChangeCharter,
  onChangeRawHeaders,
  onChangeChecklistState,
  onOpenCodeAudit,
}: SelfAssessmentViewProps) {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [expandedControlId, setExpandedControlId] = useState<string | null>('CHK-02');
  const [charterError, setCharterError] = useState<string | null>(null);
  const [headerValidationNote, setHeaderValidationNote] = useState<string | null>(null);

  const headerResult = useMemo(() => auditSecurityHeaders(rawHeaders), [rawHeaders]);
  const checklistStats = useMemo(
    () => summarizeChecklist(checklistState),
    [checklistState]
  );

  const filteredControls = useMemo(() => {
    return SECURITY_REVIEW_CONTROLS.filter((control) => {
      const currentStatus = checklistState[control.id]?.status ?? 'unreviewed';
      const relatedCount = getRelatedCodeFindings(control, activeReport).length;
      if (statusFilter === 'all') return true;
      if (statusFilter === 'flagged') return relatedCount > 0;
      return currentStatus === statusFilter;
    });
  }, [checklistState, statusFilter, activeReport]);

  function updateControl(controlId: string, patch: Partial<{ status: ReviewStatus; notes: string }>) {
    const existing = checklistState[controlId] ?? {
      status: 'unreviewed' as ReviewStatus,
      notes: '',
      updatedAt: new Date().toISOString(),
    };
    onChangeChecklistState({
      ...checklistState,
      [controlId]: {
        ...existing,
        ...patch,
        updatedAt: new Date().toISOString(),
      },
    });
  }

  function handleCopyRecommended(id: string, value: string) {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  }

  function validateCharterEmail(): boolean {
    if (charter.ownerEmail.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(charter.ownerEmail.trim())) {
      setCharterError('Enter a valid owner email before exporting, or leave it blank.');
      return false;
    }
    setCharterError(null);
    return true;
  }

  function handleExportReport() {
    if (!validateCharterEmail()) return;
    const md = exportSelfAssessmentMarkdown({
      charter,
      headerResult,
      checklistState,
      activeReport,
    });
    const slug = (charter.targetName || 'system').toLowerCase().replace(/[^a-z0-9]+/g, '-');
    triggerLocalDownload(`${slug}-self-assessment.md`, md, 'text/markdown');
  }

  function handleExportJson() {
    if (!validateCharterEmail()) return;
    const json = exportSelfAssessmentJson({
      charter,
      headerResult,
      checklistState,
      activeReport,
    });
    const slug = (charter.targetName || 'system').toLowerCase().replace(/[^a-z0-9]+/g, '-');
    triggerLocalDownload(`${slug}-self-assessment.json`, json, 'application/json');
  }

  function handleClearHeaders() {
    onChangeRawHeaders('');
    setHeaderValidationNote('Paste raw HTTP response headers from your staging or local app to inspect hardening.');
  }

  return (
    <div className="space-y-6">
      {/* Top Executive Header & Readiness KPI Strip */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 px-6 py-5 bg-gradient-to-r from-[#EEF2FF] via-white to-[#ECFDF5] border-b border-slate-200/80">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-600">
              <span className="font-medium text-[#4338CA]">Authorized Ethical Testing</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span>Defensive Self-Assessment</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span className="text-[#0F766E] font-medium">Local only · No outbound probes</span>
            </div>
            <h1 className="mt-1 text-xl font-semibold text-slate-900">
              Self-Assessment &amp; Hardening Studio
            </h1>
            <p className="mt-1 text-xs text-slate-600 max-w-2xl">
              Let your team audit its own websites and APIs before external pentests or releases—reviewing scope authorization, pasted HTTP response headers, and OWASP security controls correlated with your local codebase scan.
            </p>
          </div>

          <div className="no-print flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white hover:bg-slate-50 border border-slate-300 rounded-lg transition-colors whitespace-nowrap"
            >
              <Printer className="h-3.5 w-3.5" aria-hidden="true" />
              Print / PDF
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white hover:bg-slate-50 border border-slate-300 rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5 text-[#1D4ED8]" aria-hidden="true" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={handleExportReport}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export Assessment Report
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-slate-200/80">
          <div className="px-6 py-4 bg-gradient-to-br from-[#F5F8FF] to-white">
            <p className="text-xs font-medium text-[#3730A3]">Authorization Scope</p>
            <p
              className={`mt-1 text-base font-semibold ${
                charter.authorizedConfirmed ? 'text-[#16A34A]' : 'text-[#B45309]'
              }`}
            >
              {charter.authorizedConfirmed ? 'Confirmed Locally' : 'Pending Sign-off'}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 leading-snug break-words">
              {charter.environment} · {charter.targetName || 'Unnamed target'}
            </p>
          </div>

          <div
            className={`px-6 py-4 bg-gradient-to-br ${
              headerResult.bySeverity.critical > 0 || headerResult.bySeverity.high > 0
                ? 'from-[#FFF5F5]'
                : 'from-[#ECFDF5]'
            } to-white`}
          >
            <p className="text-xs font-medium text-[#991B1B]">Header Issues Found</p>
            <p
              className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
                headerResult.findings.length > 0 ? 'text-[#DC2626]' : 'text-[#16A34A]'
              }`}
            >
              {headerResult.findings.length}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
              {headerResult.parsedHeaderCount} headers inspected
            </p>
          </div>

          <div className="px-6 py-4 bg-gradient-to-br from-[#ECFDF5] to-white">
            <p className="text-xs font-medium text-[#047857]">Controls Verified</p>
            <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {checklistStats.verified} / {checklistStats.applicable}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
              {checklistStats.needsFix} needs fix · {checklistStats.unreviewed} unreviewed
            </p>
          </div>

          <div className="px-6 py-4 bg-gradient-to-br from-[#EFF6FF] to-white">
            <p className="text-xs font-medium text-[#1E40AF]">Linked Code Findings</p>
            <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#1E3A8A]">
              {activeReport.summary.activeFindings}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 leading-snug break-words">
              From {activeReport.projectName}
            </p>
          </div>
        </div>
      </section>

      {/* Section 1: Authorization & Scope Charter */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden">
        <div className="px-6 py-4 bg-[#F8FAFF] border-b border-slate-200/80 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-900">
              01. Authorized Scope Declaration
            </h2>
          </div>
          <span className="text-xs text-slate-500">
            Stored strictly on this device
          </span>
        </div>

        <div className="p-6 space-y-4">
          {charterError && (
            <div
              role="alert"
              className="px-3.5 py-2.5 text-xs text-[#DC2626] bg-red-50 border border-red-200 rounded-md"
            >
              {charterError}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label
                htmlFor="scope-target-name"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Application or Service Name
              </label>
              <input
                id="scope-target-name"
                type="text"
                value={charter.targetName}
                onChange={(e) =>
                  onChangeCharter({
                    ...charter,
                    targetName: e.target.value,
                    updatedAt: new Date().toISOString(),
                  })
                }
                placeholder="e.g. Customer Billing Portal"
                className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
            </div>

            <div>
              <label
                htmlFor="scope-environment"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Authorized Environment
              </label>
              <select
                id="scope-environment"
                value={charter.environment}
                onChange={(e) =>
                  onChangeCharter({
                    ...charter,
                    environment: e.target.value as ScopeCharter['environment'],
                    updatedAt: new Date().toISOString(),
                  })
                }
                className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              >
                <option value="Local">Local workstation</option>
                <option value="Staging">Staging environment</option>
                <option value="Internal QA">Internal QA sandbox</option>
                <option value="Authorized Production">Authorized production review</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="scope-owner-email"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Approving Owner Email
              </label>
              <input
                id="scope-owner-email"
                type="email"
                value={charter.ownerEmail}
                onChange={(e) => {
                  setCharterError(null);
                  onChangeCharter({
                    ...charter,
                    ownerEmail: e.target.value,
                    updatedAt: new Date().toISOString(),
                  });
                }}
                placeholder="app-owner@company.com"
                className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="scope-notes"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Scope Boundaries &amp; Out-of-Scope Notes
            </label>
            <input
              id="scope-notes"
              type="text"
              value={charter.scopeNotes}
              onChange={(e) =>
                onChangeCharter({
                  ...charter,
                  scopeNotes: e.target.value,
                  updatedAt: new Date().toISOString(),
                })
              }
              className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={charter.authorizedConfirmed}
              onChange={(e) =>
                onChangeCharter({
                  ...charter,
                  authorizedConfirmed: e.target.checked,
                  updatedAt: new Date().toISOString(),
                })
              }
              className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
            />
            <span>
              I confirm this review covers only systems owned by my organization or explicitly authorized in writing. Comply OS performs passive local inspection only and never sends requests or probes to external targets.
            </span>
          </label>
        </div>
      </section>

      {/* Section 2: Local HTTP Response Header & Cookie Hardening Analyzer */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden">
        <div className="px-6 py-4 bg-gradient-to-r from-[#F3F7FF] to-[#F0FDFA] border-b border-slate-200/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#0F766E]" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900">
                02. HTTP Header &amp; Cookie Hardening Analyzer (Local Paste)
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-600">
              Paste captured HTTP response headers from your browser DevTools or local proxy to inspect missing defensive directives offline.
            </p>
          </div>

          <div className="no-print flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                setHeaderValidationNote(null);
                onChangeRawHeaders(SAMPLE_WEAK_HEADERS);
              }}
              className="px-3 py-1.5 text-xs font-medium text-[#C2410C] bg-[#FFF7ED] hover:bg-[#FFEDD5] border border-[#FED7AA] rounded-md transition-colors whitespace-nowrap"
            >
              Load Weak Sample
            </button>
            <button
              type="button"
              onClick={() => {
                setHeaderValidationNote(null);
                onChangeRawHeaders(SAMPLE_HARDENED_HEADERS);
              }}
              className="px-3 py-1.5 text-xs font-medium text-[#047857] bg-[#ECFDF5] hover:bg-[#D1FAE5] border border-[#A7F3D0] rounded-md transition-colors whitespace-nowrap"
            >
              Load Hardened Sample
            </button>
            <button
              type="button"
              onClick={handleClearHeaders}
              className="px-3 py-1.5 text-xs font-medium text-slate-600 bg-white hover:bg-slate-50 border border-slate-200 rounded-md transition-colors whitespace-nowrap"
            >
              Clear
            </button>
          </div>
        </div>

        <div className="p-6 grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-5 space-y-2">
            <label
              htmlFor="raw-headers-input"
              className="block text-xs font-medium text-slate-700"
            >
              Raw HTTP Response Headers
            </label>
            <textarea
              id="raw-headers-input"
              rows={11}
              value={rawHeaders}
              onChange={(e) => {
                setHeaderValidationNote(null);
                onChangeRawHeaders(e.target.value);
              }}
              placeholder="Paste response headers (e.g., Strict-Transport-Security, Content-Security-Policy, Set-Cookie)..."
              className="w-full p-3.5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
            {headerValidationNote && (
              <p className="text-xs text-slate-500">{headerValidationNote}</p>
            )}
          </div>

          <div className="xl:col-span-7 space-y-4">
            {headerResult.parsedHeaderCount === 0 ? (
              <div className="p-8 bg-slate-50 border border-dashed border-slate-300 rounded-lg text-center">
                <p className="text-sm font-medium text-slate-800">
                  No response headers pasted yet
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  Paste headers from your staging endpoint or click &ldquo;Load Weak Sample&rdquo; above to see defensive hardening checks.
                </p>
              </div>
            ) : headerResult.findings.length === 0 ? (
              <div className="p-6 bg-[#ECFDF5]/70 border border-[#A7F3D0] rounded-lg space-y-3">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 text-[#16A34A]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900">
                    All Checked Defensive Headers Passed
                  </h3>
                </div>
                <ul className="space-y-1 text-xs text-slate-700 list-disc pl-5">
                  {headerResult.passedChecks.map((check, i) => (
                    <li key={i}>{check}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="border border-slate-200 rounded-lg overflow-hidden divide-y divide-slate-100">
                {headerResult.findings.map((finding) => (
                  <div key={finding.id} className="p-4 space-y-2 bg-white hover:bg-slate-50/70 transition-colors">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <SeverityText severity={finding.severity} />
                        <span className="text-slate-300" aria-hidden="true">/</span>
                        <span className="text-xs font-semibold text-slate-900">
                          {finding.title}
                        </span>
                      </div>
                      <span className="text-[11px] font-mono text-slate-500">
                        {finding.header}
                      </span>
                    </div>

                    <p className="text-xs text-slate-600 leading-relaxed">
                      <strong className="text-slate-800 font-medium">Impact:</strong> {finding.impact}
                    </p>

                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-md">
                      <code className="text-[11px] font-mono text-slate-800 break-words min-w-0 pr-2">
                        {finding.recommendedHeader}
                      </code>
                      <button
                        type="button"
                        onClick={() => handleCopyRecommended(finding.id, finding.recommendedHeader)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap shrink-0"
                      >
                        {copiedId === finding.id ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                            Copy Fix
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {headerResult.passedChecks.length > 0 && headerResult.findings.length > 0 && (
              <div className="px-4 py-3 bg-[#ECFDF5]/60 border border-[#A7F3D0] rounded-lg text-xs text-slate-700">
                <strong className="font-semibold text-[#047857]">Already passing:</strong>{' '}
                {headerResult.passedChecks.join(' · ')}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Section 3: OWASP & Resilience Self-Assessment Checklist */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden">
        <div className="px-6 py-4 bg-[#F8FAFF] border-b border-slate-200/80 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <ClipboardCheck className="h-4 w-4 text-[#1D4ED8] shrink-0" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900">
                03. OWASP &amp; Resilience Self-Assessment Checklist
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-600">
              Review key vulnerability and outage controls manually alongside findings automatically correlated from your local codebase scan ({activeReport.projectName}).
            </p>
          </div>

          <div
            className="no-print inline-flex flex-wrap sm:flex-nowrap items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md shrink-0 self-start xl:self-auto"
            role="group"
            aria-label="Filter self-assessment controls"
          >
            {(
              [
                ['all', 'All (10)'],
                ['flagged', 'Flagged in Code'],
                ['unreviewed', 'Unreviewed'],
                ['needs_fix', 'Needs Fix'],
                ['verified', 'Verified'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setStatusFilter(val)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  statusFilter === val
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {filteredControls.length === 0 ? (
          <div className="px-6 py-10 text-center text-xs text-slate-500">
            No controls match the selected filter.
          </div>
        ) : (
          <div className="divide-y divide-slate-200/80">
            {filteredControls.map((control) => {
              const entry = checklistState[control.id] ?? {
                status: 'unreviewed' as ReviewStatus,
                notes: '',
                updatedAt: '',
              };
              const related = getRelatedCodeFindings(control, activeReport);
              const isExpanded = expandedControlId === control.id;

              return (
                <div key={control.id} className="bg-white">
                  <div className="px-6 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                    <button
                      type="button"
                      onClick={() => setExpandedControlId(isExpanded ? null : control.id)}
                      aria-expanded={isExpanded}
                      className="text-left flex-1 min-w-0 group"
                    >
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-700">
                          {control.id}
                        </span>
                        <span className="text-slate-300" aria-hidden="true">·</span>
                        <span className="text-[#4338CA] font-medium">{control.standard}</span>
                        <span className="text-slate-300" aria-hidden="true">·</span>
                        <span className="text-slate-500">{control.category}</span>
                        {related.length > 0 && (
                          <>
                            <span className="text-slate-300" aria-hidden="true">·</span>
                            <span className="inline-flex items-center gap-1 text-[#C2410C] font-medium tabular-nums">
                              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                              {related.length} linked in code scan
                            </span>
                          </>
                        )}
                      </div>
                      <h3 className="mt-1 text-sm font-semibold text-slate-900 group-hover:text-[#1D4ED8] transition-colors">
                        {control.title}
                      </h3>
                    </button>

                    <div className="flex items-center gap-3 shrink-0">
                      <label htmlFor={`status-${control.id}`} className="sr-only">
                        Review status for {control.title}
                      </label>
                      <select
                        id={`status-${control.id}`}
                        value={entry.status}
                        onChange={(e) =>
                          updateControl(control.id, {
                            status: e.target.value as ReviewStatus,
                          })
                        }
                        className={`px-3 py-1.5 text-xs font-medium rounded-md border focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 ${
                          entry.status === 'verified'
                            ? 'bg-[#ECFDF5] text-[#047857] border-[#A7F3D0]'
                            : entry.status === 'needs_fix'
                              ? 'bg-[#FFF5F5] text-[#DC2626] border-red-200'
                              : entry.status === 'na'
                                ? 'bg-slate-100 text-slate-600 border-slate-300'
                                : 'bg-white text-slate-700 border-slate-300'
                        }`}
                      >
                        {(Object.keys(STATUS_LABELS) as ReviewStatus[]).map((st) => (
                          <option key={st} value={st}>
                            {STATUS_LABELS[st]}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="px-6 pb-5 pt-1 bg-slate-50/60 border-t border-slate-100 space-y-4 text-xs">
                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3">
                        <div>
                          <h4 className="font-semibold text-slate-900">What to Verify</h4>
                          <p className="mt-1 text-slate-600 leading-relaxed">
                            {control.checkObjective}
                          </p>
                        </div>
                        <div>
                          <h4 className="font-semibold text-slate-900">Recommended Hardening</h4>
                          <p className="mt-1 text-slate-600 leading-relaxed">
                            {control.remediationGuidance}
                          </p>
                        </div>
                      </div>

                      {entry.status === 'verified' && related.length > 0 && (
                        <div
                          role="alert"
                          className="p-3 bg-red-50 border border-red-200 rounded-lg text-[#991B1B] flex items-start gap-2"
                        >
                          <AlertTriangle className="h-4 w-4 text-[#DC2626] shrink-0 mt-0.5" aria-hidden="true" />
                          <span>
                            <strong>Audit Conflict:</strong> This control is marked <strong>Verified</strong> while{' '}
                            <strong>{related.length} active linked {related.length === 1 ? 'finding remains' : 'findings remain'}</strong>{' '}
                            open in {activeReport.projectName}. Resolve or document a formal risk acceptance before sign-off.
                          </span>
                        </div>
                      )}

                      {related.length > 0 && (
                        <div className="p-3.5 bg-[#FFF7ED] border border-[#FED7AA] rounded-lg space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-[#9A3412]">
                              Correlated Local Code Findings ({related.length})
                            </span>
                            <button
                              type="button"
                              onClick={onOpenCodeAudit}
                              className="inline-flex items-center gap-1 font-semibold text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                            >
                              Inspect in Audit Workspace
                              <ArrowRight className="h-3 w-3" aria-hidden="true" />
                            </button>
                          </div>
                          <ul className="space-y-1 font-mono text-[11px] text-slate-800">
                            {related.slice(0, 4).map((item) => (
                              <li key={item.id}>
                                [{item.severity.toUpperCase()}] {item.ruleId} · {item.filePath}:{item.line} — {item.title}
                              </li>
                            ))}
                          </ul>
                          {related.length > 4 && (
                            <p className="text-[11px] text-[#9A3412] font-medium">
                              + {related.length - 4} more linked finding{related.length - 4 === 1 ? '' : 's'} — open Audit Workspace to review all.
                            </p>
                          )}
                        </div>
                      )}

                      <div>
                        <label
                          htmlFor={`notes-${control.id}`}
                          className="block font-semibold text-slate-900 mb-1"
                        >
                          Local Evidence / Remediation Notes
                        </label>
                        <textarea
                          id={`notes-${control.id}`}
                          rows={2}
                          value={entry.notes}
                          onChange={(e) =>
                            updateControl(control.id, { notes: e.target.value })
                          }
                          placeholder="Record verification evidence, owner, ticket ID, or staging check observations..."
                          className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
