import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FolderOpen,
  GitCompare,
  Plus,
  Printer,
  Save,
  Search,
  XOctagon,
} from 'lucide-react';
import type {
  AuditFinding,
  AuditPolicy,
  AuditReport,
  FindingSeverity,
  LocalFile,
  RolloutDiffResult,
  SuppressionEntry,
} from '../engine/types';
import { runLocalAudit } from '../engine/analyzer';
import { evaluateFeatureRollout } from '../engine/diff';
import {
  exportFindingsCsv,
  exportRolloutJson,
  exportRolloutMarkdown,
  redactSecrets,
} from '../engine/export';
import { SAMPLE_ROLLOUT_PAIRS } from '../data/samples';
import { triggerLocalDownload } from '../utils/localFileReader';
import { CategoryText, SeverityText, VerdictText } from './SeverityLabel';
import { LocalIntakeModal } from './LocalIntakeModal';

interface RolloutGateViewProps {
  baselineReport: AuditReport;
  policy: AuditPolicy;
  suppressions: SuppressionEntry[];
  onRecordRollout: (diff: RolloutDiffResult) => void;
}

type DiffTab = 'introduced' | 'resolved' | 'carriedOver';

export function RolloutGateView({
  baselineReport,
  policy,
  suppressions,
  onRecordRollout,
}: RolloutGateViewProps) {
  const [selectedPairId, setSelectedPairId] = useState<string>(SAMPLE_ROLLOUT_PAIRS[0].id);
  const [customBaseline, setCustomBaseline] = useState<AuditReport | null>(null);
  const [customCandidate, setCustomCandidate] = useState<AuditReport | null>(null);
  const [intakeTarget, setIntakeTarget] = useState<'baseline' | 'candidate' | null>(null);

  // Quick inline candidate file simulation
  const [showPatchBox, setShowPatchBox] = useState(false);
  const [patchPath, setPatchPath] = useState('src/api/featureRollout.ts');
  const [patchContent, setPatchContent] = useState('');
  const [patchError, setPatchError] = useState<string | null>(null);

  const [diffTab, setDiffTab] = useState<DiffTab>('introduced');
  const [diffSearch, setDiffSearch] = useState('');
  const [diffSeverity, setDiffSeverity] = useState<'all' | FindingSeverity>('all');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [savedToast, setSavedToast] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [copiedTicket, setCopiedTicket] = useState(false);

  function handleCopyFix(code: string) {
    navigator.clipboard?.writeText(code).catch(() => {});
    setCopiedFix(true);
    setTimeout(() => setCopiedFix(false), 1800);
  }

  function handleCopyTicket(finding: AuditFinding) {
    const ticket = [
      `### [${finding.severity.toUpperCase()}] ${finding.ruleId} — ${finding.title}`,
      `- **Delta Tab:** ${diffTab === 'introduced' ? 'New Risk Introduced' : diffTab === 'resolved' ? 'Resolved' : 'Carried Over'}`,
      `- **Location:** \`${finding.filePath}:${finding.line}:${finding.column}\``,
      `- **Reference:** ${finding.cweOrPattern}`,
      `- **Code (redacted):** \`${redactSecrets(finding.snippet)}\``,
      `- **Blast Radius:** ${finding.blastRadius}`,
      `- **Required Fix:** ${finding.remediation}`,
    ].join('\n');
    navigator.clipboard?.writeText(ticket).catch(() => {});
    setCopiedTicket(true);
    setTimeout(() => setCopiedTicket(false), 1800);
  }

  const activePair = useMemo(
    () => SAMPLE_ROLLOUT_PAIRS.find((p) => p.id === selectedPairId) ?? SAMPLE_ROLLOUT_PAIRS[0],
    [selectedPairId]
  );

  const effectiveBaseline = useMemo(() => {
    if (customBaseline) return customBaseline;
    if (selectedPairId === 'current-workspace') return baselineReport;
    return runLocalAudit(activePair.baselineFiles, {
      projectName: activePair.baselineName,
      sourceType: 'sample',
      policy,
      suppressions,
    });
  }, [customBaseline, selectedPairId, baselineReport, activePair, policy, suppressions]);

  const effectiveCandidate = useMemo(() => {
    if (customCandidate) return customCandidate;
    return runLocalAudit(activePair.candidateFiles, {
      projectName: activePair.candidateName,
      sourceType: 'sample',
      policy,
      suppressions,
    });
  }, [customCandidate, activePair, policy, suppressions]);

  const diffResult = useMemo(
    () => evaluateFeatureRollout(effectiveBaseline, effectiveCandidate, policy),
    [effectiveBaseline, effectiveCandidate, policy]
  );

  const currentList: AuditFinding[] =
    diffTab === 'introduced'
      ? diffResult.introduced
      : diffTab === 'resolved'
        ? diffResult.resolved
        : diffResult.carriedOver;

  const filteredList = useMemo(() => {
    const q = diffSearch.trim().toLowerCase();
    return currentList.filter((f) => {
      if (diffSeverity !== 'all' && f.severity !== diffSeverity) return false;
      if (!q) return true;
      return (
        f.ruleId.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.filePath.toLowerCase().includes(q)
      );
    });
  }, [currentList, diffSearch, diffSeverity]);

  const selectedFinding = useMemo(
    () => filteredList.find((f) => f.id === selectedFindingId) ?? filteredList[0] ?? null,
    [filteredList, selectedFindingId]
  );

  function handleSelectPreset(pairId: string) {
    setSelectedPairId(pairId);
    setCustomBaseline(null);
    setCustomCandidate(null);
    setDiffTab('introduced');
    setSelectedFindingId(null);
    setSavedToast(false);
  }

  function handleApplyInlinePatch(e: React.FormEvent) {
    e.preventDefault();
    const path = patchPath.trim();
    if (!path) {
      setPatchError('Enter a target file path (for example, src/api/featureRollout.ts).');
      return;
    }
    if (!patchContent.trim()) {
      setPatchError('Enter the modified or newly added code to test in this feature rollout.');
      return;
    }
    setPatchError(null);
    const mergedFiles: LocalFile[] = [
      ...effectiveBaseline.files.filter((f) => f.path !== path),
      { path, content: patchContent },
    ];
    const nextCandidate = runLocalAudit(mergedFiles, {
      projectName: `Candidate Patch (${path})`,
      sourceType: 'paste',
      policy,
      suppressions,
    });
    setCustomBaseline(effectiveBaseline);
    setCustomCandidate(nextCandidate);
    setShowPatchBox(false);
    setPatchContent('');
    setDiffTab('introduced');
    setSavedToast(false);
  }

  function handleSaveToHistory() {
    onRecordRollout(diffResult);
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 2400);
  }

  const verdictSurface =
    diffResult.verdict === 'block'
      ? 'bg-red-50/70 border-red-200'
      : diffResult.verdict === 'warn'
        ? 'bg-amber-50/70 border-amber-200'
        : 'bg-emerald-50/70 border-emerald-200';

  return (
    <div className="space-y-6">
      {/* Rollout Scenario Controls */}
      <section className="no-print bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-900">
              Feature Rollout Gate
            </h1>
            <p className="mt-1 text-xs text-slate-600 max-w-2xl">
              Compare your current production baseline against any upcoming feature build locally to catch newly introduced security holes, missing timeouts, or irreversible rollout hazards before deployment.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIntakeTarget('baseline')}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              Load Baseline Folder
            </button>
            <button
              type="button"
              onClick={() => setIntakeTarget('candidate')}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <GitCompare className="h-3.5 w-3.5" aria-hidden="true" />
              Load Candidate Build
            </button>
          </div>
        </div>

        {/* Preset Switcher & Inline Rollout Simulation */}
        <div className="mt-5 pt-5 border-t border-slate-200 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-xs font-medium text-slate-500 mr-1 shrink-0">
              Baseline / Scenarios:
            </span>
            <button
              type="button"
              onClick={() => {
                setSelectedPairId('current-workspace');
                setCustomBaseline(baselineReport);
                setCustomCandidate(null);
                setDiffTab('introduced');
                setSelectedFindingId(null);
                setSavedToast(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors text-left max-w-full break-words ${
                selectedPairId === 'current-workspace' ||
                (customBaseline && customBaseline.id === baselineReport.id)
                  ? 'bg-[#1D4ED8]/10 text-[#1D4ED8] border-[#1D4ED8]/40'
                  : 'bg-white text-slate-700 border-slate-200 hover:border-slate-300 hover:bg-slate-50'
              }`}
            >
              Active Workspace: {baselineReport.projectName}
            </button>
            {SAMPLE_ROLLOUT_PAIRS.map((pair) => {
              const active = !customCandidate && !customBaseline && selectedPairId === pair.id;
              return (
                <button
                  key={pair.id}
                  type="button"
                  onClick={() => handleSelectPreset(pair.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors text-left max-w-full break-words ${
                    active
                      ? 'bg-[#1D4ED8]/10 text-[#1D4ED8] border-[#1D4ED8]/40'
                      : 'bg-white text-slate-700 border-slate-200 hover:border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  {pair.name}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => {
              setShowPatchBox((prev) => !prev);
              setPatchError(null);
            }}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap shrink-0 self-start lg:self-auto"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {showPatchBox ? 'Hide Patch Simulator' : 'Simulate Candidate File Change'}
          </button>
        </div>

        {showPatchBox && (
          <form
            onSubmit={handleApplyInlinePatch}
            className="mt-4 pt-4 border-t border-slate-200 space-y-3"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="rollout-patch-path"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Added or Modified File Path
                </label>
                <input
                  id="rollout-patch-path"
                  type="text"
                  value={patchPath}
                  onChange={(e) => setPatchPath(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
              <div className="flex items-end">
                <p className="text-xs text-slate-500">
                  Evaluates this file against the current baseline ({effectiveBaseline.projectName}) using your local policy thresholds.
                </p>
              </div>
            </div>

            <div>
              <label
                htmlFor="rollout-patch-code"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Candidate Code or Config Content
              </label>
              <textarea
                id="rollout-patch-code"
                rows={5}
                value={patchContent}
                onChange={(e) => setPatchContent(e.target.value)}
                placeholder="Example: const res = await fetch('https://upstream.api/v1/orders'); // Missing timeout"
                className="w-full px-3 py-2 text-xs font-mono text-slate-900 bg-slate-50 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
            </div>

            {patchError && (
              <p role="alert" className="text-xs text-[#DC2626]">
                {patchError}
              </p>
            )}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowPatchBox(false)}
                className="px-3 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                Evaluate Feature Rollout
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Release Gate Verdict Banner */}
      <section
        aria-label="Release gate verdict"
        className={`border rounded-lg p-5 ${verdictSurface}`}
      >
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            {diffResult.verdict === 'block' ? (
              <XOctagon
                className="h-5 w-5 text-[#DC2626] shrink-0 mt-0.5"
                aria-hidden="true"
              />
            ) : diffResult.verdict === 'warn' ? (
              <AlertTriangle
                className="h-5 w-5 text-[#B45309] shrink-0 mt-0.5"
                aria-hidden="true"
              />
            ) : (
              <CheckCircle2
                className="h-5 w-5 text-[#16A34A] shrink-0 mt-0.5"
                aria-hidden="true"
              />
            )}

            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-900">
                  {diffResult.verdict === 'block'
                    ? 'Rollout Blocked by Local Policy'
                    : diffResult.verdict === 'warn'
                      ? 'Rollout Eligible with Advisory Warnings'
                      : 'Rollout Cleared for Production'}
                </h2>
                <span className="text-xs text-slate-500" aria-hidden="true">·</span>
                <VerdictText verdict={diffResult.verdict} />
              </div>

              <p className="mt-1 text-xs text-slate-700 font-mono">
                {diffResult.baselineName} → {diffResult.candidateName}
              </p>

              <ul className="mt-2.5 space-y-1 text-xs text-slate-800 list-disc pl-4">
                {diffResult.reasons.map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>
          </div>

          <div className="no-print flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Printer className="h-3.5 w-3.5" aria-hidden="true" />
              Print / PDF
            </button>
            <button
              type="button"
              onClick={handleSaveToHistory}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              {savedToast ? 'Saved to History' : 'Log Gate Decision'}
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  'rollout-gate-verdict.json',
                  exportRolloutJson(diffResult, policy),
                  'application/json'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 text-[#4338CA]" aria-hidden="true" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  'rollout-gate-verdict.md',
                  exportRolloutMarkdown(diffResult),
                  'text/markdown'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export Verdict
            </button>
          </div>
        </div>
      </section>

      {/* Diff Summary Metrics */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden">
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-slate-200/80">
          <div
            className={`px-6 py-4 bg-gradient-to-br ${
              diffResult.introduced.length > 0 ? 'from-[#FFF5F5]' : 'from-[#ECFDF5]'
            } to-white`}
          >
            <p className="text-xs font-medium text-slate-600">New Risks Introduced</p>
            <p
              className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
                diffResult.introduced.length > 0 ? 'text-[#DC2626]' : 'text-[#16A34A]'
              }`}
            >
              +{diffResult.introduced.length}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Delta introduced in candidate</p>
          </div>
          <div className="px-6 py-4 bg-gradient-to-br from-[#ECFDF5] to-white">
            <p className="text-xs font-medium text-[#047857]">Baseline Risks Resolved</p>
            <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-[#16A34A]">
              -{diffResult.resolved.length}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Remediated in this rollout</p>
          </div>
          <div className="px-6 py-4 bg-gradient-to-br from-[#FFF8EE] to-white">
            <p className="text-xs font-medium text-[#9A3412]">Carried Over</p>
            <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {diffResult.carriedOver.length}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Pre-existing baseline findings</p>
          </div>
          <div className="px-6 py-4 bg-gradient-to-br from-[#EFF6FF] to-white">
            <p className="text-xs font-medium text-[#1E40AF]">File Diff Scope</p>
            <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {diffResult.filesChanged + diffResult.filesAdded + diffResult.filesRemoved}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
              {diffResult.filesChanged} changed · {diffResult.filesAdded} added · {diffResult.filesRemoved} removed
            </p>
          </div>
        </div>
      </section>

      {/* Segmented Diff Tabs & Table/Inspector */}
      <section className="space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div
            className="flex flex-wrap items-center gap-0.5 p-0.5 bg-slate-100 border border-slate-200 rounded-md w-fit max-w-full"
            role="tablist"
            aria-label="Rollout finding categories"
          >
            <button
              type="button"
              role="tab"
              aria-selected={diffTab === 'introduced'}
              onClick={() => {
                setDiffTab('introduced');
                setSelectedFindingId(null);
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                diffTab === 'introduced'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              New Risks Introduced ({diffResult.introduced.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={diffTab === 'resolved'}
              onClick={() => {
                setDiffTab('resolved');
                setSelectedFindingId(null);
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                diffTab === 'resolved'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Resolved ({diffResult.resolved.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={diffTab === 'carriedOver'}
              onClick={() => {
                setDiffTab('carriedOver');
                setSelectedFindingId(null);
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                diffTab === 'carriedOver'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Carried Over ({diffResult.carriedOver.length})
            </button>
          </div>

          {currentList.length > 0 && (
            <div className="no-print flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-56">
                <Search
                  className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <label htmlFor="rollout-diff-search" className="sr-only">
                  Filter rollout delta findings
                </label>
                <input
                  id="rollout-diff-search"
                  type="search"
                  value={diffSearch}
                  onChange={(e) => setDiffSearch(e.target.value)}
                  placeholder="Filter rule or file..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
              <select
                aria-label="Filter rollout delta by severity"
                value={diffSeverity}
                onChange={(e) =>
                  setDiffSeverity(e.target.value as 'all' | FindingSeverity)
                }
                className="px-2.5 py-1.5 text-xs text-slate-700 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload(
                    `rollout-${diffTab}.csv`,
                    exportFindingsCsv(filteredList),
                    'text/csv'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                Export CSV
              </button>
            </div>
          )}
        </div>

        {currentList.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-lg px-6 py-10 text-center">
            <CheckCircle2
              className="h-7 w-7 mx-auto text-[#16A34A]"
              aria-hidden="true"
            />
            <p className="mt-2 text-sm font-medium text-slate-900">
              {diffTab === 'introduced'
                ? 'Zero new risks introduced in this rollout'
                : diffTab === 'resolved'
                  ? 'No baseline findings were resolved in this diff'
                  : 'Zero carried-over baseline risks remain'}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              Switch tabs above to inspect resolved fixes or carried-over baseline findings.
            </p>
          </div>
        ) : filteredList.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-lg px-6 py-8 text-center space-y-2 text-xs text-slate-600">
            <p>No rollout findings match your current search or severity filter.</p>
            <button
              type="button"
              onClick={() => {
                setDiffSearch('');
                setDiffSeverity('all');
              }}
              className="font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
            >
              Reset delta filters
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.25fr)_minmax(340px,0.85fr)] gap-6 items-start">
            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden min-w-0">
              {/* Mobile Card View */}
              <div className="md:hidden divide-y divide-slate-100 text-xs">
                {filteredList.map((f) => {
                  const active = selectedFinding?.id === f.id;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedFindingId(f.id)}
                      className={`w-full text-left p-4 space-y-1.5 transition-colors ${
                        active ? 'bg-[#1D4ED8]/[0.06]' : 'hover:bg-slate-50/90'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <SeverityText severity={f.severity} />
                          <CategoryText category={f.category} />
                        </div>
                        <span className="font-mono tabular-nums text-slate-500">:{f.line}</span>
                      </div>
                      <div className="font-medium text-slate-900">{f.title}</div>
                      <div className="text-[11px] font-mono text-slate-500 break-all">
                        {f.ruleId} · {f.filePath}
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Desktop Table View */}
              <div className="hidden md:block">
                <table className="w-full text-left border-collapse table-fixed">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-medium text-slate-600">
                      <th className="py-2.5 pl-4 pr-2 w-24 whitespace-nowrap">Severity</th>
                      <th className="py-2.5 px-2 w-28 whitespace-nowrap">Category</th>
                      <th className="py-2.5 px-3">Delta Finding</th>
                      <th className="py-2.5 pl-2 pr-4 w-16 text-right whitespace-nowrap">Line</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {filteredList.map((f) => {
                      const active = selectedFinding?.id === f.id;
                      return (
                        <tr
                          key={f.id}
                          className={
                            active ? 'bg-[#1D4ED8]/[0.06]' : 'hover:bg-slate-50/90'
                          }
                        >
                          <td className="py-3 pl-4 pr-2 align-top">
                            <SeverityText severity={f.severity} />
                          </td>
                          <td className="py-3 px-2 align-top">
                            <CategoryText category={f.category} />
                          </td>
                          <td className="py-3 px-3 align-top min-w-0">
                            <button
                              type="button"
                              onClick={() => setSelectedFindingId(f.id)}
                              className="text-left w-full group focus-visible:outline-none focus-visible:underline"
                            >
                              <div className="font-medium text-slate-900 group-hover:text-[#1D4ED8] leading-snug">
                                {f.title}
                              </div>
                              <div className="mt-0.5 text-[11px] font-mono text-slate-500 break-all">
                                {f.ruleId} · {f.filePath}
                              </div>
                            </button>
                          </td>
                          <td className="py-3 pl-2 pr-4 align-top text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                            :{f.line}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedFinding && (
              <aside className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs min-w-0">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityText severity={selectedFinding.severity} />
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
                  <h3 className="mt-2 text-sm font-semibold text-slate-900">
                    {selectedFinding.title}
                  </h3>
                  <p className="mt-0.5 font-mono text-slate-600 break-all">
                    {selectedFinding.filePath}:{selectedFinding.line}
                  </p>
                </div>

                <pre className="p-3 bg-slate-50 border border-slate-200 text-slate-900 rounded-md overflow-x-auto font-mono text-[11px]">
                  <code>{selectedFinding.rawLine ?? selectedFinding.snippet}</code>
                </pre>

                <div>
                  <h4 className="font-semibold text-slate-900">Why this matters in rollout</h4>
                  <p className="mt-1 text-slate-600 leading-relaxed">
                    {selectedFinding.blastRadius}
                  </p>
                </div>

                <div>
                  <h4 className="font-semibold text-slate-900">Required Fix Before Merge</h4>
                  <p className="mt-1 text-slate-600 leading-relaxed">
                    {selectedFinding.remediation}
                  </p>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <h4 className="font-semibold text-slate-900">Safe Pattern Reference</h4>
                    <button
                      type="button"
                      onClick={() => handleCopyFix(selectedFinding.safeExample)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                    >
                      {copiedFix ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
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
              </aside>
            )}
          </div>
        )}
      </section>

      <LocalIntakeModal
        open={intakeTarget !== null}
        title={
          intakeTarget === 'baseline'
            ? 'Load Baseline Build Locally'
            : 'Load Candidate Feature Build Locally'
        }
        subtitle="Compare two local folders or file sets directly in browser memory."
        onClose={() => setIntakeTarget(null)}
        onFilesReady={({ projectName, sourceType, files }) => {
          const scanned = runLocalAudit(files, {
            projectName,
            sourceType,
            policy,
            suppressions,
          });
          if (intakeTarget === 'baseline') {
            setCustomBaseline(scanned);
          } else {
            setCustomCandidate(scanned);
          }
          setDiffTab('introduced');
          setSavedToast(false);
        }}
      />
    </div>
  );
}
