import React, { Suspense, lazy, useEffect, useMemo, useState } from 'react';
import {
  FolderOpen,
  GitCompare,
  Globe,
  History,
  Lock,
  Menu,
  Scale,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { SAMPLE_WORKSPACES } from './data/samples';
import { applySuppressionsToReport, isSuppressionExpired, runLocalAudit } from './engine/analyzer';
import { DEFAULT_POLICY, RULE_PACK_VERSION } from './engine/rules';
import {
  DEFAULT_SCOPE_CHARTER,
  SAMPLE_WEAK_HEADERS,
  type ChecklistStateMap,
  type ScopeCharter,
} from './engine/selfAssessment';
import type {
  AuditFinding,
  AuditPolicy,
  AuditReport,
  GateVerdict,
  HistoryRecord,
  LocalFile,
  RolloutDiffResult,
  SkippedFileInfo,
  SuppressionEntry,
} from './engine/types';
import {
  DEFAULT_EXTERNAL_AUDIT_STATE,
  loadChecklistState,
  loadExternalAuditState,
  loadHistory,
  loadPolicy,
  loadSavedHeaders,
  loadScopeCharter,
  loadSuppressions,
  saveChecklistState,
  saveExternalAuditState,
  saveHistory,
  savePolicy,
  saveSavedHeaders,
  saveScopeCharter,
  saveSuppressions,
  type ExternalAuditState,
  type RestoredLocalBundle,
} from './utils/storage';
import { AuditWorkspace } from './components/AuditWorkspace';
import { ExternalAuditView } from './components/ExternalAuditView';
import { LocalIntakeModal } from './components/LocalIntakeModal';
import { LandingPage } from './components/LandingPage';
import { BrandLogo } from './components/BrandLogo';

const RolloutGateView = lazy(() =>
  import('./components/RolloutGateView').then((m) => ({ default: m.RolloutGateView }))
);
const SelfAssessmentView = lazy(() =>
  import('./components/SelfAssessmentView').then((m) => ({ default: m.SelfAssessmentView }))
);
const PolicyRulesView = lazy(() =>
  import('./components/PolicyRulesView').then((m) => ({ default: m.PolicyRulesView }))
);
const AuditHistoryView = lazy(() =>
  import('./components/AuditHistoryView').then((m) => ({ default: m.AuditHistoryView }))
);
const LocalPrivacyView = lazy(() =>
  import('./components/LocalPrivacyView').then((m) => ({ default: m.LocalPrivacyView }))
);
const TrustView = lazy(() =>
  import('./components/TrustView').then((m) => ({ default: m.TrustView }))
);

type NavSection = 'workspace' | 'rollout' | 'external' | 'selfcheck' | 'policy' | 'history' | 'privacy' | 'trust';

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'workspace', label: 'Audit Workspace', icon: Shield },
  { id: 'rollout', label: 'Rollout Gate', icon: GitCompare },
  { id: 'external', label: 'Website & GitHub', icon: Globe },
  { id: 'selfcheck', label: 'Ethical Testing', icon: ShieldCheck },
  { id: 'policy', label: 'Policy & Rules', icon: SlidersHorizontal },
  { id: 'history', label: 'Audit History', icon: History },
  { id: 'privacy', label: 'Local CLI & Privacy', icon: Lock },
  { id: 'trust', label: 'Trust, India & Pricing', icon: Scale },
];

function computeBaselineVerdict(report: AuditReport, policy: AuditPolicy): GateVerdict {
  if (report.summary.bySeverity.critical > policy.maxTotalCritical) {
    return 'block';
  }
  if (
    report.summary.bySeverity.high > policy.maxTotalHigh ||
    (report.summary.bySeverity.high > 0 &&
      (policy.blockOnNewHighSecurity || policy.blockOnNewHighDisruption))
  ) {
    return 'warn';
  }
  return 'pass';
}

export default function App() {
  const [viewMode, setViewMode] = useState<'landing' | 'console'>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (params.get('autostart') === '1') return 'console';
    }
    return 'landing';
  });
  const [activeNav, setActiveNav] = useState<NavSection>('workspace');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [intakeOpen, setIntakeOpen] = useState(false);

  const [policy, setPolicy] = useState<AuditPolicy>(() => loadPolicy());
  const [suppressions, setSuppressions] = useState<SuppressionEntry[]>(() =>
    loadSuppressions()
  );
  const [history, setHistory] = useState<HistoryRecord[]>(() => loadHistory());
  const [charter, setCharter] = useState<ScopeCharter>(() => loadScopeCharter());
  const [rawHeaders, setRawHeaders] = useState<string>(() => loadSavedHeaders());
  const [checklistState, setChecklistState] = useState<ChecklistStateMap>(() =>
    loadChecklistState()
  );
  const [externalAudit, setExternalAudit] = useState<ExternalAuditState>(() =>
    loadExternalAuditState()
  );
  const [pendingAutoWebUrl, setPendingAutoWebUrl] = useState<string | null>(null);
  const [sessionScanCount, setSessionScanCount] = useState(1);
  const [lastSkippedInfo, setLastSkippedInfo] = useState<{
    count: number;
    files: SkippedFileInfo[];
  } | null>(null);

  const [rawBaselineSource, setRawBaselineSource] = useState<{
    projectName: string;
    sourceType: AuditReport['sourceType'];
    files: LocalFile[];
  }>(() => ({
    projectName: SAMPLE_WORKSPACES[0].name,
    sourceType: 'sample',
    files: SAMPLE_WORKSPACES[0].files,
  }));

  const [activeReport, setActiveReport] = useState<AuditReport>(() =>
    runLocalAudit(SAMPLE_WORKSPACES[0].files, {
      projectName: SAMPLE_WORKSPACES[0].name,
      sourceType: 'sample',
      policy: loadPolicy(),
      suppressions: loadSuppressions(),
    })
  );

  // Sync policy, suppressions, and history strictly to localStorage
  useEffect(() => {
    savePolicy(policy);
  }, [policy]);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, [activeNav, viewMode]);

  useEffect(() => {
    saveSuppressions(suppressions);
  }, [suppressions]);

  useEffect(() => {
    saveHistory(history);
  }, [history]);

  useEffect(() => {
    saveScopeCharter(charter);
  }, [charter]);

  useEffect(() => {
    saveSavedHeaders(rawHeaders);
  }, [rawHeaders]);

  useEffect(() => {
    saveChecklistState(checklistState);
  }, [checklistState]);

  useEffect(() => {
    saveExternalAuditState(externalAudit);
  }, [externalAudit]);

  // Seed initial local history record once if completely empty on first launch
  useEffect(() => {
    if (history.length === 0) {
      const initialRecord: HistoryRecord = {
        id: `hist_init_${activeReport.id}`,
        kind: 'baseline',
        title: activeReport.projectName,
        subtitle: `${activeReport.summary.activeFindings} active findings · Local preset baseline`,
        createdAt: activeReport.createdAt,
        verdict: computeBaselineVerdict(activeReport, policy),
        criticalCount: activeReport.summary.bySeverity.critical,
        highCount: activeReport.summary.bySeverity.high,
        mediumCount: activeReport.summary.bySeverity.medium,
        lowCount: activeReport.summary.bySeverity.low,
        filesScanned: activeReport.summary.totalFilesScanned,
        report: activeReport,
      };
      setHistory([initialRecord]);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function handleRunNewBaseline(payload: {
    projectName: string;
    sourceType: AuditReport['sourceType'];
    files: LocalFile[];
    skippedCount?: number;
    skippedFiles?: SkippedFileInfo[];
  }) {
    setRawBaselineSource(payload);
    setLastSkippedInfo(
      payload.skippedCount && payload.skippedCount > 0
        ? { count: payload.skippedCount, files: payload.skippedFiles ?? [] }
        : null
    );
    const nextReport = runLocalAudit(payload.files, {
      projectName: payload.projectName,
      sourceType: payload.sourceType,
      policy,
      suppressions,
    });
    setActiveReport(nextReport);
    setSessionScanCount((c) => c + 1);
    setViewMode('console');
    setActiveNav('workspace');

    const record: HistoryRecord = {
      id: `hist_${nextReport.id}`,
      kind: 'baseline',
      title: nextReport.projectName,
      subtitle: `${nextReport.summary.activeFindings} active findings · ${payload.sourceType} scan`,
      createdAt: nextReport.createdAt,
      verdict: computeBaselineVerdict(nextReport, policy),
      criticalCount: nextReport.summary.bySeverity.critical,
      highCount: nextReport.summary.bySeverity.high,
      mediumCount: nextReport.summary.bySeverity.medium,
      lowCount: nextReport.summary.bySeverity.low,
      filesScanned: nextReport.summary.totalFilesScanned,
      report: nextReport,
    };
    setHistory((prev) => [record, ...prev]);
  }

  function handlePolicyChange(nextPolicy: AuditPolicy) {
    setPolicy(nextPolicy);
    const reEvaluated = runLocalAudit(rawBaselineSource.files, {
      projectName: rawBaselineSource.projectName,
      sourceType: rawBaselineSource.sourceType,
      policy: nextPolicy,
      suppressions,
    });
    setActiveReport(reEvaluated);
  }

  function handleSuppressFinding(
    finding: AuditFinding,
    reason: string,
    owner?: string,
    expiresAt?: string
  ) {
    const entry: SuppressionEntry = {
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      filePath: finding.filePath,
      reason,
      owner: owner?.trim() || undefined,
      expiresAt: expiresAt?.trim() || undefined,
      createdAt: new Date().toISOString(),
    };
    const nextSuppressions = [
      entry,
      ...suppressions.filter((s) => s.fingerprint !== finding.fingerprint),
    ];
    setSuppressions(nextSuppressions);
    setActiveReport((prev) => applySuppressionsToReport(prev, nextSuppressions));
  }

  function handleImportSuppressions(imported: SuppressionEntry[]) {
    const byFp = new Map<string, SuppressionEntry>();
    for (const s of suppressions) byFp.set(s.fingerprint, s);
    for (const s of imported) byFp.set(s.fingerprint, s);
    const nextSuppressions = Array.from(byFp.values());
    setSuppressions(nextSuppressions);
    setActiveReport((prev) => applySuppressionsToReport(prev, nextSuppressions));
  }

  function handleRestoreFinding(fingerprint: string) {
    const nextSuppressions = suppressions.filter((s) => s.fingerprint !== fingerprint);
    setSuppressions(nextSuppressions);
    setActiveReport((prev) => applySuppressionsToReport(prev, nextSuppressions));
  }

  function handleUpdateSuppression(
    fingerprint: string,
    patch: { reason: string; owner?: string; expiresAt?: string }
  ) {
    const nextSuppressions = suppressions.map((s) =>
      s.fingerprint === fingerprint
        ? {
            ...s,
            reason: patch.reason.trim(),
            owner: patch.owner?.trim() || undefined,
            expiresAt: patch.expiresAt?.trim() || undefined,
          }
        : s
    );
    setSuppressions(nextSuppressions);
    setActiveReport((prev) => applySuppressionsToReport(prev, nextSuppressions));
  }

  function handleClearExpiredSuppressions() {
    const nextSuppressions = suppressions.filter((s) => !isSuppressionExpired(s));
    setSuppressions(nextSuppressions);
    setActiveReport((prev) => applySuppressionsToReport(prev, nextSuppressions));
  }

  function handleWipeAllData() {
    setPolicy(DEFAULT_POLICY);
    setSuppressions([]);
    setHistory([]);
    setCharter(DEFAULT_SCOPE_CHARTER);
    setRawHeaders(SAMPLE_WEAK_HEADERS);
    setChecklistState({});
    setExternalAudit(DEFAULT_EXTERNAL_AUDIT_STATE);
    setActiveReport(
      runLocalAudit(rawBaselineSource.files, {
        projectName: rawBaselineSource.projectName,
        sourceType: rawBaselineSource.sourceType,
        policy: DEFAULT_POLICY,
        suppressions: [],
      })
    );
  }

  function handleRestoreBackup(bundle: RestoredLocalBundle) {
    const nextPolicy = bundle.policy ?? policy;
    const nextSuppressions = bundle.suppressions ?? suppressions;
    if (bundle.policy) setPolicy(bundle.policy);
    if (bundle.suppressions) setSuppressions(bundle.suppressions);
    if (bundle.history) setHistory(bundle.history);
    if (bundle.charter) setCharter(bundle.charter);
    if (bundle.headers !== undefined) setRawHeaders(bundle.headers);
    if (bundle.checklist) setChecklistState(bundle.checklist);
    if (bundle.externalAudit) setExternalAudit(bundle.externalAudit);
    setActiveReport(
      runLocalAudit(rawBaselineSource.files, {
        projectName: rawBaselineSource.projectName,
        sourceType: rawBaselineSource.sourceType,
        policy: nextPolicy,
        suppressions: nextSuppressions,
      })
    );
  }

  function handleRecordRollout(diff: RolloutDiffResult) {
    const record: HistoryRecord = {
      id: `hist_${diff.id}`,
      kind: 'rollout',
      title: diff.candidateName,
      subtitle: `vs ${diff.baselineName} · +${diff.introduced.length} new / -${diff.resolved.length} resolved`,
      createdAt: diff.createdAt,
      verdict: diff.verdict,
      criticalCount: diff.candidateSummary.bySeverity.critical,
      highCount: diff.candidateSummary.bySeverity.high,
      mediumCount: diff.candidateSummary.bySeverity.medium,
      lowCount: diff.candidateSummary.bySeverity.low,
      filesScanned: diff.candidateSummary.totalFilesScanned,
      introducedCount: diff.introduced.length,
      resolvedCount: diff.resolved.length,
      rollout: diff,
    };
    setHistory((prev) => [record, ...prev]);
  }

  function handleOpenHistoryRecord(record: HistoryRecord) {
    if (record.report) {
      setRawBaselineSource({
        projectName: record.report.projectName,
        sourceType: record.report.sourceType,
        files: record.report.files,
      });
      setActiveReport(applySuppressionsToReport(record.report, suppressions));
      setActiveNav('workspace');
    }
  }

  const activeNavLabel = useMemo(
    () => NAV_ITEMS.find((n) => n.id === activeNav)?.label ?? 'Audit Workspace',
    [activeNav]
  );

  if (viewMode === 'landing') {
    return (
      <>
        <LandingPage
          onLaunchConsole={(tab = 'workspace') => {
            setActiveNav(tab);
            setViewMode('console');
          }}
          onScanFolder={() => setIntakeOpen(true)}
          onAuditWebsite={(url) => {
            setExternalAudit((prev) => ({ ...prev, targetUrl: url }));
            setPendingAutoWebUrl(url);
            setActiveNav('external');
            setViewMode('console');
          }}
          onLoadSampleAndOpen={handleRunNewBaseline}
        />
        <LocalIntakeModal
          open={intakeOpen}
          onClose={() => setIntakeOpen(false)}
          onFilesReady={handleRunNewBaseline}
        />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-[#F4F7FB] text-[#0F172A] flex">
      {/* Desktop Left Sidebar (248px) with soft luminous daylight sky-to-mint tint */}
      <aside className="hidden lg:flex lg:flex-col lg:w-[248px] lg:shrink-0 bg-gradient-to-b from-[#F2F6FF] via-[#F9FBFF] to-[#F0FAF8] border-r border-[#DCE6F5] sticky top-0 h-screen">
        <div className="h-14 px-5 flex items-center border-b border-[#DCE6F5]">
          <button
            type="button"
            onClick={() => setViewMode('landing')}
            className="hover:opacity-90 transition-opacity focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]/30 rounded-md"
            aria-label="Comply OS overview"
          >
            <BrandLogo size="md" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveNav(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-white text-[#1D4ED8] border border-[#BFDBFE] shadow-[0_1px_2px_rgba(29,78,216,0.08)]'
                    : 'text-slate-700 hover:text-[#0F172A] hover:bg-white/75 border border-transparent'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-[#DCE6F5] bg-[#ECFDF5]/60 text-[11px] text-slate-600 space-y-1.5">
          <div className="font-semibold text-[#0F766E]">On-Device Audit Mode</div>
          <p className="leading-relaxed">
            Code analysis runs locally in browser memory. Zero files leave your system.
          </p>
          <div className="pt-1 border-t border-[#D1FAE5] font-mono text-[10px] text-slate-500">
            v1.14.0 · Rulepack {RULE_PACK_VERSION}
          </div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/35"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <div className="relative w-64 max-w-[80vw] bg-gradient-to-b from-[#F2F6FF] via-white to-[#F0FAF8] h-full border-r border-[#DCE6F5] flex flex-col z-10">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[#DCE6F5]">
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setViewMode('landing');
                }}
                className="hover:opacity-90 transition-opacity focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]/30 rounded-md"
                aria-label="Comply OS overview"
              >
                <BrandLogo size="md" />
              </button>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 text-slate-600 hover:text-slate-900 rounded-md"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1" aria-label="Mobile navigation">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-white text-[#1D4ED8] border border-[#BFDBFE]'
                        : 'text-slate-700 hover:bg-white/75'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="h-14 sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-[#DCE6F5] px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-md"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>

            <div className="flex items-center gap-2 text-xs sm:text-sm min-w-0">
              <button
                type="button"
                onClick={() => setViewMode('landing')}
                className="hidden lg:inline text-slate-500 hover:text-[#1D4ED8] transition-colors whitespace-nowrap"
              >
                Overview
              </button>
              <span className="hidden lg:inline text-slate-300" aria-hidden="true">
                /
              </span>
              <span className="font-semibold lg:font-medium text-slate-900 truncate">
                {activeNavLabel}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setIntakeOpen(true)}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
            Scan Local Folder
          </button>
        </header>

        <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 py-6">
          <Suspense
            fallback={
              <div className="bg-white border border-slate-200 rounded-xl p-6 text-xs text-slate-500">
                Loading view...
              </div>
            }
          >
            {activeNav === 'workspace' && (
              <AuditWorkspace
                report={activeReport}
                policy={policy}
                skippedInfo={lastSkippedInfo}
                onDismissSkippedInfo={() => setLastSkippedInfo(null)}
                onOpenIntake={() => setIntakeOpen(true)}
                onSuppressFinding={handleSuppressFinding}
                onRestoreFinding={handleRestoreFinding}
              />
            )}
            {activeNav === 'rollout' && (
              <RolloutGateView
                baselineReport={activeReport}
                policy={policy}
                suppressions={suppressions}
                onRecordRollout={handleRecordRollout}
              />
            )}
            {activeNav === 'external' && (
              <ExternalAuditView
                activeReport={activeReport}
                externalState={externalAudit}
                onChangeExternalState={setExternalAudit}
                onSyncHeadersToSelfCheck={(headers) => setRawHeaders(headers)}
                onOpenCodeAudit={() => setActiveNav('workspace')}
                autoRunUrl={pendingAutoWebUrl}
                onConsumeAutoRun={() => setPendingAutoWebUrl(null)}
              />
            )}
            {activeNav === 'selfcheck' && (
              <SelfAssessmentView
                activeReport={activeReport}
                charter={charter}
                rawHeaders={rawHeaders}
                checklistState={checklistState}
                onChangeCharter={setCharter}
                onChangeRawHeaders={setRawHeaders}
                onChangeChecklistState={setChecklistState}
                onOpenCodeAudit={() => setActiveNav('workspace')}
              />
            )}
            {activeNav === 'policy' && (
              <PolicyRulesView
                policy={policy}
                suppressions={suppressions}
                onChangePolicy={handlePolicyChange}
                onRestoreSuppression={handleRestoreFinding}
                onUpdateSuppression={handleUpdateSuppression}
                onClearExpiredSuppressions={handleClearExpiredSuppressions}
                onImportSuppressions={handleImportSuppressions}
              />
            )}
            {activeNav === 'history' && (
              <AuditHistoryView
                history={history}
                onOpenRecord={handleOpenHistoryRecord}
                onDeleteRecord={(id) =>
                  setHistory((prev) => prev.filter((item) => item.id !== id))
                }
                onClearAll={() => setHistory([])}
                onStartNewAudit={() => setIntakeOpen(true)}
              />
            )}
            {activeNav === 'privacy' && (
              <LocalPrivacyView
                policy={policy}
                suppressions={suppressions}
                totalScansThisSession={sessionScanCount}
                onImportPolicy={handlePolicyChange}
                onWipeAllData={handleWipeAllData}
                onRestoreBackup={handleRestoreBackup}
              />
            )}
            {activeNav === 'trust' && <TrustView />}
          </Suspense>
        </main>
      </div>

      <LocalIntakeModal
        open={intakeOpen}
        onClose={() => setIntakeOpen(false)}
        onFilesReady={handleRunNewBaseline}
      />
    </div>
  );
}
