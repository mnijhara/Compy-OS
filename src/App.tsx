import React, { Suspense, lazy, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  FolderOpen,
  GitBranch,
  GitCompare,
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
import { ExternalAuditView, type ExternalAuditMode } from './components/ExternalAuditView';
import { LocalIntakeModal } from './components/LocalIntakeModal';
import { LandingPage } from './components/LandingPage';
import { BrandLogo } from './components/BrandLogo';
import { PricingSection } from './components/PricingSection';
import { AccountSection } from './components/AccountSection';
import { LegalPage } from './components/LegalPages';
import { SharedReportView } from './components/SharedReportView';
import { VendorFixView } from './components/VendorFixView';
import { DashboardView } from './components/DashboardView';
import { parseVendorFixLink } from './engine/vendorLink';
import { parseShareLink } from './engine/shareLink';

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

export type NavSection =
  | 'workspace'
  | 'rollout'
  | 'external'
  | 'selfcheck'
  | 'policy'
  | 'history'
  | 'privacy'
  | 'pricing'
  | 'account'
  | 'terms'
  | 'refunds'
  | 'privacyPolicy'
  | 'trust'
  | 'dashboard';

const TOOL_MENU_ITEMS: {
  id: NavSection;
  externalMode?: ExternalAuditMode;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'external', externalMode: 'website', label: 'Website scan', desc: 'Grade, headers, TLS & email DNS', icon: ShieldCheck },
  { id: 'external', externalMode: 'org', label: 'Organisation scan', desc: 'Every site in your group, worst first', icon: Scale },
  { id: 'workspace', label: 'Code audit', desc: '80 local rules + SBOM check', icon: Shield },
  { id: 'rollout', label: 'Before you release', desc: 'Compare the old and new release (rollout gate)', icon: GitCompare },
  { id: 'external', externalMode: 'github', label: 'GitHub & CI audit', desc: 'Actions YAML & branch protection', icon: GitBranch },
  { id: 'dashboard', label: 'Dashboard', desc: 'Fixes with vendors, awaiting rescan', icon: History },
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


// Hash routing: every screen has its own bookmarkable URL (#/pricing, #/trust, ...).
// Share links use #report= and are handled separately.
const ROUTES: Record<string, { tab: NavSection; mode?: ExternalAuditMode }> = {
  '/scan': { tab: 'external', mode: 'website' },
  '/org': { tab: 'external', mode: 'org' },
  '/code': { tab: 'workspace' },
  '/release': { tab: 'rollout' },
  '/github-ci': { tab: 'external', mode: 'github' },
  '/self-check': { tab: 'selfcheck' },
  '/policy': { tab: 'policy' },
  '/history': { tab: 'history' },
  '/privacy': { tab: 'privacy' },
  '/pricing': { tab: 'pricing' },
  '/trust': { tab: 'trust' },
  '/signin': { tab: 'account' },
  '/dashboard': { tab: 'dashboard' },
  '/terms': { tab: 'terms' },
  '/refunds': { tab: 'refunds' },
  '/privacy-policy': { tab: 'privacyPolicy' },
};
function routeFor(tab: NavSection, mode?: ExternalAuditMode): string {
  const hit = Object.entries(ROUTES).find(([, v]) => v.tab === tab && (v.mode ?? undefined) === (mode ?? undefined));
  return hit ? `#${hit[0]}` : '#/';
}
function parseRoute(hash: string) {
  if (!hash.startsWith('#/')) return null;
  return ROUTES[hash.slice(1)] ?? null;
}

export default function App() {
  const [viewMode, setViewMode] = useState<'landing' | 'console'>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (params.get('autostart') === '1' || params.get('account_token') || parseRoute(window.location.hash)) return 'console';
    }
    return 'landing';
  });
  const [activeNav, setActiveNav] = useState<NavSection>(() => {
    if (typeof window === 'undefined') return 'workspace';
    if (new URLSearchParams(window.location.search).get('account_token')) return 'account';
    return parseRoute(window.location.hash)?.tab ?? 'workspace';
  });
  const [externalMode, setExternalMode] = useState<ExternalAuditMode>(() =>
    typeof window !== 'undefined' ? (parseRoute(window.location.hash)?.mode ?? 'website') : 'website'
  );
  const [toolsOpen, setToolsOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [intakeOpen, setIntakeOpen] = useState(false);
  const toolsRef = useRef<HTMLDivElement>(null);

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
  const [sharedReport] = useState(() =>
    typeof window !== 'undefined' ? parseShareLink(window.location.hash) : null
  );
  const [vendorFix] = useState(() =>
    typeof window !== 'undefined' ? parseVendorFixLink(window.location.hash) : null
  );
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

  // Close dropdown on outside click / Escape
  useEffect(() => {
    if (!toolsOpen) return;
    function onDocClick(e: MouseEvent) {
      if (toolsRef.current && !toolsRef.current.contains(e.target as Node)) {
        setToolsOpen(false);
      }
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') setToolsOpen(false);
    }
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [toolsOpen]);

  // Sync policy, suppressions, and history strictly to localStorage
  useEffect(() => { savePolicy(policy); }, [policy]);
  useEffect(() => { window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior }); }, [activeNav, externalMode, viewMode]);
  useEffect(() => { saveSuppressions(suppressions); }, [suppressions]);
  useEffect(() => { saveHistory(history); }, [history]);
  useEffect(() => { saveScopeCharter(charter); }, [charter]);
  useEffect(() => { saveSavedHeaders(rawHeaders); }, [rawHeaders]);
  useEffect(() => { saveChecklistState(checklistState); }, [checklistState]);
  useEffect(() => { saveExternalAuditState(externalAudit); }, [externalAudit]);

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

  function navigateTo(tab: NavSection, modeOverride?: ExternalAuditMode) {
    if (modeOverride) setExternalMode(modeOverride);
    const target = routeFor(tab, modeOverride ?? (tab === 'external' ? externalMode : undefined));
    if (window.location.hash !== target) window.history.pushState(null, '', target);
    setActiveNav(tab);
    setViewMode('console');
    setToolsOpen(false);
    setMobileMenuOpen(false);
  }

  useEffect(() => {
    const onHash = () => {
      const r = parseRoute(window.location.hash);
      if (r) {
        if (r.mode) setExternalMode(r.mode);
        setActiveNav(r.tab);
        setViewMode('console');
      } else if (window.location.hash === '#/' || window.location.hash === '') {
        setViewMode('landing');
      }
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  function handleGoHome() {
    if (window.location.hash.startsWith('#/')) window.history.pushState(null, '', '#/');
    setViewMode('landing');
    setToolsOpen(false);
    setMobileMenuOpen(false);
  }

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
    setActiveReport(
      runLocalAudit(rawBaselineSource.files, {
        projectName: rawBaselineSource.projectName,
        sourceType: rawBaselineSource.sourceType,
        policy: nextPolicy,
        suppressions,
      })
    );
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

  const isHomeActive = viewMode === 'landing';
  const isWebsiteActive = viewMode === 'console' && activeNav === 'external' && externalMode === 'website';
  const isOrgActive = viewMode === 'console' && activeNav === 'external' && externalMode === 'org';
  const isPricingActive = viewMode === 'console' && activeNav === 'pricing';
  const isToolsActive =
    viewMode === 'console' &&
    !['pricing','account','terms','refunds','privacyPolicy'].includes(activeNav) &&
    !(activeNav === 'external' && (externalMode === 'website' || externalMode === 'org'));

  const isWideConsole =
    viewMode === 'console' && (activeNav === 'workspace' || activeNav === 'rollout' || activeNav === 'policy');

  const activeToolLabel = useMemo(() => {
    if (activeNav === 'external' && externalMode === 'github') return 'GitHub & CI audit';
    return TOOL_MENU_ITEMS.find((i) => i.id === activeNav && !i.externalMode)?.label ?? 'Audit tools';
  }, [activeNav, externalMode]);

  const navBtnClass = (active: boolean) =>
    `inline-flex min-h-[40px] items-center px-3.5 py-2 rounded-full text-[14px] font-medium whitespace-nowrap transition-all duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 focus-visible:ring-offset-2 ${
      active
        ? 'bg-[#1d4ed8] text-white shadow-[0_6px_16px_rgba(29,78,216,0.28)]'
        : 'text-[#475569] hover:text-[#0f172a] hover:bg-white hover:shadow-[0_2px_10px_rgba(15,23,42,0.06)]'
    }`;

  return (
    <div className="min-h-screen bg-[linear-gradient(180deg,#eff6ff_0%,#f8fafc_320px,#f8fafc_100%)] text-[#0f172a] antialiased flex flex-col selection:bg-[#bfdbfe]">
      {/* Unified calm top bar matching redesign concept */}
      <header className="no-print sticky top-0 z-40 h-[72px] bg-white/85 backdrop-blur-xl backdrop-saturate-150 border-b border-white/60 shadow-[0_1px_0_rgba(15,23,42,0.06),0_12px_32px_rgba(15,23,42,0.05)] supports-[backdrop-filter]:bg-white/75">
        <div className="max-w-[1240px] mx-auto px-4 sm:px-6 lg:px-8 h-full flex items-center gap-3 sm:gap-6">
          <button
            type="button"
            onClick={handleGoHome}
            className="shrink-0 rounded-xl px-1 py-1 transition hover:opacity-90 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 focus-visible:ring-offset-2"
            aria-label="Comply OS home"
          >
            <BrandLogo size="sm" />
          </button>

          <nav className="hidden lg:flex items-center gap-1 flex-1 rounded-full border border-[#e5e7eb]/80 bg-[#f8fafc]/80 p-1 shadow-inner" aria-label="Primary navigation">
            <button
              type="button"
              onClick={handleGoHome}
              aria-current={isHomeActive ? 'page' : undefined}
              className={navBtnClass(isHomeActive)}
            >
              Home
            </button>
            <button
              type="button"
              onClick={() => navigateTo('pricing')}
              aria-current={isPricingActive ? 'page' : undefined}
              className={navBtnClass(isPricingActive)}
            >
              Pricing
            </button>
            <button
              type="button"
              onClick={() => navigateTo('trust')}
              aria-current={viewMode === 'console' && activeNav === 'trust' ? 'page' : undefined}
              className={navBtnClass(viewMode === 'console' && activeNav === 'trust')}
            >
              Trust
            </button>
            <button
              type="button"
              onClick={() => navigateTo('account')}
              aria-current={viewMode === 'console' && activeNav === 'account' ? 'page' : undefined}
              className={navBtnClass(viewMode === 'console' && activeNav === 'account')}
            >
              Sign in
            </button>

            <div className="relative" ref={toolsRef}>
              <button
                type="button"
                onClick={() => setToolsOpen((v) => !v)}
                aria-expanded={toolsOpen}
                aria-haspopup="menu"
                className={`${navBtnClass(isToolsActive)} inline-flex items-center gap-1`}
              >
                {isToolsActive ? activeToolLabel : 'Audit tools'}
                <ChevronDown
                  className={`h-3.5 w-3.5 transition-transform ${toolsOpen ? 'rotate-180' : ''}`}
                  aria-hidden="true"
                />
              </button>

              {toolsOpen && (
                <div
                  role="menu"
                  className="absolute left-0 top-[calc(100%+10px)] w-80 bg-white/95 backdrop-blur-xl border border-[#e5e7eb] rounded-2xl shadow-[0_24px_60px_rgba(15,23,42,0.16)] p-2 z-50"
                >
                  {TOOL_MENU_ITEMS.map((item) => {
                    const Icon = item.icon;
                    const active =
                      activeNav === item.id &&
                      (item.externalMode ? externalMode === item.externalMode : true) &&
                      viewMode === 'console';
                    return (
                      <button
                        key={`${item.id}-${item.externalMode ?? 'main'}`}
                        role="menuitem"
                        type="button"
                        onClick={() => navigateTo(item.id, item.externalMode)}
                        className={`w-full flex items-start gap-3 px-3 py-2.5 rounded-xl text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 ${
                          active ? 'bg-[#eff4ff] text-[#1d4ed8]' : 'hover:bg-[#f8fafc] text-[#0f172a]'
                        }`}
                      >
                        <Icon
                          className={`h-4 w-4 mt-0.5 shrink-0 ${active ? 'text-[#1d4ed8]' : 'text-[#64748b]'}`}
                          aria-hidden="true"
                        />
                        <span className="min-w-0">
                          <span className="block text-[13px] font-semibold leading-tight">{item.label}</span>
                          <span className="block text-[12px] text-[#64748b] leading-snug">{item.desc}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </nav>

          {/* Mobile quick nav: only destinations NOT visible on the opening screen.
              Scan + the 3 cards are already in the hero, so repeating them here is duplicate. */}
          <nav className="flex flex-1 items-center justify-end gap-0.5 lg:hidden" aria-label="Quick navigation">
            <button type="button" onClick={() => navigateTo('pricing')} aria-current={isPricingActive ? 'page' : undefined} className={`inline-flex min-h-[40px] items-center whitespace-nowrap rounded-full px-2.5 text-[13px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 min-[420px]:px-3.5 ${isPricingActive ? 'bg-[#1d4ed8] text-white' : 'text-[#334155] hover:bg-white'}`}>Pricing</button>
            <button type="button" onClick={() => navigateTo('trust')} aria-current={viewMode === 'console' && activeNav === 'trust' ? 'page' : undefined} className={`inline-flex min-h-[40px] items-center whitespace-nowrap rounded-full px-2.5 text-[13px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 min-[420px]:px-3.5 ${viewMode === 'console' && activeNav === 'trust' ? 'bg-[#1d4ed8] text-white' : 'text-[#334155] hover:bg-white'}`}>Trust</button>
            <button type="button" onClick={() => navigateTo('account')} aria-current={viewMode === 'console' && activeNav === 'account' ? 'page' : undefined} className={`inline-flex min-h-[40px] items-center whitespace-nowrap rounded-full px-2.5 text-[13px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 min-[420px]:px-3.5 ${viewMode === 'console' && activeNav === 'account' ? 'bg-[#1d4ed8] text-white' : 'text-[#334155] hover:bg-white'}`}>Sign in</button>
          </nav>


          <button
            type="button"
            onClick={() => setMobileMenuOpen((v) => !v)}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            className="lg:hidden inline-flex min-h-[44px] min-w-[44px] items-center justify-center text-[#334155] hover:text-[#0f172a] hover:bg-white rounded-full border border-[#e5e7eb] bg-white/70 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40"
          >
            {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </header>

      {/* Mobile Menu */}
      {mobileMenuOpen && (
        <div className="no-print lg:hidden sticky top-[72px] z-30 max-h-[calc(100dvh-72px)] overflow-y-auto bg-white/95 backdrop-blur-xl border-b border-[#e5e7eb] shadow-[0_24px_50px_rgba(15,23,42,0.10)] px-4 py-4 space-y-1.5">
          <button
            type="button"
            onClick={handleGoHome}
            className={`w-full text-left ${navBtnClass(isHomeActive)}`}
          >
            Home
          </button>
          <button
            type="button"
            onClick={() => navigateTo('workspace')}
            className={`w-full text-left ${navBtnClass(viewMode === 'console' && activeNav === 'workspace')}`}
          >
            Code audit
          </button>
          <button
            type="button"
            onClick={() => navigateTo('external', 'website')}
            className={`w-full text-left ${navBtnClass(isWebsiteActive)}`}
          >
            Website scan
          </button>
          <button
            type="button"
            onClick={() => navigateTo('external', 'org')}
            className={`w-full text-left ${navBtnClass(isOrgActive)}`}
          >
            Organisation scan
          </button>
          <button
            type="button"
            onClick={() => navigateTo('pricing')}
            className={`w-full text-left ${navBtnClass(isPricingActive)}`}
          >
            Pricing
          </button>
          <button
            type="button"
            onClick={() => navigateTo('account')}
            className={`w-full text-left ${navBtnClass(viewMode === 'console' && activeNav === 'account')}`}
          >
            Account
          </button>
          <div className="pt-2 mt-2 border-t border-[#e5e7eb] space-y-0.5">
            <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-[#64748b]">
              Audit tools
            </div>
            {TOOL_MENU_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={`m-${item.id}-${item.externalMode ?? 'main'}`}
                  type="button"
                  onClick={() => navigateTo(item.id, item.externalMode)}
                  className="w-full flex min-h-[44px] items-center gap-3 px-3.5 py-2.5 rounded-xl text-[14px] font-medium text-[#334155] hover:bg-[#eff4ff] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40"
                >
                  <Icon className="h-4 w-4 text-[#64748b] shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
          <div className="pt-2">
            <button
              type="button"
              onClick={() => {
                setMobileMenuOpen(false);
                setIntakeOpen(true);
              }}
              className="w-full inline-flex min-h-[48px] items-center justify-center gap-2 px-4 py-3 text-[14px] font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] rounded-xl shadow-[0_10px_24px_rgba(29,78,216,0.25)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 focus-visible:ring-offset-2"
            >
              <FolderOpen className="h-4 w-4" aria-hidden="true" />
              Scan local folder
            </button>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main
        className={`w-full mx-auto px-4 sm:px-6 lg:px-8 ${
          viewMode === 'landing'
            ? 'max-w-[1240px] py-10 sm:py-14 lg:py-16'
            : isWideConsole
              ? 'flex-1 max-w-[1320px] py-8 sm:py-10'
              : 'flex-1 max-w-[1240px] py-8 sm:py-12'
        }`}
      >
        {vendorFix?.assignment ? (
          <VendorFixView assignment={vendorFix.assignment} expired={vendorFix.expired} onRescan={() => navigateTo('external', 'website')} />
        ) : viewMode === 'landing' && sharedReport?.summary ? (
          <SharedReportView
            summary={sharedReport.summary}
            expiresAt={sharedReport.expiresAt}
            expired={sharedReport.expired}
            onScanOwnSite={() => navigateTo('external', 'website')}
          />
        ) : viewMode === 'landing' ? (
          <LandingPage
            onLaunchConsole={(tab = 'workspace', modeOverride) =>
              navigateTo(tab, modeOverride)
            }
            onScanFolder={() => setIntakeOpen(true)}
            onAuditWebsite={(url) => {
              setExternalAudit((prev) => ({ ...prev, targetUrl: url }));
              setPendingAutoWebUrl(url);
              setExternalMode('website');
              setActiveNav('external');
              setViewMode('console');
            }}
          />
        ) : (
          <Suspense
            fallback={
              <div className="animate-pulse bg-white/80 border border-[#e5e7eb] rounded-2xl p-8 text-[14px] text-[#64748b] shadow-[0_12px_36px_rgba(15,23,42,0.05)]" role="status" aria-live="polite">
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
                onOpenCodeAudit={() => navigateTo('workspace')}
                onGoHome={handleGoHome}
                mode={externalMode}
                onChangeMode={setExternalMode}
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
                onOpenCodeAudit={() => navigateTo('workspace')}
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
            {activeNav === 'pricing' && (<PricingSection onScanFree={() => navigateTo('external', 'website')} />)}
            {activeNav === 'account' && <AccountSection />}
            {activeNav === 'dashboard' && <DashboardView onScan={() => navigateTo('external', 'website')} onOpenOrg={() => navigateTo('external', 'org')} />}
            {activeNav === 'terms' && <LegalPage page="terms" />}
            {activeNav === 'refunds' && <LegalPage page="refunds" />}
            {activeNav === 'privacyPolicy' && <LegalPage page="privacy" />}
            {activeNav === 'trust' && <TrustView />}
          </Suspense>
        )}
      </main>

      {/* Quiet minimal footer */}
      <footer className="no-print border-t border-[#e5e7eb] bg-white/85 backdrop-blur mt-16">
        <div className="max-w-[1240px] mx-auto px-4 sm:px-6 lg:px-8 py-8 flex flex-col gap-4 text-[13px] text-[#64748b] sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
          <nav className="flex flex-wrap items-center gap-x-5 gap-y-2" aria-label="Footer">
            <span className="font-mono text-[11.5px]">v1.30.0 · Checks updated Dec 2026 · Rulepack {RULE_PACK_VERSION}</span>
            <button
              type="button"
              onClick={() => navigateTo('trust')}
              className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40"
            >
              Trust, India &amp; pricing
            </button>
            <button
              type="button"
              onClick={() => navigateTo('privacy')}
              className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40"
            >
              Zero-upload proof
            </button>
            <a
              href="https://github.com/mnijhara/Compy-OS"
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40"
            >
              Open source on GitHub
            </a>
            <button type="button" onClick={() => navigateTo('terms')} className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40">Terms</button>
            <a href="mailto:hello@complyos.online" className="hover:text-[#1d4ed8] transition-colors">hello@complyos.online</a>
            <span>© 2026 Comply OS</span>
            <button type="button" onClick={() => navigateTo('refunds')} className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40">Refunds &amp; cancellation</button>
            <button type="button" onClick={() => navigateTo('privacyPolicy')} className="rounded-md px-1 py-0.5 hover:text-[#1d4ed8] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40">Privacy</button>
          </nav>
          <span className="inline-flex items-center gap-2 rounded-full border border-[#dcfce7] bg-[#f0fdf4] px-3 py-1.5 text-[12px] font-medium text-[#166534]"><ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />Website scans read only public data · Code checks never leave your browser</span>
        </div>
      </footer>

      <LocalIntakeModal
        open={intakeOpen}
        onClose={() => setIntakeOpen(false)}
        onFilesReady={handleRunNewBaseline}
      />
    </div>
  );
}
