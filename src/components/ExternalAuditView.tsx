import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  GitBranch,
  Globe,
  Loader2,
  Lock,
  Printer,
  Search,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { redactSecrets } from '../engine/export';
import {
  SAMPLE_GITHUB_AUDIT_JSON,
  SAMPLE_WEBSITE_SNAPSHOT,
  SAMPLE_WORKFLOW_YAML,
  auditGitHubActionsYaml,
  auditGitHubRepoJson,
  auditWebsiteSnapshot,
  auditWorkspaceWorkflows,
  exportGitHubAuditJson,
  exportGitHubAuditMarkdown,
  exportUnifiedInfoSecDossierMarkdown,
  exportWebsiteAuditJson,
  exportWebsiteAuditMarkdown,
  generateGitHubAuditScript,
  generateGitHubQuickCommand,
  generateWebsiteAuditScript,
  generateWebsiteCurlCommand,
  normalizeGitHubRepoSlug,
  runLiveWebsiteAudit,
  scoreToGrade,
  validateAuditUrl,
  type ExternalFinding,
  type GitHubAuditResult,
  type SecurityGrade,
} from '../engine/liveAudit';
import type { AuditReport, FindingSeverity } from '../engine/types';
import type { ExternalAuditState } from '../utils/storage';
import { triggerLocalDownload } from '../utils/localFileReader';
import { SeverityText } from './SeverityLabel';

interface ExternalAuditViewProps {
  activeReport: AuditReport;
  externalState: ExternalAuditState;
  onChangeExternalState: (next: ExternalAuditState) => void;
  onSyncHeadersToSelfCheck: (headers: string) => void;
  onOpenCodeAudit: () => void;
  autoRunUrl?: string | null;
  onConsumeAutoRun?: () => void;
}

type AuditMode = 'website' | 'github';
type SnippetPlatform = 'nginx' | 'express' | 'vercel' | 'htaccess';

function gradeBadgeClasses(grade: SecurityGrade): string {
  if (grade === 'A+' || grade === 'A') return 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]';
  if (grade === 'B') return 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]';
  if (grade === 'C') return 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]';
  return 'text-[#DC2626] bg-[#FFF5F5] border-[#FECACA]';
}

export function ExternalAuditView({
  activeReport,
  externalState,
  onChangeExternalState,
  onSyncHeadersToSelfCheck,
  onOpenCodeAudit,
  autoRunUrl,
  onConsumeAutoRun,
}: ExternalAuditViewProps) {
  const [mode, setMode] = useState<AuditMode>('website');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [syncedNotice, setSyncedNotice] = useState(false);
  const [findingQuery, setFindingQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');

  // Persisted Website & GitHub Audit state
  const { targetUrl, webSnapshot, repoInput, ghJsonInput, workflowInput } = externalState;
  const [webAuthorized, setWebAuthorized] = useState(true);
  const [webScanning, setWebScanning] = useState(false);
  const [webScanError, setWebScanError] = useState<string | null>(null);
  const [webScanSuccess, setWebScanSuccess] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<SnippetPlatform>('nginx');
  const webFileInputRef = useRef<HTMLInputElement>(null);

  const [ghParseError, setGhParseError] = useState<string | null>(null);
  const ghFileInputRef = useRef<HTMLInputElement>(null);

  const stateRef = useRef(externalState);
  stateRef.current = externalState;

  const patchState = useCallback(
    (patch: Partial<ExternalAuditState>) =>
      onChangeExternalState({ ...stateRef.current, ...patch }),
    [onChangeExternalState]
  );
  const setTargetUrl = (v: string) => patchState({ targetUrl: v });
  const setWebSnapshot = (v: string) => patchState({ webSnapshot: v });
  const setRepoInput = (v: string) => patchState({ repoInput: v });
  const setGhJsonInput = (v: string) => patchState({ ghJsonInput: v });
  const setWorkflowInput = (v: string) => patchState({ workflowInput: v });

  const handleRunLiveWebAudit = useCallback(
    async (overrideUrl?: string) => {
      const candidate = (overrideUrl ?? stateRef.current.targetUrl).trim();
      const check = validateAuditUrl(candidate);
      if (!check.valid) {
        setWebScanError(check.error);
        setWebScanSuccess(null);
        return;
      }
      setWebScanning(true);
      setWebScanError(null);
      setWebScanSuccess(null);
      setMode('website');
      const res = await runLiveWebsiteAudit(check.url);
      setWebScanning(false);
      if (!res.ok) {
        setWebScanError(res.error);
        return;
      }
      patchState({
        targetUrl: res.snapshot.targetUrl,
        webSnapshot: res.rawJson,
      });
      setWebScanSuccess(
        `Live passive audit completed for ${res.snapshot.targetUrl} at ${new Date(res.snapshot.checkedAt).toLocaleTimeString()}.`
      );
    },
    [patchState]
  );

  useEffect(() => {
    if (!autoRunUrl) return;
    onConsumeAutoRun?.();
    void handleRunLiveWebAudit(autoRunUrl);
  }, [autoRunUrl, onConsumeAutoRun, handleRunLiveWebAudit]);

  function copyWithFeedback(key: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  }

  function handleSyncHeaders() {
    if (!webResult.finalHeaders.trim()) return;
    onSyncHeadersToSelfCheck(webResult.finalHeaders);
    setSyncedNotice(true);
    setTimeout(() => setSyncedNotice(false), 2000);
  }

  const urlCheck = useMemo(() => validateAuditUrl(targetUrl), [targetUrl]);
  const effectiveUrl = urlCheck.valid ? urlCheck.url : 'https://app.yourcompany.com';
  const curlCmd = useMemo(() => generateWebsiteCurlCommand(effectiveUrl), [effectiveUrl]);
  const webScript = useMemo(() => generateWebsiteAuditScript(effectiveUrl), [effectiveUrl]);
  const webResult = useMemo(
    () => auditWebsiteSnapshot({ targetUrl: effectiveUrl, rawHeaders: webSnapshot }),
    [effectiveUrl, webSnapshot]
  );

  const repoCheck = useMemo(() => normalizeGitHubRepoSlug(repoInput), [repoInput]);
  const effectiveRepo = repoCheck.valid ? repoCheck.slug : 'owner/repo';
  const ghQuickCmd = useMemo(() => generateGitHubQuickCommand(effectiveRepo), [effectiveRepo]);
  const ghScript = useMemo(() => generateGitHubAuditScript(effectiveRepo), [effectiveRepo]);

  const workspaceWorkflows = useMemo(
    () => auditWorkspaceWorkflows(activeReport.files),
    [activeReport.files]
  );

  const codeScore = useMemo(() => {
    const deduction =
      activeReport.summary.bySeverity.critical * 20 +
      activeReport.summary.bySeverity.high * 8 +
      activeReport.summary.bySeverity.medium * 3 +
      activeReport.summary.bySeverity.low;
    return Math.max(0, 100 - deduction);
  }, [activeReport.summary.bySeverity]);
  const codeGrade = scoreToGrade(codeScore);

  const ghResult = useMemo<GitHubAuditResult | null>(() => {
    const trimmed = ghJsonInput.trim();
    const extraWfs = workflowInput.trim()
      ? [{ path: '.github/workflows/pasted.yml', content: workflowInput }]
      : [];

    if (!trimmed) {
      if (extraWfs.length === 0) return null;
      const wfFindings = auditGitHubActionsYaml(extraWfs[0].path, extraWfs[0].content);
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
      let deduction = 0;
      for (const f of wfFindings) {
        bySeverity[f.severity]++;
        deduction += f.severity === 'critical' ? 25 : f.severity === 'high' ? 12 : f.severity === 'medium' ? 6 : 2;
      }
      const score = Math.max(0, 100 - deduction);
      return {
        repo: effectiveRepo,
        score,
        grade: scoreToGrade(score),
        visibility: 'Workflow Only',
        defaultBranch: 'main',
        findings: wfFindings,
        passedChecks: wfFindings.length === 0 ? ['No GitHub Actions workflow risks detected'] : [],
        bySeverity,
        workflowsScanned: 1,
      };
    }

    try {
      return auditGitHubRepoJson(trimmed, extraWfs);
    } catch {
      return null;
    }
  }, [ghJsonInput, workflowInput, effectiveRepo]);

  async function handleReadTextFile(
    e: React.ChangeEvent<HTMLInputElement>,
    target: 'web' | 'github'
  ) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const text = await file.text();
    if (target === 'web') {
      setWebSnapshot(text);
    } else {
      try {
        JSON.parse(text);
        setGhJsonInput(text);
        setGhParseError(null);
      } catch {
        setGhParseError(`File "${file.name}" is not valid JSON.`);
      }
    }
  }

  function buildExternalTicket(f: ExternalFinding, targetLabel: string): string {
    const codeTag = f.code ? `[${f.code}] ` : '';
    return [
      `### ${f.severity.toUpperCase()} — ${codeTag}${f.title}`,
      `- **Target:** ${targetLabel}`,
      `- **Source:** ${f.source}`,
      `- **Observed:** \`${redactSecrets(f.observed)}\``,
      `- **Impact:** ${f.impact}`,
      `- **Remediation:** ${f.remediation}`,
      ...(f.fixCommand ? ['```', redactSecrets(f.fixCommand), '```'] : []),
    ].join('\n');
  }

  function renderFindingsList(findings: ExternalFinding[], targetLabel: string) {
    if (findings.length === 0) {
      return (
        <div className="p-6 bg-[#ECFDF5]/70 border border-[#A7F3D0] rounded-lg flex items-center gap-2.5 text-xs text-[#047857]">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>No security or hardening issues detected in this audit snapshot.</span>
        </div>
      );
    }

    const q = findingQuery.trim().toLowerCase();
    const filtered = findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        (f.code?.toLowerCase().includes(q) ?? false) ||
        f.title.toLowerCase().includes(q) ||
        f.observed.toLowerCase().includes(q) ||
        f.source.toLowerCase().includes(q)
      );
    });

    return (
      <div className="space-y-3">
        <div className="no-print flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="relative flex-1 max-w-sm">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
            <input
              type="search"
              value={findingQuery}
              onChange={(e) => setFindingQuery(e.target.value)}
              placeholder="Filter code, title, or observed..."
              aria-label="Filter external audit findings"
              className="w-full pl-8 pr-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter findings by severity">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2 py-1 text-[11px] font-medium rounded border transition-colors ${
                  severityFilter === sev
                    ? 'bg-[#EFF6FF] text-[#1D4ED8] border-[#BFDBFE]'
                    : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                }`}
              >
                {sev === 'all' ? `All (${findings.length})` : sev.charAt(0).toUpperCase() + sev.slice(1)}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="p-5 bg-white border border-dashed border-slate-300 rounded-lg text-center text-xs text-slate-600">
            No findings match your current filter.
          </div>
        ) : (
          <div className="border border-slate-200 rounded-lg divide-y divide-slate-100 overflow-hidden bg-white">
            {filtered.map((f) => (
              <div key={f.id} className="p-4 space-y-2 text-xs hover:bg-slate-50/70 transition-colors">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <SeverityText severity={f.severity} />
                    {f.code && (
                      <span className="px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#1E40AF] bg-[#EFF6FF] border border-[#BFDBFE] rounded">
                        {f.code}
                      </span>
                    )}
                    <span className="text-slate-300" aria-hidden="true">/</span>
                    <span className="font-semibold text-slate-900">{f.title}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => copyWithFeedback(`ticket-${f.id}`, buildExternalTicket(f, targetLabel))}
                      className="no-print inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-[#EFF6FF] rounded whitespace-nowrap"
                    >
                      {copiedKey === `ticket-${f.id}` ? (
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
                    <span className="px-2 py-0.5 font-mono text-[10px] uppercase tracking-wide text-slate-600 bg-slate-100 rounded">
                      {f.source}
                    </span>
                  </div>
                </div>
                <p className="text-slate-600 leading-relaxed">
                  <strong className="font-medium text-slate-800">Observed:</strong>{' '}
                  <code className="font-mono text-[11px] break-all">{redactSecrets(f.observed)}</code>
                </p>
                <p className="text-slate-600 leading-relaxed">
                  <strong className="font-medium text-slate-800">Impact:</strong> {f.impact}
                </p>
                <p className="text-slate-700 leading-relaxed">
                  <strong className="font-medium text-slate-900">Fix:</strong> {f.remediation}
                </p>
                {f.fixCommand && (
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-md">
                    <code className="font-mono text-[11px] text-slate-800 whitespace-pre-wrap break-all">
                      {f.fixCommand}
                    </code>
                    <button
                      type="button"
                      onClick={() => copyWithFeedback(`fix-${f.id}`, f.fixCommand!)}
                      className="no-print inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap shrink-0 self-start sm:self-center"
                    >
                      {copiedKey === `fix-${f.id}` ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                          Copy
                        </>
                      )}
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Banner & Mode Switcher */}
      <section className="bg-white border border-slate-200/90 rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
        <div className="px-6 py-5 bg-gradient-to-r from-[#EEF2FF] via-white to-[#F0FDFA] border-b border-slate-200/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-600">
              <span className="font-medium text-[#1D4ED8]">Live External Auditing</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span className="text-[#0F766E] font-medium">Zero-egress browser · Local CLI collectors</span>
            </div>
            <h1 className="mt-1 text-xl font-semibold text-slate-900">
              Live Website &amp; GitHub Audit Studio
            </h1>
            <p className="mt-1 text-xs text-slate-600 max-w-2xl">
              Audit any authorized live website (headers, TLS, redirects, <code className="text-slate-800">security.txt</code>, <code className="text-slate-800">robots.txt</code>) or GitHub repository (branch protection, secret scanning, Dependabot, Actions workflows) without exposing tokens or sending traffic through third-party proxies.
            </p>
          </div>

          <div
            className="no-print inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-lg self-start lg:self-auto shrink-0"
            role="tablist"
            aria-label="External audit mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'website'}
              onClick={() => setMode('website')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'website'
                  ? 'bg-white text-[#1D4ED8] shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Globe className="h-3.5 w-3.5" aria-hidden="true" />
              Live Website Audit
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'github'}
              onClick={() => setMode('github')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'github'
                  ? 'bg-white text-[#1D4ED8] shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
              GitHub Audit
            </button>
          </div>
        </div>

        <div className="px-6 py-4 bg-white border-b border-slate-200/80 grid grid-cols-1 md:grid-cols-[repeat(3,minmax(0,1fr))_auto] gap-3 items-center">
          <button
            type="button"
            onClick={onOpenCodeAudit}
            className="text-left p-3 rounded-lg border border-slate-200 hover:border-[#93C5FD] bg-slate-50/60 hover:bg-[#EFF6FF]/40 transition-colors flex items-center gap-3 min-w-0"
          >
            <div className={`w-11 h-11 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${gradeBadgeClasses(codeGrade)}`}>
              <span className="text-sm font-bold leading-none">{codeGrade}</span>
              <span className="text-[9px] font-mono tabular-nums">{codeScore}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900 flex items-center gap-1">
                Source Code <ArrowRight className="h-3 w-3 text-[#1D4ED8]" aria-hidden="true" />
              </div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {activeReport.summary.activeFindings} open · {activeReport.projectName}
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setMode('website')}
            className={`text-left p-3 rounded-lg border transition-colors flex items-center gap-3 min-w-0 ${
              mode === 'website'
                ? 'border-[#1D4ED8]/50 bg-[#EFF6FF]/50'
                : 'border-slate-200 hover:border-[#93C5FD] bg-slate-50/60'
            }`}
          >
            <div className={`w-11 h-11 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${gradeBadgeClasses(webResult.grade)}`}>
              <span className="text-sm font-bold leading-none">{webResult.grade}</span>
              <span className="text-[9px] font-mono tabular-nums">{webResult.score}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900">Live Website</div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {webResult.findings.length} finding(s) · {webResult.hostname}
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setMode('github')}
            className={`text-left p-3 rounded-lg border transition-colors flex items-center gap-3 min-w-0 ${
              mode === 'github'
                ? 'border-[#1D4ED8]/50 bg-[#EFF6FF]/50'
                : 'border-slate-200 hover:border-[#93C5FD] bg-slate-50/60'
            }`}
          >
            <div className={`w-11 h-11 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${ghResult ? gradeBadgeClasses(ghResult.grade) : 'text-slate-500 bg-slate-100 border-slate-200'}`}>
              <span className="text-sm font-bold leading-none">{ghResult ? ghResult.grade : '—'}</span>
              <span className="text-[9px] font-mono tabular-nums">{ghResult ? ghResult.score : 'n/a'}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900">GitHub &amp; CI</div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {ghResult ? `${ghResult.findings.length} finding(s) · ${ghResult.repo}` : 'Paste JSON or YAML'}
              </div>
            </div>
          </button>

          <div className="no-print flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() =>
                copyWithFeedback(
                  'dossier',
                  exportUnifiedInfoSecDossierMarkdown({
                    codeReport: activeReport,
                    websiteResult: webResult,
                    githubResult: ghResult,
                  })
                )
              }
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap transition-colors"
            >
              {copiedKey === 'dossier' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  Copy Dossier
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  `comply-os-infosec-dossier-${webResult.hostname}.md`,
                  exportUnifiedInfoSecDossierMarkdown({
                    codeReport: activeReport,
                    websiteResult: webResult,
                    githubResult: ghResult,
                  }),
                  'text/markdown'
                )
              }
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export InfoSec Dossier
            </button>
          </div>
        </div>

        <div className="px-6 py-3 bg-[#F8FAFF] flex items-start gap-2.5 text-xs text-slate-600">
          <Lock className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" aria-hidden="true" />
          <span>
            Enforces strict <code className="font-mono text-[11px] text-slate-800">connect-src &apos;self&apos;</code> CSP (zero third-party egress). Source code and GitHub tokens <strong>never leave your browser</strong>; clicking <strong>Audit Live Now</strong> sends only the public URL to Comply OS&apos;s own SSRF-safe passive collector (<code className="font-mono text-[11px] text-slate-800">/api/website-audit.php</code>).
          </span>
        </div>
      </section>

      {mode === 'website' ? (
        <div className="space-y-6">
          {/* Target URL & Instant Audit + Offline Collector */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!webAuthorized || webScanning) return;
                void handleRunLiveWebAudit();
              }}
              className="space-y-3"
            >
              <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_auto] gap-3 items-end">
                <div>
                  <label htmlFor="web-target-url" className="block text-xs font-medium text-slate-700 mb-1">
                    Enter Any Public Website URL for an Instant Passive Audit
                  </label>
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      id="web-target-url"
                      type="text"
                      inputMode="url"
                      value={targetUrl}
                      onChange={(e) => {
                        setTargetUrl(e.target.value);
                        setWebScanError(null);
                      }}
                      placeholder="https://yourcompany.com"
                      className="flex-1 min-w-0 px-3 py-2.5 text-xs font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                    />
                    <button
                      type="submit"
                      disabled={!webAuthorized || webScanning}
                      className="no-print inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap disabled:opacity-50 transition-colors"
                    >
                      {webScanning ? (
                        <>
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          Auditing...
                        </>
                      ) : (
                        <>
                          <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                          Audit Live Now
                        </>
                      )}
                    </button>
                  </div>
                  {!urlCheck.valid && (
                    <p role="alert" className="mt-1 text-[11px] text-[#DC2626]">{urlCheck.error}</p>
                  )}
                </div>

                <div className="no-print flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={!webResult.finalHeaders.trim()}
                    onClick={handleSyncHeaders}
                    className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium text-[#0F766E] bg-[#F0FDFA] border border-[#99F6E4] hover:bg-[#CCFBF1] rounded-md whitespace-nowrap disabled:opacity-40"
                  >
                    {syncedNotice ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                        Synced
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        Sync to Ethical Testing
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                  >
                    <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                    Print / PDF
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      triggerLocalDownload(
                        `comply-os-web-${webResult.hostname}.json`,
                        exportWebsiteAuditJson(webResult),
                        'application/json'
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    Export JSON
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      triggerLocalDownload(
                        `comply-os-web-${webResult.hostname}.md`,
                        exportWebsiteAuditMarkdown(webResult),
                        'text/markdown'
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    Export Report
                  </button>
                </div>
              </div>

              {webScanError && (
                <div role="alert" className="p-3 bg-[#FFF5F5] border border-[#FECACA] rounded-lg flex items-start gap-2 text-xs text-[#B91C1C]">
                  <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{webScanError}</span>
                </div>
              )}
              {webScanSuccess && (
                <div role="status" className="p-3 bg-[#ECFDF5] border border-[#A7F3D0] rounded-lg flex items-start gap-2 text-xs text-[#047857]">
                  <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{webScanSuccess}</span>
                </div>
              )}
            </form>

            <label className="no-print flex items-start gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={webAuthorized}
                onChange={(e) => setWebAuthorized(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-[#1D4ED8]"
              />
              <span>I own this website or have explicit authorization to run passive header and TLS inspection.</span>
            </label>

            <div className="no-print pt-3 border-t border-slate-100 space-y-3">
              <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
                Alternative: Internal VPN / Staging / Offline Terminal Collector
              </p>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <Terminal className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                    Quick Headers Command (curl)
                  </span>
                  <button
                    type="button"
                    disabled={!webAuthorized}
                    onClick={() => copyWithFeedback('curl', curlCmd)}
                    className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:text-[#1E40AF] disabled:opacity-40"
                  >
                    {copiedKey === 'curl' ? <><Check className="h-3.5 w-3.5 text-[#16A34A]" />Copied</> : <><Copy className="h-3.5 w-3.5" />Copy</>}
                  </button>
                </div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  <code>{curlCmd}</code>
                </pre>
              </div>

              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                    Full Snapshot Script (Headers + TLS + security.txt)
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={!webAuthorized}
                      onClick={() => copyWithFeedback('web-script', webScript)}
                      className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:text-[#1E40AF] disabled:opacity-40"
                    >
                      {copiedKey === 'web-script' ? <><Check className="h-3.5 w-3.5 text-[#16A34A]" />Copied</> : <><Copy className="h-3.5 w-3.5" />Copy</>}
                    </button>
                    <button
                      type="button"
                      disabled={!webAuthorized}
                      onClick={() => triggerLocalDownload('comply-os-web-audit.mjs', webScript, 'text/javascript')}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded disabled:opacity-40 whitespace-nowrap"
                    >
                      <Download className="h-3 w-3" aria-hidden="true" />
                      Download .mjs
                    </button>
                  </div>
                </div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  <code>{`node comply-os-web-audit.mjs "${effectiveUrl}" > website-audit.json`}</code>
                </pre>
              </div>
              </div>
            </div>
          </section>

          {/* Snapshot Intake & Graded Results */}
          <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <div className="xl:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="web-snapshot-input" className="text-xs font-semibold text-slate-900">
                  Paste curl Headers or website-audit.json
                </label>
                <div className="no-print flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => webFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded"
                  >
                    <Upload className="h-3 w-3" aria-hidden="true" />
                    Import
                  </button>
                  <button
                    type="button"
                    onClick={() => setWebSnapshot(SAMPLE_WEBSITE_SNAPSHOT)}
                    className="px-2 py-1 text-[11px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] rounded"
                  >
                    Load Sample
                  </button>
                  <button
                    type="button"
                    onClick={() => setWebSnapshot('')}
                    className="px-2 py-1 text-[11px] font-medium text-slate-600 hover:text-slate-900"
                  >
                    Clear
                  </button>
                  <input
                    ref={webFileInputRef}
                    type="file"
                    accept=".json,.txt,.log"
                    className="hidden"
                    onChange={(e) => void handleReadTextFile(e, 'web')}
                  />
                </div>
              </div>
              <textarea
                id="web-snapshot-input"
                rows={14}
                value={webSnapshot}
                onChange={(e) => setWebSnapshot(e.target.value)}
                placeholder="Paste output from curl -sSIL or comply-os-web-audit.mjs JSON..."
                className="w-full p-3 text-[11px] font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
            </div>

            <div className="xl:col-span-7 space-y-4">
              {/* Grade KPI Card */}
              <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  <div
                    className={`w-16 h-16 rounded-xl border flex flex-col items-center justify-center font-display ${gradeBadgeClasses(webResult.grade)}`}
                  >
                    <span className="text-2xl font-bold leading-none">{webResult.grade}</span>
                    <span className="text-[10px] font-mono tabular-nums mt-0.5">{webResult.score}/100</span>
                  </div>
                  <div>
                    <h2 className="text-base font-semibold text-slate-900">{webResult.hostname}</h2>
                    <p className="text-xs text-slate-600 tabular-nums mt-0.5">
                      {webResult.findings.length} finding(s) · {webResult.headerResult.parsedHeaderCount} headers · {webResult.passedChecks.length} passed
                    </p>
                    {webResult.statusChain.length > 0 && (
                      <p className="mt-1 font-mono text-[11px] text-slate-500 break-all">
                        Chain: {webResult.statusChain.join(' → ')}
                      </p>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-3 text-[11px] font-mono tabular-nums">
                  <span className="text-[#DC2626] font-semibold">C:{webResult.bySeverity.critical}</span>
                  <span className="text-[#C2410C] font-semibold">H:{webResult.bySeverity.high}</span>
                  <span className="text-[#B45309] font-semibold">M:{webResult.bySeverity.medium}</span>
                  <span className="text-[#1D4ED8] font-semibold">L:{webResult.bySeverity.low}</span>
                </div>
              </div>

              {renderFindingsList(webResult.findings, webResult.hostname)}

              {webResult.passedChecks.length > 0 && (
                <div className="p-4 bg-[#ECFDF5]/60 border border-[#A7F3D0] rounded-lg text-xs text-slate-700">
                  <strong className="text-[#047857] font-semibold">Passed Checks ({webResult.passedChecks.length}):</strong>{' '}
                  {webResult.passedChecks.join(' · ')}
                </div>
              )}

              {/* Ready-to-Apply Server Hardening Snippets */}
              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1">
                    {(['nginx', 'express', 'vercel', 'htaccess'] as const).map((plat) => (
                      <button
                        key={plat}
                        type="button"
                        onClick={() => setSnippetTab(plat)}
                        className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors ${
                          snippetTab === plat
                            ? 'bg-white text-[#1D4ED8] shadow-xs border border-slate-200'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        {plat === 'htaccess' ? 'Hostinger .htaccess' : plat === 'express' ? 'Express / Helmet' : plat.toUpperCase()}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyWithFeedback('snippet', webResult.hardeningSnippets[snippetTab])}
                    className="no-print inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                  >
                    {copiedKey === 'snippet' ? <><Check className="h-3.5 w-3.5 text-[#16A34A]" />Copied</> : <><Copy className="h-3.5 w-3.5" />Copy Config</>}
                  </button>
                </div>
                <pre className="p-4 text-[11px] font-mono text-slate-800 bg-white overflow-x-auto leading-relaxed">
                  <code>{webResult.hardeningSnippets[snippetTab]}</code>
                </pre>
              </div>
            </div>
          </section>
        </div>
      ) : (
        <div className="space-y-6">
          {/* GitHub Repository Input & Collector */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_auto] gap-4 items-end">
              <div>
                <label htmlFor="gh-repo-slug" className="block text-xs font-medium text-slate-700 mb-1">
                  GitHub Repository (<code className="font-mono">owner/repo</code> or URL)
                </label>
                <input
                  id="gh-repo-slug"
                  type="text"
                  value={repoInput}
                  onChange={(e) => setRepoInput(e.target.value)}
                  placeholder="mnijhara/Compy-OS"
                  className="w-full px-3 py-2 text-xs font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
                {!repoCheck.valid && (
                  <p role="alert" className="mt-1 text-[11px] text-[#DC2626]">{repoCheck.error}</p>
                )}
              </div>

              <div className="no-print flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                >
                  <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                  Print / PDF
                </button>
                {ghResult && (
                  <>
                    <button
                      type="button"
                      onClick={() =>
                        triggerLocalDownload(
                          `comply-os-github-${ghResult.repo.replace('/', '-')}.json`,
                          exportGitHubAuditJson(ghResult),
                          'application/json'
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Export JSON
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        triggerLocalDownload(
                          `comply-os-github-${ghResult.repo.replace('/', '-')}.md`,
                          exportGitHubAuditMarkdown(ghResult),
                          'text/markdown'
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Export Report
                    </button>
                  </>
                )}
              </div>
            </div>

            <div className="no-print grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-slate-100">
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <Terminal className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                    Quick gh CLI Command
                  </span>
                  <button
                    type="button"
                    onClick={() => copyWithFeedback('gh-cmd', ghQuickCmd)}
                    className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                  >
                    {copiedKey === 'gh-cmd' ? <><Check className="h-3.5 w-3.5 text-[#16A34A]" />Copied</> : <><Copy className="h-3.5 w-3.5" />Copy</>}
                  </button>
                </div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  <code>{ghQuickCmd}</code>
                </pre>
              </div>

              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <GitBranch className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                    Full Repo + Workflows Collector
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyWithFeedback('gh-script', ghScript)}
                      className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                    >
                      {copiedKey === 'gh-script' ? <><Check className="h-3.5 w-3.5 text-[#16A34A]" />Copied</> : <><Copy className="h-3.5 w-3.5" />Copy</>}
                    </button>
                    <button
                      type="button"
                      onClick={() => triggerLocalDownload('comply-os-github-audit.mjs', ghScript, 'text/javascript')}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded whitespace-nowrap"
                    >
                      <Download className="h-3 w-3" aria-hidden="true" />
                      Download .mjs
                    </button>
                  </div>
                </div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  <code>{`GITHUB_TOKEN=ghp_... node comply-os-github-audit.mjs "${effectiveRepo}" > github-audit.json`}</code>
                </pre>
              </div>
            </div>
          </section>

          {/* Auto-detected workspace workflows notice */}
          {workspaceWorkflows.workflowFiles.length > 0 && (
            <section className="p-4 bg-[#EFF6FF]/70 border border-[#BFDBFE] rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="text-slate-700">
                <strong className="font-semibold text-[#1E40AF]">
                  Detected {workspaceWorkflows.workflowFiles.length} workflow file(s)
                </strong>{' '}
                in active workspace ({activeReport.projectName}) — {workspaceWorkflows.findings.length} finding(s).
              </div>
              <button
                type="button"
                onClick={() =>
                  patchState({
                    ghJsonInput: '',
                    workflowInput: workspaceWorkflows.workflowFiles[0].content,
                  })
                }
                className="font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
              >
                Inspect in Workflow Auditor →
              </button>
            </section>
          )}

          {/* GitHub JSON + Workflow YAML Intake & Results */}
          <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <div className="xl:col-span-5 space-y-4">
              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="gh-json-input" className="text-xs font-semibold text-slate-900">
                    GitHub Audit JSON Snapshot
                  </label>
                  <div className="no-print flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => ghFileInputRef.current?.click()}
                      className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded"
                    >
                      <Upload className="h-3 w-3" aria-hidden="true" />
                      Import
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        patchState({ ghJsonInput: SAMPLE_GITHUB_AUDIT_JSON, workflowInput: '' });
                        setGhParseError(null);
                      }}
                      className="px-2 py-1 text-[11px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] rounded"
                    >
                      Load Sample
                    </button>
                    <button
                      type="button"
                      onClick={() => setGhJsonInput('')}
                      className="px-2 py-1 text-[11px] font-medium text-slate-600 hover:text-slate-900"
                    >
                      Clear
                    </button>
                    <input
                      ref={ghFileInputRef}
                      type="file"
                      accept=".json,application/json"
                      className="hidden"
                      onChange={(e) => void handleReadTextFile(e, 'github')}
                    />
                  </div>
                </div>
                <textarea
                  id="gh-json-input"
                  rows={9}
                  value={ghJsonInput}
                  onChange={(e) => {
                    setGhJsonInput(e.target.value);
                    setGhParseError(null);
                  }}
                  placeholder="Paste JSON output from comply-os-github-audit.mjs or gh api..."
                  className="w-full p-3 text-[11px] font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
                {ghParseError && (
                  <p role="alert" className="text-[11px] text-[#DC2626]">{ghParseError}</p>
                )}
              </div>

              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="gh-workflow-input" className="text-xs font-semibold text-slate-900">
                    Optional: Paste .github/workflows/*.yml
                  </label>
                  <button
                    type="button"
                    onClick={() => setWorkflowInput(SAMPLE_WORKFLOW_YAML)}
                    className="no-print px-2 py-1 text-[11px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] rounded"
                  >
                    Load Sample YAML
                  </button>
                </div>
                <textarea
                  id="gh-workflow-input"
                  rows={7}
                  value={workflowInput}
                  onChange={(e) => setWorkflowInput(e.target.value)}
                  placeholder="Paste GitHub Actions YAML to check pull_request_target, script injection, permissions, and action pinning..."
                  className="w-full p-3 text-[11px] font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
            </div>

            <div className="xl:col-span-7 space-y-4">
              {!ghResult ? (
                <div className="p-8 bg-white border border-dashed border-slate-300 rounded-xl text-center text-xs text-slate-600">
                  Paste valid JSON from <code className="font-mono text-slate-800">comply-os-github-audit.mjs</code> or a <code className="font-mono text-slate-800">.github/workflows/*.yml</code> file to evaluate governance and CI/CD security posture.
                </div>
              ) : (
                <>
                  <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-4">
                      <div
                        className={`w-16 h-16 rounded-xl border flex flex-col items-center justify-center font-display ${gradeBadgeClasses(ghResult.grade)}`}
                      >
                        <span className="text-2xl font-bold leading-none">{ghResult.grade}</span>
                        <span className="text-[10px] font-mono tabular-nums mt-0.5">{ghResult.score}/100</span>
                      </div>
                      <div>
                        <h2 className="text-base font-semibold text-slate-900 font-mono">{ghResult.repo}</h2>
                        <p className="text-xs text-slate-600 tabular-nums mt-0.5">
                          {ghResult.visibility} · default branch <code className="font-mono">{ghResult.defaultBranch}</code> · {ghResult.workflowsScanned} workflow(s) scanned
                        </p>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-3 text-[11px] font-mono tabular-nums">
                      <span className="text-[#DC2626] font-semibold">C:{ghResult.bySeverity.critical}</span>
                      <span className="text-[#C2410C] font-semibold">H:{ghResult.bySeverity.high}</span>
                      <span className="text-[#B45309] font-semibold">M:{ghResult.bySeverity.medium}</span>
                      <span className="text-[#1D4ED8] font-semibold">L:{ghResult.bySeverity.low}</span>
                    </div>
                  </div>

                  {renderFindingsList(ghResult.findings, ghResult.repo)}

                  {ghResult.passedChecks.length > 0 && (
                    <div className="p-4 bg-[#ECFDF5]/60 border border-[#A7F3D0] rounded-lg text-xs text-slate-700">
                      <strong className="text-[#047857] font-semibold">Passed Checks ({ghResult.passedChecks.length}):</strong>{' '}
                      {ghResult.passedChecks.join(' · ')}
                    </div>
                  )}
                </>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
