import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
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
import { buildGitHubIssueUrl, buildJiraTicketText } from '../engine/enterprise';
import {
  FREE_WEBSITE_SCAN_LIMITATIONS,
  FREE_WEBSITE_SCAN_SCOPE,
  mapRuleCodeToFrameworks,
} from '../engine/frameworks';
import {
  SAMPLE_GITHUB_AUDIT_JSON,
  SAMPLE_WEBSITE_SNAPSHOT,
  SAMPLE_WORKFLOW_YAML,
  WEB_SCORING_VERSION,
  auditGitHubActionsYaml,
  auditGitHubRepoJson,
  auditWebsiteSnapshot,
  auditWorkspaceWorkflows,
  buildExecutiveAuditSummary,
  buildPortfolioGroupSummary,
  classifyDmarcStatus,
  classifySpfStatus,
  exportGitHubAuditJson,
  exportGitHubAuditMarkdown,
  exportPortfolioCsv,
  exportPortfolioMarkdown,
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
  type EmailDnsInfo,
  type ExecutiveAuditSummary,
  type ExternalFinding,
  type GitHubAuditResult,
  type PortfolioSiteEntry,
  type SecurityGrade,
} from '../engine/liveAudit';
import type { AuditReport, FindingSeverity } from '../engine/types';
import type { ExternalAuditState } from '../utils/storage';
import { triggerLocalDownload } from '../utils/localFileReader';
import { DetailedAuditCard } from './DetailedAuditCard';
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

type AuditMode = 'website' | 'org' | 'github';
type SnippetPlatform = 'nginx' | 'express' | 'vercel' | 'htaccess';

const PORTFOLIO_STORAGE_KEY = 'comply_os_portfolio_audit_v1';

function loadPortfolioState(): { urlsText: string; entries: PortfolioSiteEntry[] } {
  try {
    const raw = localStorage.getItem(PORTFOLIO_STORAGE_KEY);
    if (!raw) return { urlsText: '', entries: [] };
    const parsed = JSON.parse(raw) as { urlsText?: string; entries?: PortfolioSiteEntry[] };
    const rawEntries = Array.isArray(parsed.entries) ? parsed.entries : [];
    const entries = rawEntries.map((entry) => {
      if (entry.status === 'ok' && entry.rawJson) {
        try {
          return {
            ...entry,
            result: auditWebsiteSnapshot({ targetUrl: entry.url, rawHeaders: entry.rawJson }),
          };
        } catch {
          return entry;
        }
      }
      return entry;
    });
    return {
      urlsText: typeof parsed.urlsText === 'string' ? parsed.urlsText : '',
      entries,
    };
  } catch {
    return { urlsText: '', entries: [] };
  }
}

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
  const [webAuthorized, setWebAuthorized] = useState(false);
  const [webScanning, setWebScanning] = useState(false);
  const [webScanError, setWebScanError] = useState<string | null>(null);
  const [webScanSuccess, setWebScanSuccess] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<SnippetPlatform>('nginx');
  const webFileInputRef = useRef<HTMLInputElement>(null);

  // Multi-site Org Portfolio Scan state
  const initialPortfolio = useMemo(() => loadPortfolioState(), []);
  const [orgUrlsText, setOrgUrlsText] = useState(initialPortfolio.urlsText);
  const [orgAuthorized, setOrgAuthorized] = useState(false);
  const [orgScanning, setOrgScanning] = useState(false);
  const [orgProgress, setOrgProgress] = useState<{ current: number; total: number; label: string } | null>(null);
  const [orgError, setOrgError] = useState<string | null>(null);
  const [orgEntries, setOrgEntries] = useState<PortfolioSiteEntry[]>(initialPortfolio.entries);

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
      const graded = auditWebsiteSnapshot({
        targetUrl: res.snapshot.targetUrl,
        rawHeaders: res.rawJson,
      });
      patchState({
        targetUrl: res.snapshot.targetUrl,
        webSnapshot: res.rawJson,
      });
      setWebScanSuccess(
        `Done — ${graded.hostname} graded ${graded.grade} (${graded.score}/100) with ${graded.findings.length} finding(s) and ${graded.passedChecks.length} passed check(s).`
      );
      requestAnimationFrame(() => {
        const el = document.getElementById('web-report-card');
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      });
    },
    [patchState]
  );

  const handleRunOrgScan = useCallback(async () => {
    if (!orgAuthorized) {
      setOrgError('Tick the authorization box to confirm you own or are permitted to inspect these websites.');
      return;
    }
    const rawLines = orgUrlsText
      .split(/\r?\n|,/)
      .map((l) => l.trim())
      .filter(Boolean);
    const uniqueUrls: Array<{ url: string; hostname: string }> = [];
    const seen = new Set<string>();
    const invalid: string[] = [];

    for (const line of rawLines) {
      const check = validateAuditUrl(line);
      if (!check.valid) {
        invalid.push(line);
        continue;
      }
      if (!seen.has(check.url)) {
        seen.add(check.url);
        uniqueUrls.push({ url: check.url, hostname: check.hostname });
      }
    }

    if (uniqueUrls.length === 0) {
      setOrgError(invalid.length > 0 ? `No valid URLs found (invalid: ${invalid.slice(0, 3).join(', ')}).` : 'Enter at least one public website URL (one per line).');
      return;
    }

    const batch = uniqueUrls.slice(0, 10);
    setOrgError(
      uniqueUrls.length > 10
        ? `Scanning the first 10 sites (${uniqueUrls.length} entered — rate limit is 20 audits / 5 min).`
        : invalid.length > 0
          ? `Skipped invalid entry: ${invalid.slice(0, 3).join(', ')}`
          : null
    );
    setOrgScanning(true);

    const results: PortfolioSiteEntry[] = [];
    for (let i = 0; i < batch.length; i++) {
      const item = batch[i];
      setOrgProgress({ current: i + 1, total: batch.length, label: item.hostname });
      const res = await runLiveWebsiteAudit(item.url);
      if (res.ok) {
        const graded = auditWebsiteSnapshot({
          targetUrl: res.snapshot.targetUrl,
          rawHeaders: res.rawJson,
        });
        results.push({
          url: res.snapshot.targetUrl,
          hostname: graded.hostname,
          status: 'ok',
          checkedAt: res.snapshot.checkedAt,
          result: graded,
          rawJson: res.rawJson,
        });
      } else {
        results.push({
          url: item.url,
          hostname: item.hostname,
          status: 'error',
          error: res.error,
          checkedAt: new Date().toISOString(),
        });
      }
      setOrgEntries([...results]);
    }

    setOrgScanning(false);
    setOrgProgress(null);
    try {
      localStorage.setItem(
        PORTFOLIO_STORAGE_KEY,
        JSON.stringify({ urlsText: orgUrlsText, entries: results })
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [orgAuthorized, orgUrlsText]);

  useEffect(() => {
    if (!autoRunUrl) return;
    onConsumeAutoRun?.();
    // User already ticked explicit authorization on LandingPage hero form before arriving here
    setWebAuthorized(true);
    void handleRunLiveWebAudit(autoRunUrl);
  }, [autoRunUrl, onConsumeAutoRun, handleRunLiveWebAudit]);

  const expandPrintDetails = useCallback(() => {
    document.querySelectorAll<HTMLDetailsElement>('details.print-expand').forEach((el) => {
      if (!el.open) {
        el.open = true;
        el.dataset.printOpened = '1';
      }
    });
  }, []);

  const restorePrintDetails = useCallback(() => {
    document
      .querySelectorAll<HTMLDetailsElement>('details.print-expand[data-print-opened="1"]')
      .forEach((el) => {
        el.open = false;
        delete el.dataset.printOpened;
      });
  }, []);

  useEffect(() => {
    window.addEventListener('beforeprint', expandPrintDetails);
    window.addEventListener('afterprint', restorePrintDetails);
    return () => {
      window.removeEventListener('beforeprint', expandPrintDetails);
      window.removeEventListener('afterprint', restorePrintDetails);
    };
  }, [expandPrintDetails, restorePrintDetails]);

  function handlePrintReport() {
    expandPrintDetails();
    window.print();
  }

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
  const isCodeSample = activeReport.sourceType === 'sample';
  const isWebSample = !webSnapshot.trim() || webSnapshot.trim() === SAMPLE_WEBSITE_SNAPSHOT.trim();
  const isGhSample = !ghJsonInput.trim() && !workflowInput.trim()
    ? true
    : ghJsonInput.trim() === SAMPLE_GITHUB_AUDIT_JSON.trim();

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
    const fw = mapRuleCodeToFrameworks(f.code);
    return [
      `### ${f.severity.toUpperCase()} — ${codeTag}${f.title}`,
      `- **Target:** ${targetLabel}`,
      `- **Source:** ${f.source}`,
      `- **DPDP Rules:** ${fw.dpdpRule6}`,
      `- **Observed:** \`${redactSecrets(f.observed)}\``,
      `- **Impact:** ${f.impact}`,
      `- **Remediation:** ${f.remediation}`,
      ...(f.fixCommand ? ['```', redactSecrets(f.fixCommand), '```'] : []),
    ].join('\n');
  }

  function verdictBadgeClasses(label: ExecutiveAuditSummary['verdictLabel']): string {
    if (label === 'Strong Posture') return 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]';
    if (label === 'Good Baseline') return 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]';
    if (label === 'Needs Hardening') return 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]';
    return 'text-[#DC2626] bg-[#FFF5F5] border-[#FECACA]';
  }

  function statusToneClasses(tone: 'ok' | 'warn' | 'bad' | 'muted'): string {
    if (tone === 'ok') return 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]';
    if (tone === 'warn') return 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]';
    if (tone === 'bad') return 'text-[#DC2626] bg-[#FFF5F5] border-[#FECACA]';
    return 'text-slate-600 bg-slate-50 border-slate-200';
  }

  function renderDnsChips(dns?: EmailDnsInfo | null) {
    if (!dns) return null;
    const spf = classifySpfStatus(dns);
    const dmarc = classifyDmarcStatus(dns);
    const dkimOk = dns.dkimSelectorsFound.length > 0;
    const caaOk = dns.caa.length > 0;
    return (
      <div className="px-4 sm:px-5 pb-3 flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className="font-semibold text-slate-500 mr-0.5">Email DNS ({dns.domain}):</span>
        <span className={`px-2 py-0.5 rounded-md border font-medium ${dns.mxCount === 0 ? 'text-slate-700 bg-slate-100 border-slate-300' : 'text-slate-600 bg-slate-50 border-slate-200'}`}>
          MX: {dns.mxCount === 0 ? 'None (no mail)' : dns.mxCount}
        </span>
        <span className={`px-2 py-0.5 rounded-md border font-medium ${statusToneClasses(spf.tone)}`}>
          SPF: {spf.label}
        </span>
        <span className={`px-2 py-0.5 rounded-md border font-medium ${statusToneClasses(dmarc.tone)}`}>
          DMARC: {dmarc.label}
        </span>
        {dns.mxCount > 0 && (
          <span className={`px-2 py-0.5 rounded-md border font-medium ${dkimOk ? 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]' : 'text-slate-600 bg-slate-50 border-slate-200'}`}>
            DKIM: {dkimOk ? dns.dkimSelectorsFound[0] : 'Not detected'}
          </span>
        )}
        <span className={`px-2 py-0.5 rounded-md border font-medium ${caaOk ? 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]' : 'text-slate-600 bg-slate-50 border-slate-200'}`}>
          CAA: {caaOk ? 'Present' : 'Missing'}
        </span>
        {dns.dnsSource && (
          <span className="text-[10px] font-mono text-slate-400">via {dns.dnsSource}</span>
        )}
      </div>
    );
  }

  function renderSummaryCard(params: {
    id?: string;
    subject: 'website' | 'repository';
    title: string;
    subtitle: string;
    grade: SecurityGrade;
    score: number;
    scoringVersion?: string;
    webOnlyScore?: number;
    webOnlyGrade?: SecurityGrade;
    dnsScore?: number | null;
    bySeverity: Record<FindingSeverity, number>;
    findings: ExternalFinding[];
    passedChecks: string[];
    dns?: EmailDnsInfo | null;
    isSample?: boolean;
  }) {
    const summary = buildExecutiveAuditSummary({
      subject: params.subject,
      score: params.score,
      bySeverity: params.bySeverity,
      findings: params.findings,
    });

    return (
      <div
        id={params.id}
        className="print-card scroll-mt-20 bg-white border border-slate-200 rounded-xl overflow-hidden shadow-[0_1px_2px_rgba(15,23,42,0.03)]"
      >
        {params.isSample && (
          <div className="px-4 sm:px-5 py-1.5 bg-[#FFFBEB] border-b border-[#FDE68A] text-[11px] font-medium text-[#92400E]">
            Showing sample demo data — enter your own URL and tick authorization above to run a real scan.
          </div>
        )}
        {/* Result Header */}
        <div className="p-4 sm:p-5 flex items-start gap-3.5 sm:gap-4">
          <div className="flex flex-col items-center shrink-0 gap-1">
            <div
              className={`w-14 h-14 sm:w-16 sm:h-16 rounded-xl border flex flex-col items-center justify-center font-display ${gradeBadgeClasses(params.grade)}`}
            >
              <span className="text-xl sm:text-2xl font-bold leading-none">{params.grade}</span>
              <span className="text-[10px] font-mono tabular-nums mt-0.5">{params.score}/100</span>
            </div>
            {params.scoringVersion && (
              <span className="text-[9px] font-mono text-slate-400 whitespace-nowrap">
                {params.scoringVersion}
              </span>
            )}
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm sm:text-base font-semibold text-slate-900 truncate">
                {params.title}
              </h2>
              <span className={`px-2 py-0.5 text-[10px] font-semibold rounded-full border whitespace-nowrap ${verdictBadgeClasses(summary.verdictLabel)}`}>
                {summary.verdictLabel}
              </span>
              {params.subject === 'website' && (
                <span className="px-2 py-0.5 text-[10px] font-medium rounded-full border border-slate-200 bg-slate-50 text-slate-600 whitespace-nowrap">
                  Headers · TLS · DNS only
                </span>
              )}
            </div>
            <p className="text-xs text-slate-700 leading-relaxed">{summary.headline}</p>
            <p className="text-[11px] font-mono text-slate-500 truncate">{params.subtitle}</p>
            {params.subject === 'website' && params.webOnlyScore !== undefined && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px]">
                <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium tabular-nums">
                  Headers &amp; TLS: {params.webOnlyGrade} ({params.webOnlyScore}/100)
                </span>
                {params.dnsScore !== null && params.dnsScore !== undefined && (
                  <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium tabular-nums">
                    Email DNS: {params.dnsScore}/100
                  </span>
                )}
                <span className="text-[10px] text-slate-400">
                  Compare historical scores only within the same version ({params.scoringVersion ?? WEB_SCORING_VERSION}).
                </span>
              </div>
            )}
            {params.subject === 'website' && (
              <p className="text-[11px] text-slate-500 leading-snug pt-0.5">
                <strong className="font-medium text-slate-700">Scope:</strong> {FREE_WEBSITE_SCAN_SCOPE}{' '}
                {FREE_WEBSITE_SCAN_LIMITATIONS}
              </p>
            )}
          </div>
        </div>

        {/* Clean Severity Chips */}
        <div className="px-4 sm:px-5 pb-3 flex flex-wrap gap-1.5 text-[11px] font-medium tabular-nums">
          <span className={`px-2 py-0.5 rounded-md border ${params.bySeverity.critical > 0 ? 'text-[#DC2626] bg-[#FFF5F5] border-[#FECACA]' : 'text-slate-500 bg-slate-50 border-slate-200'}`}>
            Critical: {params.bySeverity.critical}
          </span>
          <span className={`px-2 py-0.5 rounded-md border ${params.bySeverity.high > 0 ? 'text-[#C2410C] bg-[#FFF7ED] border-[#FED7AA]' : 'text-slate-500 bg-slate-50 border-slate-200'}`}>
            High: {params.bySeverity.high}
          </span>
          <span className={`px-2 py-0.5 rounded-md border ${params.bySeverity.medium > 0 ? 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]' : 'text-slate-500 bg-slate-50 border-slate-200'}`}>
            Medium: {params.bySeverity.medium}
          </span>
          <span className={`px-2 py-0.5 rounded-md border ${params.bySeverity.low > 0 ? 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]' : 'text-slate-500 bg-slate-50 border-slate-200'}`}>
            Low: {params.bySeverity.low}
          </span>
          <span className="px-2 py-0.5 rounded-md border text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]">
            Passed: {params.passedChecks.length}
          </span>
        </div>

        {params.subject === 'website' && renderDnsChips(params.dns)}

        {/* Top 3 Priority Fixes */}
        {summary.topPriorities.length > 0 && (
          <div className="px-4 sm:px-5 py-3 bg-slate-50/80 border-t border-slate-100 space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Top things to fix first
            </p>
            <ul className="space-y-1 text-xs text-slate-800">
              {summary.topPriorities.map((item, idx) => (
                <li key={item.id} className="flex items-start gap-2">
                  <span className="font-mono text-[11px] font-semibold text-slate-400 shrink-0">
                    {idx + 1}.
                  </span>
                  <span className="min-w-0">
                    <span className="font-medium">{item.title}</span>{' '}
                    <span className="text-[11px] text-slate-500">({item.severity})</span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="no-print px-4 sm:px-5 py-2.5 bg-[#F5F9FF] border-t border-[#DBEAFE] flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-slate-600">
            Want deep CSP, subdomains, full code &amp; ongoing alerts?
          </span>
          <a
            href="#detailed-audit-card"
            className="inline-flex items-center gap-1 font-semibold text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
          >
            Get Detailed Audit
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>
    );
  }

  function renderFindingsList(findings: ExternalFinding[], targetLabel: string) {
    if (findings.length === 0) {
      return (
        <div className="print-card p-5 bg-[#ECFDF5]/70 border border-[#A7F3D0] rounded-xl flex items-center gap-2.5 text-xs text-[#047857]">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>No passive header, TLS, or email DNS issues detected in this audit.</span>
        </div>
      );
    }

    const counts: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) counts[f.severity]++;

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
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <h3 className="text-xs font-semibold text-slate-800">
            All Findings ({findings.length}){' '}
            <span className="no-print font-normal text-slate-500">· tap any item for fix</span>
          </h3>
        </div>

        <div className="no-print flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="relative flex-1 max-w-sm">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
            <input
              type="search"
              value={findingQuery}
              onChange={(e) => setFindingQuery(e.target.value)}
              placeholder="Search findings..."
              aria-label="Filter external audit findings"
              className="w-full pl-8 pr-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter findings by severity">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => {
              const count = sev === 'all' ? findings.length : counts[sev];
              if (sev !== 'all' && count === 0) return null;
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2 py-1 text-[11px] font-medium rounded-md border transition-colors ${
                    severityFilter === sev
                      ? 'bg-[#EFF6FF] text-[#1D4ED8] border-[#BFDBFE]'
                      : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {sev === 'all' ? `All (${count})` : `${sev.charAt(0).toUpperCase() + sev.slice(1)} (${count})`}
                </button>
              );
            })}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="p-4 bg-white border border-dashed border-slate-300 rounded-xl text-center text-xs text-slate-600">
            No findings match your filter.
          </div>
        ) : (
          <div className="print-flow border border-slate-200 rounded-xl divide-y divide-slate-100 overflow-hidden bg-white">
            {filtered.map((f) => {
              const fw = mapRuleCodeToFrameworks(f.code);
              return (
                <details key={f.id} className="print-expand group text-xs">
                  <summary className="px-3.5 py-3 flex items-center justify-between gap-2.5 cursor-pointer list-none hover:bg-slate-50/70 transition-colors">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityText severity={f.severity} />
                        {f.code && (
                          <span className="px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#1E40AF] bg-[#EFF6FF] border border-[#BFDBFE] rounded">
                            {f.code}
                          </span>
                        )}
                      </div>
                      <p className="font-medium text-slate-900 leading-snug">{f.title}</p>
                    </div>
                    <ChevronDown
                      className="h-4 w-4 text-slate-400 shrink-0 transition-transform group-open:rotate-180"
                      aria-hidden="true"
                    />
                  </summary>

                  <div className="px-3.5 pb-3.5 pt-1 space-y-2 border-t border-slate-100 bg-slate-50/40">
                    <p className="text-slate-700 leading-relaxed">
                      <strong className="font-semibold text-slate-900">Fix:</strong> {f.remediation}
                    </p>
                    <p className="text-slate-600 leading-relaxed">
                      <strong className="font-medium text-slate-800">Why it matters:</strong> {f.impact}
                    </p>
                    <p className="text-slate-600 leading-relaxed">
                      <strong className="font-medium text-slate-800">Observed:</strong>{' '}
                      <code className="font-mono text-[11px] break-all">{redactSecrets(f.observed)}</code>
                    </p>
                    <p className="text-[11px] text-slate-500">
                      <strong className="font-medium text-slate-700">DPDP Rules:</strong> {fw.dpdpRule6}{' '}
                      <span className="text-slate-300">|</span> {fw.certIn}
                    </p>
                    {f.fixCommand && (
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 bg-white border border-slate-200 rounded-md">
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
                    <div className="no-print pt-1 flex flex-wrap items-center justify-between gap-2">
                      <span className="px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-slate-500 bg-slate-100 rounded">
                        {f.source}
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => copyWithFeedback(`jira-${f.id}`, buildJiraTicketText(f, targetLabel))}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded whitespace-nowrap"
                        >
                          {copiedKey === `jira-${f.id}` ? (
                            <>
                              <Check className="h-3 w-3 text-[#16A34A]" aria-hidden="true" />
                              Copied Jira
                            </>
                          ) : (
                            'Copy Jira'
                          )}
                        </button>
                        <a
                          href={buildGitHubIssueUrl(effectiveRepo, f, targetLabel)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded whitespace-nowrap"
                        >
                          GitHub Issue ↗
                        </a>
                        <button
                          type="button"
                          onClick={() => copyWithFeedback(`ticket-${f.id}`, buildExternalTicket(f, targetLabel))}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-[#EFF6FF] rounded whitespace-nowrap"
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
                      </div>
                    </div>
                  </div>
                </details>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4 sm:space-y-5">
      {/* Dedicated Print Report Header (PDF / Print only) */}
      <div className="print-only pb-3 mb-2 border-b-2 border-slate-900">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#1D4ED8]">
              Comply OS · Security Posture Report
            </p>
            <h1 className="text-lg font-bold text-slate-900 leading-tight mt-0.5">
              {mode === 'website'
                ? `Live Website Audit — ${webResult.hostname}`
                : mode === 'org'
                  ? `Organisation Multi-Site Audit (${orgEntries.length} sites)`
                  : `GitHub & CI Audit — ${ghResult?.repo ?? effectiveRepo}`}
            </h1>
            <p className="text-[11px] font-mono text-slate-600 mt-0.5 break-all">
              {mode === 'website'
                ? webResult.targetUrl
                : mode === 'org'
                  ? FREE_WEBSITE_SCAN_SCOPE
                  : `https://github.com/${ghResult?.repo ?? effectiveRepo}`}
            </p>
            {mode !== 'github' && (
              <p className="text-[10px] text-slate-500 mt-0.5">
                {FREE_WEBSITE_SCAN_LIMITATIONS}
              </p>
            )}
          </div>
          <div className="text-right text-[10px] font-mono text-slate-500 shrink-0">
            <div>complyos.online</div>
            <div>{new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' })}</div>
          </div>
        </div>
      </div>

      {/* Compact Header & Mode Switcher — keeps tool immediately above the fold */}
      <div className="no-print flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-lg sm:text-xl font-semibold text-slate-900">
            {mode === 'website'
              ? 'Live Website Audit'
              : mode === 'org'
                ? 'Org Multi-Site Scan'
                : 'GitHub & CI Audit'}
          </h1>
          <p className="text-xs text-slate-500">
            {mode === 'website'
              ? 'Checks public headers, TLS & email DNS (SPF/DMARC/CAA) — read-only.'
              : mode === 'org'
                ? 'Scan up to 10 sites of one organisation together in one view.'
                : 'Check branch protection, secrets, Dependabot, and Actions YAML.'}
          </p>
        </div>

        <div
          className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-lg self-start sm:self-auto shrink-0"
          role="tablist"
          aria-label="External audit mode"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'website'}
            onClick={() => setMode('website')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === 'website'
                ? 'bg-white text-[#1D4ED8] shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            Live Website
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'org'}
            onClick={() => setMode('org')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === 'org'
                ? 'bg-white text-[#1D4ED8] shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Building2 className="h-3.5 w-3.5" aria-hidden="true" />
            Org Scan
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'github'}
            onClick={() => setMode('github')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === 'github'
                ? 'bg-white text-[#1D4ED8] shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
            GitHub &amp; CI
          </button>
        </div>
      </div>

      {mode === 'website' ? (
        <div className="space-y-4">
          {/* Primary Action Card: URL Input Right Above the Fold */}
          <section className="no-print bg-white border border-slate-200 rounded-xl p-4 sm:p-5 space-y-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!webAuthorized || webScanning) return;
                void handleRunLiveWebAudit();
              }}
              className="space-y-2.5"
            >
              <label htmlFor="web-target-url" className="sr-only">
                Website URL
              </label>
              <div className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1 min-w-0">
                  <Globe
                    className="h-4 w-4 text-[#1D4ED8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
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
                    className="w-full pl-9 pr-3 py-2.5 text-sm font-mono text-slate-900 bg-slate-50/70 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={!webAuthorized || webScanning}
                  className="no-print inline-flex items-center justify-center gap-1.5 px-5 py-2.5 text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg whitespace-nowrap disabled:opacity-50 transition-colors cursor-pointer"
                >
                  {webScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      Auditing...
                    </>
                  ) : (
                    'Audit Live Now'
                  )}
                </button>
              </div>
              {!urlCheck.valid && (
                <p role="alert" className="text-[11px] text-[#DC2626]">{urlCheck.error}</p>
              )}

              {webScanError && (
                <div role="alert" className="p-2.5 bg-[#FFF5F5] border border-[#FECACA] rounded-lg flex items-start gap-2 text-xs text-[#B91C1C]">
                  <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{webScanError}</span>
                </div>
              )}
              {webScanSuccess && (
                <div role="status" className="p-2.5 bg-[#ECFDF5] border border-[#A7F3D0] rounded-lg flex items-start gap-2 text-xs text-[#047857]">
                  <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{webScanSuccess}</span>
                </div>
              )}
            </form>

            <div className="no-print flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={webAuthorized}
                  onChange={(e) => setWebAuthorized(e.target.checked)}
                  className="rounded border-slate-300 text-[#1D4ED8]"
                />
                <span className="text-[11px]">I own or am authorized to passively inspect this site</span>
              </label>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={!webResult.finalHeaders.trim()}
                  onClick={handleSyncHeaders}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-[#0F766E] bg-[#F0FDFA] border border-[#99F6E4] hover:bg-[#CCFBF1] rounded-md whitespace-nowrap disabled:opacity-40"
                >
                  {syncedNotice ? (
                    <>
                      <Check className="h-3 w-3 text-[#16A34A]" aria-hidden="true" />
                      Synced
                    </>
                  ) : (
                    'Sync to Ethical Testing'
                  )}
                </button>
                <button
                  type="button"
                  onClick={handlePrintReport}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                >
                  <Printer className="h-3 w-3" aria-hidden="true" />
                  PDF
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
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                >
                  <Download className="h-3 w-3" aria-hidden="true" />
                  JSON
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
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                >
                  <Download className="h-3 w-3" aria-hidden="true" />
                  .md
                </button>
              </div>
            </div>

            {/* Collapsible Advanced: Offline / Internal VPN / Terminal Collector */}
            <details className="no-print pt-2 border-t border-slate-100 group">
              <summary className="text-[11px] font-medium text-slate-500 hover:text-[#1D4ED8] cursor-pointer select-none">
                Advanced: Internal VPN / offline terminal collector (curl &amp; .mjs)
              </summary>
              <div className="pt-3 grid grid-cols-1 lg:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-1.5 font-medium text-slate-800">
                      <Terminal className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                      curl headers command
                    </span>
                    <button
                      type="button"
                      disabled={!webAuthorized}
                      onClick={() => copyWithFeedback('curl', curlCmd)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:text-[#1E40AF] disabled:opacity-40"
                    >
                      {copiedKey === 'curl' ? <><Check className="h-3 w-3 text-[#16A34A]" />Copied</> : <><Copy className="h-3 w-3" />Copy</>}
                    </button>
                  </div>
                  <pre className="p-2.5 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                    <code>{curlCmd}</code>
                  </pre>
                </div>

                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="inline-flex items-center gap-1.5 font-medium text-slate-800">
                      <ShieldCheck className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                      Node.js snapshot script
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!webAuthorized}
                        onClick={() => copyWithFeedback('web-script', webScript)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:text-[#1E40AF] disabled:opacity-40"
                      >
                        {copiedKey === 'web-script' ? <><Check className="h-3 w-3 text-[#16A34A]" />Copied</> : <><Copy className="h-3 w-3" />Copy</>}
                      </button>
                      <button
                        type="button"
                        disabled={!webAuthorized}
                        onClick={() => triggerLocalDownload('comply-os-web-audit.mjs', webScript, 'text/javascript')}
                        className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded disabled:opacity-40 whitespace-nowrap"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" />
                        .mjs
                      </button>
                    </div>
                  </div>
                  <pre className="p-2.5 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                    <code>{`node comply-os-web-audit.mjs "${effectiveUrl}" > website-audit.json`}</code>
                  </pre>
                </div>
              </div>
            </details>
          </section>

          {/* Graded Results FIRST — Immediately Visible Above the Fold */}
          <section className="space-y-4">
            {renderSummaryCard({
              id: 'web-report-card',
              subject: 'website',
              title: webResult.hostname,
              subtitle: [
                `${webResult.headerResult.parsedHeaderCount} headers inspected`,
                ...(webResult.statusChain.length > 0 ? [`Chain: ${webResult.statusChain.join(' → ')}`] : []),
              ].join(' · '),
              grade: webResult.grade,
              score: webResult.score,
              scoringVersion: webResult.scoringVersion,
              webOnlyScore: webResult.webOnlyScore,
              webOnlyGrade: webResult.webOnlyGrade,
              dnsScore: webResult.dnsScore,
              bySeverity: webResult.bySeverity,
              findings: webResult.findings,
              passedChecks: webResult.passedChecks,
              dns: webResult.dns,
              isSample: isWebSample,
            })}

            {renderFindingsList(webResult.findings, webResult.hostname)}

            <DetailedAuditCard
              targetUrl={webResult.targetUrl}
              hostname={webResult.hostname}
              grade={webResult.grade}
              score={webResult.score}
              findingCount={webResult.findings.length}
              subjectLabel="website"
            />

            {webResult.passedChecks.length > 0 && (
              <details className="print-expand bg-[#ECFDF5]/60 border border-[#A7F3D0] rounded-xl overflow-hidden text-xs">
                <summary className="px-4 py-2.5 font-semibold text-[#047857] cursor-pointer select-none flex items-center justify-between">
                  <span>Passed Checks ({webResult.passedChecks.length}) — everything already working</span>
                  <ChevronDown className="h-4 w-4 shrink-0" aria-hidden="true" />
                </summary>
                <ul className="px-4 pb-3 pt-1 space-y-1 text-slate-700 border-t border-[#A7F3D0]/60">
                  {webResult.passedChecks.map((check) => (
                    <li key={check} className="flex items-start gap-2">
                      <Check className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" aria-hidden="true" />
                      <span>{check}</span>
                    </li>
                  ))}
                </ul>
              </details>
            )}

            {/* Ready-to-Apply Server Hardening Snippets */}
            <details className="no-print bg-white border border-slate-200 rounded-xl overflow-hidden group">
              <summary className="px-4 py-3 bg-slate-50 hover:bg-slate-100/70 text-xs font-semibold text-slate-900 cursor-pointer select-none flex items-center justify-between">
                <span>Copy-Ready Server Fix Snippets (Nginx · Express · Vercel · .htaccess)</span>
                <span className="text-[11px] font-normal text-[#1D4ED8]">Expand</span>
              </summary>
              <div className="border-t border-slate-200">
                <div className="px-4 py-2.5 bg-slate-50/60 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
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
            </details>

            {/* Collapsible Raw Snapshot / Manual Paste Drawer */}
            <details className="no-print bg-white border border-slate-200 rounded-xl p-4">
              <summary className="text-xs font-medium text-slate-700 hover:text-[#1D4ED8] cursor-pointer select-none">
                Raw Snapshot Data (paste curl headers or import website-audit.json)
              </summary>
              <div className="pt-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-end gap-1.5">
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
                <textarea
                  id="web-snapshot-input"
                  aria-label="Paste curl headers or website-audit.json"
                  rows={10}
                  value={webSnapshot}
                  onChange={(e) => setWebSnapshot(e.target.value)}
                  placeholder="Paste output from curl -sSIL or comply-os-web-audit.mjs JSON..."
                  className="w-full p-3 text-[11px] font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>
            </details>
          </section>
        </div>
      ) : mode === 'org' ? (
        <div className="space-y-4">
          <section className="no-print bg-white border border-slate-200 rounded-xl p-4 sm:p-5 space-y-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
            <div className="space-y-1">
              <label htmlFor="org-urls-input" className="block text-xs font-semibold text-slate-800">
                Organisation Websites (one URL per line, up to 10 sites)
              </label>
              <p className="text-[11px] text-slate-500">
                Great for education groups, subsidiaries, or multi-brand teams. Each site gets headers, TLS expiry &amp; email DNS (SPF, DMARC, CAA) in one combined view.
              </p>
            </div>
            <textarea
              id="org-urls-input"
              rows={5}
              value={orgUrlsText}
              onChange={(e) => setOrgUrlsText(e.target.value)}
              placeholder={'https://example.com\nhttps://admissions.example.edu.in\nhttps://portal.example.edu.in'}
              className="w-full p-3 text-xs sm:text-sm font-mono leading-relaxed text-slate-900 bg-slate-50/70 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />

            {orgError && (
              <div role="alert" className="p-2.5 bg-[#FFF5F5] border border-[#FECACA] rounded-lg flex items-start gap-2 text-xs text-[#B91C1C]">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{orgError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-700 select-none">
                <input
                  type="checkbox"
                  checked={orgAuthorized}
                  onChange={(e) => setOrgAuthorized(e.target.checked)}
                  className="rounded border-slate-300 text-[#1D4ED8]"
                />
                <span className="text-[11px]">I own or am authorized to passively inspect all listed websites</span>
              </label>
              <div className="flex flex-wrap items-center gap-1.5">
                {orgEntries.length > 0 && (
                  <>
                    <button
                      type="button"
                      onClick={handlePrintReport}
                      className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                    >
                      <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                      PDF
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        triggerLocalDownload(
                          'comply-os-org-scan.csv',
                          exportPortfolioCsv(orgEntries),
                          'text/csv'
                        )
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      CSV
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        triggerLocalDownload(
                          'comply-os-org-scan.md',
                          exportPortfolioMarkdown(orgEntries),
                          'text/markdown'
                        )
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      .md
                    </button>
                  </>
                )}
                <button
                  type="button"
                  disabled={!orgAuthorized || orgScanning}
                  onClick={() => void handleRunOrgScan()}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg whitespace-nowrap disabled:opacity-50 cursor-pointer"
                >
                  {orgScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      {orgProgress ? `Scanning ${orgProgress.current}/${orgProgress.total}...` : 'Scanning...'}
                    </>
                  ) : (
                    'Scan All Sites'
                  )}
                </button>
              </div>
            </div>
            {orgProgress && (
              <p className="text-[11px] font-mono text-[#1D4ED8]">
                Currently checking {orgProgress.label} ({orgProgress.current} of {orgProgress.total})…
              </p>
            )}
          </section>

          {orgEntries.length > 0 ? (
            <section className="space-y-3">
              {(() => {
                const gs = buildPortfolioGroupSummary(orgEntries);
                const spfSub = [
                  ...(gs.spfMissingCount > 0 ? [`${gs.spfMissingCount} missing`] : []),
                  ...(gs.spfDuplicateCount > 0 ? [`${gs.spfDuplicateCount} duplicate`] : []),
                  ...(gs.spfWeakCount > 0 ? [`${gs.spfWeakCount} weak`] : []),
                ].join(' · ') || 'All valid';
                const dmarcSub = [
                  ...(gs.dmarcMissingCount > 0 ? [`${gs.dmarcMissingCount} missing`] : []),
                  ...(gs.dmarcMonitorCount > 0 ? [`${gs.dmarcMonitorCount} p=none`] : []),
                  ...(gs.dmarcDuplicateCount > 0 ? [`${gs.dmarcDuplicateCount} duplicate`] : []),
                ].join(' · ') || 'All enforced';
                return (
                  <>
                    {/* Trustee-Ready Executive Group Summary */}
                    <div className="print-card bg-[#EEF4FF]/70 border border-[#BFDBFE] rounded-xl p-4 sm:p-5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold uppercase tracking-wide text-[#1D4ED8]">
                          Group Summary
                        </span>
                        <span className="text-[10px] font-mono text-slate-500">
                          Scoring version: {WEB_SCORING_VERSION}
                        </span>
                      </div>
                      <p className="text-sm font-semibold text-slate-900 leading-snug">
                        {gs.headline}
                      </p>
                      {gs.takeaways.length > 0 && (
                        <ul className="space-y-1 text-xs text-slate-700 list-disc list-inside">
                          {gs.takeaways.map((item) => (
                            <li key={item} className="leading-relaxed">{item}</li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {/* Unambiguous Per-Metric KPI Strip */}
                    <div className="print-card grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                      <div className="bg-white border border-slate-200 rounded-xl p-3">
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Sites Scanned</div>
                        <div className="text-lg font-bold text-slate-900 tabular-nums mt-0.5">{gs.scannedSites} of {gs.totalSites}</div>
                        <div className="text-[10px] text-slate-500 mt-0.5">Distinct websites</div>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-xl p-3">
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Average Combined</div>
                        <div className="text-lg font-bold text-slate-900 tabular-nums mt-0.5">
                          {gs.scannedSites > 0 ? `${scoreToGrade(gs.avgScore)} (${gs.avgScore})` : '—'}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5 tabular-nums">
                          Headers &amp; TLS avg: {gs.scannedSites > 0 ? `${gs.avgWebOnlyScore}/100` : '—'}
                        </div>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-xl p-3">
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">SPF Issues</div>
                        <div className={`text-lg font-bold tabular-nums mt-0.5 ${gs.spfIssueCount > 0 ? 'text-[#DC2626]' : 'text-[#047857]'}`}>
                          {gs.spfIssueCount} of {gs.scannedSites} sites
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">{spfSub}</div>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-xl p-3">
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">DMARC Issues</div>
                        <div className={`text-lg font-bold tabular-nums mt-0.5 ${gs.dmarcIssueCount > 0 ? 'text-[#B45309]' : 'text-[#047857]'}`}>
                          {gs.dmarcIssueCount} of {gs.scannedSites} sites
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">{dmarcSub}</div>
                      </div>
                    </div>
                  </>
                );
              })()}

              <div className="print-flow bg-white border border-slate-200 rounded-xl overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-slate-50 border-b border-slate-200 text-[11px] text-slate-600">
                    <tr>
                      <th className="py-2.5 px-3 font-semibold">Website</th>
                      <th className="py-2.5 px-3 font-semibold">Combined</th>
                      <th className="py-2.5 px-3 font-semibold">Web / TLS</th>
                      <th className="py-2.5 px-3 font-semibold">MX</th>
                      <th className="py-2.5 px-3 font-semibold">SPF</th>
                      <th className="py-2.5 px-3 font-semibold">DMARC</th>
                      <th className="py-2.5 px-3 font-semibold">TLS Days</th>
                      <th className="no-print py-2.5 px-3 font-semibold text-right">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {orgEntries.map((entry) => {
                      const r = entry.result;
                      const spf = classifySpfStatus(r?.dns);
                      const dmarc = classifyDmarcStatus(r?.dns);
                      const spfColor =
                        spf.tone === 'ok' ? 'text-[#047857]' : spf.tone === 'warn' ? 'text-[#B45309]' : spf.tone === 'bad' ? 'text-[#DC2626]' : 'text-slate-400';
                      const dmarcColor =
                        dmarc.tone === 'ok' ? 'text-[#047857]' : dmarc.tone === 'warn' ? 'text-[#B45309]' : dmarc.tone === 'bad' ? 'text-[#DC2626]' : 'text-slate-400';
                      return (
                        <tr key={entry.url} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-900 whitespace-nowrap">{entry.hostname}</td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {r ? (
                              <span className={`px-2 py-0.5 rounded-md border font-semibold text-[11px] ${gradeBadgeClasses(r.grade)}`}>
                                {r.grade} · {r.score}
                              </span>
                            ) : (
                              <span className="text-[11px] text-[#DC2626]">Error</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap text-slate-700">
                            {r ? `${r.webOnlyGrade} · ${r.webOnlyScore}` : '—'}
                          </td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap text-slate-600">
                            {!r?.dns ? '—' : r.dns.mxCount === 0 ? 'None' : r.dns.mxCount}
                          </td>
                          <td className={`py-2.5 px-3 whitespace-nowrap font-medium ${spfColor}`}>{spf.label}</td>
                          <td className={`py-2.5 px-3 whitespace-nowrap font-medium ${dmarcColor}`}>{dmarc.label}</td>
                          <td className="py-2.5 px-3 tabular-nums whitespace-nowrap text-slate-700">{r?.tlsDaysRemaining ?? '—'}</td>
                          <td className="no-print py-2.5 px-3 text-right whitespace-nowrap">
                            {r && entry.rawJson && (
                              <button
                                type="button"
                                onClick={() => {
                                  patchState({ targetUrl: entry.url, webSnapshot: entry.rawJson! });
                                  setWebAuthorized(true);
                                  setMode('website');
                                }}
                                className="text-[11px] font-semibold text-[#1D4ED8] hover:text-[#1E40AF]"
                              >
                                Open Report →
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="text-[11px] text-slate-500">
                <strong className="font-medium text-slate-700">Scope ({WEB_SCORING_VERSION}):</strong> {FREE_WEBSITE_SCAN_SCOPE} {FREE_WEBSITE_SCAN_LIMITATIONS}
              </p>
            </section>
          ) : (
            <div className="p-6 bg-white border border-dashed border-slate-300 rounded-xl text-center text-xs text-slate-600">
              Paste your organisation&apos;s websites above, tick authorization, and click <strong>Scan All Sites</strong> to compare grades, TLS expiry, and SPF/DMARC side by side.
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {/* GitHub Repository Input & Actions */}
          <section className="no-print bg-white border border-slate-200 rounded-xl p-4 sm:p-5 space-y-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
              <div className="flex-1 min-w-0">
                <label htmlFor="gh-repo-slug" className="block text-xs font-medium text-slate-700 mb-1">
                  GitHub Repository (<code className="font-mono">owner/repo</code> or URL)
                </label>
                <input
                  id="gh-repo-slug"
                  type="text"
                  value={repoInput}
                  onChange={(e) => setRepoInput(e.target.value)}
                  placeholder="mnijhara/Compy-OS"
                  className="w-full px-3 py-2 text-sm font-mono text-slate-900 bg-slate-50/70 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
                {!repoCheck.valid && (
                  <p role="alert" className="mt-1 text-[11px] text-[#DC2626]">{repoCheck.error}</p>
                )}
              </div>

              <div className="no-print flex flex-wrap items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={handlePrintReport}
                  className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                >
                  <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                  PDF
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
                      className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      JSON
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
                      className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      .md
                    </button>
                  </>
                )}
              </div>
            </div>

            <details className="no-print pt-2 border-t border-slate-100">
              <summary className="text-[11px] font-medium text-slate-500 hover:text-[#1D4ED8] cursor-pointer select-none">
                Run local collector script (gh CLI or Node.js .mjs — token stays on your machine)
              </summary>
              <div className="pt-3 grid grid-cols-1 lg:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-1.5 font-medium text-slate-800">
                      <Terminal className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                      Quick gh CLI command
                    </span>
                    <button
                      type="button"
                      onClick={() => copyWithFeedback('gh-cmd', ghQuickCmd)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                    >
                      {copiedKey === 'gh-cmd' ? <><Check className="h-3 w-3 text-[#16A34A]" />Copied</> : <><Copy className="h-3 w-3" />Copy</>}
                    </button>
                  </div>
                  <pre className="p-2.5 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                    <code>{ghQuickCmd}</code>
                  </pre>
                </div>

                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="inline-flex items-center gap-1.5 font-medium text-slate-800">
                      <GitBranch className="h-3.5 w-3.5 text-[#0F766E]" aria-hidden="true" />
                      Full Repo + Workflows collector
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => copyWithFeedback('gh-script', ghScript)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                      >
                        {copiedKey === 'gh-script' ? <><Check className="h-3 w-3 text-[#16A34A]" />Copied</> : <><Copy className="h-3 w-3" />Copy</>}
                      </button>
                      <button
                        type="button"
                        onClick={() => triggerLocalDownload('comply-os-github-audit.mjs', ghScript, 'text/javascript')}
                        className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded whitespace-nowrap"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" />
                        .mjs
                      </button>
                    </div>
                  </div>
                  <pre className="p-2.5 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                    <code>{`GITHUB_TOKEN=ghp_... node comply-os-github-audit.mjs "${effectiveRepo}" > github-audit.json`}</code>
                  </pre>
                </div>
              </div>
            </details>
          </section>

          {/* Auto-detected workspace workflows notice */}
          {workspaceWorkflows.workflowFiles.length > 0 && (
            <section className="no-print p-3.5 bg-[#EFF6FF]/70 border border-[#BFDBFE] rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="text-slate-700">
                <strong className="font-semibold text-[#1E40AF]">
                  Found {workspaceWorkflows.workflowFiles.length} workflow(s)
                </strong>{' '}
                in {activeReport.projectName} ({workspaceWorkflows.findings.length} finding(s)).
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
                Inspect YAML →
              </button>
            </section>
          )}

          {/* Results FIRST on mobile/desktop */}
          <section className="space-y-4">
            {!ghResult ? (
              <div className="p-6 bg-white border border-dashed border-slate-300 rounded-xl text-center text-xs text-slate-600">
                Import JSON from <code className="font-mono text-slate-800">comply-os-github-audit.mjs</code> or paste a <code className="font-mono text-slate-800">.github/workflows/*.yml</code> file below.
              </div>
            ) : (
              <>
                {renderSummaryCard({
                  subject: 'repository',
                  title: ghResult.repo,
                  subtitle: `${ghResult.visibility} · ${ghResult.defaultBranch} · ${ghResult.workflowsScanned} workflow(s) inspected`,
                  grade: ghResult.grade,
                  score: ghResult.score,
                  bySeverity: ghResult.bySeverity,
                  findings: ghResult.findings,
                  passedChecks: ghResult.passedChecks,
                })}

                {renderFindingsList(ghResult.findings, ghResult.repo)}

                <DetailedAuditCard
                  targetUrl={`https://github.com/${ghResult.repo}`}
                  hostname={ghResult.repo}
                  grade={ghResult.grade}
                  score={ghResult.score}
                  findingCount={ghResult.findings.length}
                  subjectLabel="repository & CI"
                />

                {ghResult.passedChecks.length > 0 && (
                  <details className="print-expand bg-[#ECFDF5]/60 border border-[#A7F3D0] rounded-xl overflow-hidden text-xs">
                    <summary className="px-4 py-2.5 font-semibold text-[#047857] cursor-pointer select-none flex items-center justify-between">
                      <span>Passed Checks ({ghResult.passedChecks.length}) — already enforced</span>
                      <ChevronDown className="h-4 w-4 shrink-0" aria-hidden="true" />
                    </summary>
                    <ul className="px-4 pb-3 pt-1 space-y-1 text-slate-700 border-t border-[#A7F3D0]/60">
                      {ghResult.passedChecks.map((check) => (
                        <li key={check} className="flex items-start gap-2">
                          <Check className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" aria-hidden="true" />
                          <span>{check}</span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
              </>
            )}

            {/* Collapsible JSON & Workflow YAML Input Drawers */}
            <details className="no-print bg-white border border-slate-200 rounded-xl p-4">
              <summary className="text-xs font-medium text-slate-700 hover:text-[#1D4ED8] cursor-pointer select-none">
                Paste / Import GitHub Audit JSON or .github/workflows/*.yml
              </summary>
              <div className="pt-3 grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="gh-json-input" className="text-xs font-semibold text-slate-900">
                      GitHub Audit JSON Snapshot
                    </label>
                    <div className="flex flex-wrap items-center gap-1.5">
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
                        Sample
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
                    rows={8}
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

                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="gh-workflow-input" className="text-xs font-semibold text-slate-900">
                      Workflow YAML (.github/workflows/*.yml)
                    </label>
                    <button
                      type="button"
                      onClick={() => setWorkflowInput(SAMPLE_WORKFLOW_YAML)}
                      className="px-2 py-1 text-[11px] font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] rounded"
                    >
                      Load Sample YAML
                    </button>
                  </div>
                  <textarea
                    id="gh-workflow-input"
                    rows={8}
                    value={workflowInput}
                    onChange={(e) => setWorkflowInput(e.target.value)}
                    placeholder="Paste GitHub Actions YAML to check pull_request_target, script injection, permissions, and action pinning..."
                    className="w-full p-3 text-[11px] font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                  />
                </div>
              </div>
            </details>
          </section>
        </div>
      )}

      {/* Compact 3-Pillar Scorecard & Dossier — Hidden in Org Scan mode so two organisations never share one screen */}
      {mode !== 'org' && (
      <section className="no-print bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-4 py-3 bg-slate-50/70 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-slate-800">3-Pillar InfoSec Scorecard</span>
            <span className="text-[10px] font-medium text-slate-500">· real scans only (samples hidden)</span>
          </div>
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
                    isWebSample,
                    isGhSample,
                  })
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              {copiedKey === 'dossier' ? (
                <>
                  <Check className="h-3 w-3 text-[#16A34A]" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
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
                    isWebSample,
                    isGhSample,
                  }),
                  'text/markdown'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              Export InfoSec Dossier
            </button>
          </div>
        </div>

        <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-2.5">
          <button
            type="button"
            onClick={onOpenCodeAudit}
            className="text-left p-2.5 rounded-lg border border-slate-200 hover:border-[#93C5FD] bg-slate-50/60 hover:bg-[#EFF6FF]/40 transition-colors flex items-center gap-2.5 min-w-0"
          >
            <div className={`w-10 h-10 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${isCodeSample ? 'text-slate-500 bg-slate-100 border-slate-200' : gradeBadgeClasses(codeGrade)}`}>
              <span className="text-xs font-bold leading-none">{isCodeSample ? '—' : codeGrade}</span>
              <span className="text-[9px] font-mono tabular-nums">{isCodeSample ? 'demo' : codeScore}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900 flex items-center gap-1">
                Source Code <ArrowRight className="h-3 w-3 text-[#1D4ED8]" aria-hidden="true" />
              </div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {isCodeSample ? 'Not scanned yet · open to scan folder' : `${activeReport.summary.activeFindings} open · ${activeReport.projectName}`}
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setMode('website')}
            className={`text-left p-2.5 rounded-lg border transition-colors flex items-center gap-2.5 min-w-0 ${
              mode === 'website'
                ? 'border-[#1D4ED8]/50 bg-[#EFF6FF]/50'
                : 'border-slate-200 hover:border-[#93C5FD] bg-slate-50/60'
            }`}
          >
            <div className={`w-10 h-10 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${isWebSample ? 'text-slate-500 bg-slate-100 border-slate-200' : gradeBadgeClasses(webResult.grade)}`}>
              <span className="text-xs font-bold leading-none">{isWebSample ? '—' : webResult.grade}</span>
              <span className="text-[9px] font-mono tabular-nums">{isWebSample ? 'demo' : webResult.score}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900">Live Website</div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {isWebSample ? 'Not scanned yet · enter URL above' : `${webResult.findings.length} finding(s) · ${webResult.hostname}`}
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setMode('github')}
            className={`text-left p-2.5 rounded-lg border transition-colors flex items-center gap-2.5 min-w-0 ${
              mode === 'github'
                ? 'border-[#1D4ED8]/50 bg-[#EFF6FF]/50'
                : 'border-slate-200 hover:border-[#93C5FD] bg-slate-50/60'
            }`}
          >
            <div className={`w-10 h-10 rounded-lg border shrink-0 flex flex-col items-center justify-center font-display ${ghResult && !isGhSample ? gradeBadgeClasses(ghResult.grade) : 'text-slate-500 bg-slate-100 border-slate-200'}`}>
              <span className="text-xs font-bold leading-none">{ghResult && !isGhSample ? ghResult.grade : '—'}</span>
              <span className="text-[9px] font-mono tabular-nums">{ghResult && !isGhSample ? ghResult.score : 'demo'}</span>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-slate-900">GitHub &amp; CI</div>
              <div className="text-[11px] text-slate-600 truncate tabular-nums">
                {ghResult && !isGhSample ? `${ghResult.findings.length} finding(s) · ${ghResult.repo}` : 'Not scanned yet · import JSON/YAML'}
              </div>
            </div>
          </button>
        </div>

        <div className="px-4 py-2.5 bg-[#F8FAFF] border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
          <div className="flex items-center gap-2 min-w-0">
            <Lock className="h-3 w-3 text-[#0F766E] shrink-0" aria-hidden="true" />
            <span>
              <code className="font-mono text-slate-700">connect-src &apos;self&apos;</code> · Source code &amp; GitHub tokens stay in your browser; website scans send only the public URL to <code className="font-mono text-slate-700">/api/website-audit.php</code> (zero responses stored).
            </span>
          </div>
          <a
            href="https://github.com/mnijhara/Compy-OS"
            target="_blank"
            rel="noopener noreferrer"
            className="font-medium text-[#1D4ED8] hover:underline whitespace-nowrap shrink-0"
          >
            Inspect source on GitHub →
          </a>
        </div>
      </section>
      )}
    </div>
  );
}
