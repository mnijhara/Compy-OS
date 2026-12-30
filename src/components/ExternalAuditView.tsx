import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  ChevronRight,
  Copy,
  Download,
  Loader2,
  Printer,
  RefreshCw,
  Mail,
  MessageCircle,
  Upload,
  X,
} from 'lucide-react';
import { redactSecrets } from '../engine/export';
import { buildJiraTicketText } from '../engine/enterprise';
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
  buildPortfolioGroupSummary,
  classifyDmarcStatus,
  classifySpfStatus,
  exportGitHubAuditJson,
  exportGitHubAuditMarkdown,
  exportPortfolioCsv,
  exportPortfolioMarkdown,
  exportWebsiteAuditJson,
  exportWebsiteAuditMarkdown,
  generateGitHubAuditScript,
  generateGitHubQuickCommand,
  generateWebsiteAuditScript,
  generateWebsiteCurlCommand,
  normalizeGitHubRepoSlug,
  projectGradeAfterTopFixes,
  runLiveWebsiteAudit,
  scoreToGrade,
  validateAuditUrl,
  type ExternalFinding,
  type GitHubAuditResult,
  type PortfolioSiteEntry,
  type SecurityGrade,
  type WebsiteAuditResult,
} from '../engine/liveAudit';
import type { AuditReport, FindingSeverity } from '../engine/types';
import { buildShareLink } from '../engine/shareLink';
import { buildExecutiveBriefingHtml } from '../engine/executiveBriefing';
import { buildVendorFixLink, saveFixAssignment } from '../engine/vendorLink';
import type { ExternalAuditState } from '../utils/storage';
import { triggerLocalDownload } from '../utils/localFileReader';
import { DetailedAuditCard } from './DetailedAuditCard';

export type ExternalAuditMode = 'website' | 'org' | 'github';
type SnippetPlatform = 'nginx' | 'express' | 'vercel' | 'htaccess';
type CheckFilter = 'all' | 'fix' | 'pass';

interface ExternalAuditViewProps {
  activeReport: AuditReport;
  externalState: ExternalAuditState;
  onChangeExternalState: (next: ExternalAuditState) => void;
  onSyncHeadersToSelfCheck: (headers: string) => void;
  onOpenCodeAudit: () => void;
  onGoHome: () => void;
  mode: ExternalAuditMode;
  onChangeMode: (next: ExternalAuditMode) => void;
  autoRunUrl?: string | null;
  onConsumeAutoRun?: () => void;
}

const PORTFOLIO_STORAGE_KEY = 'comply_os_portfolio_audit_v1';

interface StoredPortfolio {
  orgName: string;
  urlsText: string;
  entries: PortfolioSiteEntry[];
  lastScannedAt?: string;
}

function loadPortfolioState(): StoredPortfolio {
  try {
    const raw = localStorage.getItem(PORTFOLIO_STORAGE_KEY);
    if (!raw) return { orgName: 'Organisation website group', urlsText: '', entries: [] };
    const parsed = JSON.parse(raw) as Partial<StoredPortfolio>;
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
      orgName: typeof parsed.orgName === 'string' && parsed.orgName.trim() ? parsed.orgName : 'Organisation website group',
      urlsText: typeof parsed.urlsText === 'string' ? parsed.urlsText : '',
      entries,
      lastScannedAt: typeof parsed.lastScannedAt === 'string' ? parsed.lastScannedAt : undefined,
    };
  } catch {
    return { orgName: 'Organisation website group', urlsText: '', entries: [] };
  }
}

function gradeTileClass(grade: SecurityGrade): string {
  if (grade === 'A+' || grade === 'A') return 'bg-[#f0fdf4] text-[#15803d]';
  if (grade === 'B') return 'bg-[#eff4ff] text-[#1d4ed8]';
  if (grade === 'C') return 'bg-[#fffbeb] text-[#b45309]';
  return 'bg-[#fef2f2] text-[#b91c1c]';
}

function scoreTextClass(score: number): string {
  if (score >= 85) return 'text-[#15803d]';
  if (score >= 70) return 'text-[#1d4ed8]';
  if (score >= 55) return 'text-[#b45309]';
  return 'text-[#b91c1c]';
}

function severityPillClass(severity: FindingSeverity | 'pass'): string {
  if (severity === 'pass') return 'bg-[#f0fdf4] text-[#15803d]';
  if (severity === 'critical' || severity === 'high') return 'bg-[#fef2f2] text-[#b91c1c]';
  if (severity === 'medium') return 'bg-[#fffbeb] text-[#b45309]';
  return 'bg-[#f1f5f9] text-[#475569]';
}

function severityLabel(severity: FindingSeverity | 'pass'): string {
  if (severity === 'pass') return 'Passed';
  if (severity === 'critical') return 'Critical';
  if (severity === 'high') return 'High';
  if (severity === 'medium') return 'Medium';
  return 'Low';
}

function findingAreaLabel(f: ExternalFinding): string {
  if (f.source === 'dns') return f.code?.startsWith('DNS-CAA') ? 'DNS' : 'Email';
  if (f.source === 'tls' || f.source === 'redirects') return 'TLS';
  if (f.source === 'discovery') return 'Discovery';
  if (f.source === 'workflow' || f.source === 'github') return 'CI / Repo';
  return 'Headers';
}

function statusPillClass(tone: 'ok' | 'warn' | 'bad' | 'muted'): string {
  if (tone === 'ok') return 'bg-[#f0fdf4] text-[#15803d]';
  if (tone === 'warn') return 'bg-[#fffbeb] text-[#b45309]';
  if (tone === 'bad') return 'bg-[#fef2f2] text-[#b91c1c]';
  return 'bg-[#f1f5f9] text-[#64748b]';
}

function friendlySpfLabel(result: WebsiteAuditResult | undefined): { label: string; tone: 'ok' | 'warn' | 'bad' | 'muted' } {
  const s = classifySpfStatus(result?.dns);
  if (s.state === 'duplicate') return { label: 'Two records', tone: 'warn' };
  if (s.state === 'missing' && result?.dns?.mxCount === 0) return { label: 'No mail', tone: 'warn' };
  if (s.label.startsWith('Too many lookups')) return { label: '>10 lookups', tone: 'bad' };
  return { label: s.label, tone: s.tone };
}

function friendlyDmarcLabel(result: WebsiteAuditResult | undefined): { label: string; tone: 'ok' | 'warn' | 'bad' | 'muted' } {
  const s = classifyDmarcStatus(result?.dns);
  if (s.state === 'duplicate') return { label: 'Two records', tone: 'bad' };
  return { label: s.label, tone: s.tone };
}

const FIX_COUNT_WORDS = ['Zero', 'One', 'Two', 'Three'];

/**
 * Real grade projection from the scoring deductions (see
 * projectGradeAfterTopFixes). Only shown when fixing the top findings
 * actually changes the grade — never a guessed "take it to a B".
 */
function gradeProjectionSuffix(result: WebsiteAuditResult): string {
  const { fixes, projectedGrade } = projectGradeAfterTopFixes(result.findings, result.score);
  if (fixes === 0 || projectedGrade === result.grade) return '';
  const article = projectedGrade.startsWith('A') ? 'an' : 'a';
  return fixes === 1
    ? ` One fix takes it to ${article} ${projectedGrade}.`
    : ` ${FIX_COUNT_WORDS[fixes]} fixes take it to ${article} ${projectedGrade}.`;
}

function buildResultHeadline(result: WebsiteAuditResult): string {
  const spf = classifySpfStatus(result.dns);
  const dmarc = classifyDmarcStatus(result.dns);
  const noMail = result.dns?.mxCount === 0;
  if (result.findings.some((f) => f.id === 'web-tls-invalid-cert' || f.id === 'web-tls-expired')) {
    return 'Visitors may see a browser security warning because of a TLS certificate issue. Fix this first.';
  }
  if (spf.state === 'duplicate') {
    return `Two SPF records cancel each other out (PermError). Merge them into one and fix DMARC.${gradeProjectionSuffix(result)}`;
  }
  if (noMail && (spf.state === 'missing' || dmarc.state === 'missing')) {
    return `This domain sends no mail. Publish records that explicitly say so to stop spoofing.${gradeProjectionSuffix(result)}`;
  }
  if (dmarc.state === 'missing' && spf.state === 'missing') {
    const suffix = gradeProjectionSuffix(result);
    return suffix
      ? `Anyone can send email pretending to be this domain.${suffix}`
      : `Anyone can send email pretending to be this domain. ${Math.min(3, result.findings.length)} quick fixes raise the grade significantly.`;
  }
  if (dmarc.state === 'missing') {
    return spf.state === 'ok'
      ? `SPF is in place. Add a DMARC record to stop email impersonation.${gradeProjectionSuffix(result)}`
      : `No DMARC policy is published yet, so mail servers cannot block forged mail.${gradeProjectionSuffix(result)}`;
  }
  if (result.bySeverity.critical > 0) {
    return `${result.bySeverity.critical} critical issue(s) need immediate attention on this site.${gradeProjectionSuffix(result)}`;
  }
  if (result.bySeverity.high > 0) {
    return `${result.bySeverity.high} high-priority fix(es) will quickly strengthen this site.${gradeProjectionSuffix(result)}`;
  }
  if (result.findings.length === 0) {
    return 'No passive header, TLS, or email DNS issues were detected in this scan.';
  }
  if (result.score >= 85) {
    return `Strong baseline — only ${result.findings.length} small improvement(s) remain.${gradeProjectionSuffix(result)}`;
  }
  return `Good baseline — ${result.findings.length} medium or low tweak(s) will push this site higher.${gradeProjectionSuffix(result)}`;
}

function formatScanTime(iso?: string): string {
  if (!iso) return 'not scanned yet';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return 'recently';
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return 'scanned just now';
  if (diffSec < 3600) return `scanned ${Math.floor(diffSec / 60)} min ago`;
  return `scanned ${new Date(ms).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}`;
}

export function ExternalAuditView({
  activeReport,
  externalState,
  onChangeExternalState,
  onSyncHeadersToSelfCheck,
  onOpenCodeAudit,
  onGoHome,
  mode,
  onChangeMode,
  autoRunUrl,
  onConsumeAutoRun,
}: ExternalAuditViewProps) {
  const { targetUrl, webSnapshot, repoInput, ghJsonInput, workflowInput } = externalState;

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  // Send-to-vendor assign panel
  const [assignFinding, setAssignFinding] = useState<ExternalFinding | null>(null);
  const [vendorName, setVendorName] = useState('');
  const [vendorEmail, setVendorEmail] = useState('');
  const [vendorDueDate, setVendorDueDate] = useState('');
  const [assignFeedback, setAssignFeedback] = useState<string | null>(null);
  const [assignError, setAssignError] = useState<string | null>(null);
  const [syncedNotice, setSyncedNotice] = useState(false);

  // Website scan states
  const [webAuthorized, setWebAuthorized] = useState(false);
  const [webScanning, setWebScanning] = useState(false);
  const [webScanError, setWebScanError] = useState<string | null>(null);
  const [showRescanBar, setShowRescanBar] = useState(false);
  const [showDownloadMenu, setShowDownloadMenu] = useState(false);
  const [showMonitoring, setShowMonitoring] = useState(false);
  const [fromOrgSite, setFromOrgSite] = useState<{ url: string; rawJson: string; checkedAt: string } | null>(null);
  const [checkFilter, setCheckFilter] = useState<CheckFilter>('all');
  const [openTopIds, setOpenTopIds] = useState<Record<string, boolean>>({});
  const [openAllIds, setOpenAllIds] = useState<Record<string, boolean>>({});
  const [expandAllPassed, setExpandAllPassed] = useState(false);
  const [snippetTab, setSnippetTab] = useState<SnippetPlatform>('nginx');
  const dlMenuRef = useRef<HTMLDivElement>(null);
  const webFileInputRef = useRef<HTMLInputElement>(null);

  // Organisation scan states
  const initialPortfolio = useMemo(() => loadPortfolioState(), []);
  const [orgName, setOrgName] = useState(initialPortfolio.orgName);
  const [orgUrlsText, setOrgUrlsText] = useState(initialPortfolio.urlsText);
  const [orgEntries, setOrgEntries] = useState<PortfolioSiteEntry[]>(initialPortfolio.entries);
  const [orgLastScannedAt, setOrgLastScannedAt] = useState<string | undefined>(initialPortfolio.lastScannedAt);
  const [orgEditing, setOrgEditing] = useState(initialPortfolio.entries.length === 0);
  const [orgAuthorized, setOrgAuthorized] = useState(false);
  const [orgScanning, setOrgScanning] = useState(false);
  const [orgProgress, setOrgProgress] = useState<{ current: number; total: number; label: string } | null>(null);
  const [orgError, setOrgError] = useState<string | null>(null);
  const [showOrgDownloadMenu, setShowOrgDownloadMenu] = useState(false);
  const orgDlRef = useRef<HTMLDivElement>(null);

  // GitHub scan states
  const [ghParseError, setGhParseError] = useState<string | null>(null);
  const ghFileInputRef = useRef<HTMLInputElement>(null);

  const stateRef = useRef(externalState);
  stateRef.current = externalState;

  const patchState = useCallback(
    (patch: Partial<ExternalAuditState>) =>
      onChangeExternalState({ ...stateRef.current, ...patch }),
    [onChangeExternalState]
  );

  // Close download menus on outside click
  useEffect(() => {
    function onDocClick(e: MouseEvent) {
      if (dlMenuRef.current && !dlMenuRef.current.contains(e.target as Node)) setShowDownloadMenu(false);
      if (orgDlRef.current && !orgDlRef.current.contains(e.target as Node)) setShowOrgDownloadMenu(false);
    }
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  // Persist org name edits
  useEffect(() => {
    try {
      localStorage.setItem(
        PORTFOLIO_STORAGE_KEY,
        JSON.stringify({ orgName, urlsText: orgUrlsText, entries: orgEntries, lastScannedAt: orgLastScannedAt })
      );
    } catch {
      // Ignore quota errors
    }
  }, [orgName, orgUrlsText, orgEntries, orgLastScannedAt]);

  // Expand print details before printing
  useEffect(() => {
    const onBefore = () => {
      document.querySelectorAll<HTMLDetailsElement>('details.print-expand').forEach((el) => {
        if (!el.open) {
          el.open = true;
          el.dataset.printOpened = '1';
        }
      });
    };
    const onAfter = () => {
      document.querySelectorAll<HTMLDetailsElement>('details.print-expand[data-print-opened="1"]').forEach((el) => {
        el.open = false;
        delete el.dataset.printOpened;
      });
    };
    window.addEventListener('beforeprint', onBefore);
    window.addEventListener('afterprint', onAfter);
    return () => {
      window.removeEventListener('beforeprint', onBefore);
      window.removeEventListener('afterprint', onAfter);
    };
  }, []);

  const handleRunLiveWebAudit = useCallback(
    async (overrideUrl?: string, bypassAuth = false) => {
      if (!bypassAuth && !webAuthorized) {
        setWebScanError('Tick the box to confirm you own this website or are authorised to check it.');
        setShowRescanBar(true);
        return;
      }
      const candidate = (overrideUrl ?? stateRef.current.targetUrl).trim();
      const check = validateAuditUrl(candidate);
      if (!check.valid) {
        setWebScanError(check.error);
        setShowRescanBar(true);
        return;
      }
      setWebScanning(true);
      setWebScanError(null);
      setShowMonitoring(false);
      if (!overrideUrl) setFromOrgSite(null);
      onChangeMode('website');

      const res = await runLiveWebsiteAudit(check.url);
      setWebScanning(false);
      if (!res.ok) {
        setWebScanError(res.error);
        setShowRescanBar(true);
        return;
      }
      patchState({
        targetUrl: res.snapshot.targetUrl,
        webSnapshot: res.rawJson,
      });
      setShowRescanBar(false);
      // Open the first finding by default for the new result
      const graded = auditWebsiteSnapshot({ targetUrl: res.snapshot.targetUrl, rawHeaders: res.rawJson });
      if (graded.findings[0]) {
        setOpenTopIds({ [graded.findings[0].id]: true });
      } else {
        setOpenTopIds({});
      }
      setOpenAllIds({});
      setExpandAllPassed(false);
      setCheckFilter('all');
    },
    [onChangeMode, patchState, webAuthorized]
  );

  useEffect(() => {
    if (!autoRunUrl) return;
    onConsumeAutoRun?.();
    setWebAuthorized(true);
    setFromOrgSite(null);
    void handleRunLiveWebAudit(autoRunUrl, true);
  }, [autoRunUrl, onConsumeAutoRun, handleRunLiveWebAudit]);

  const handleRunOrgScan = useCallback(async () => {
    if (!orgAuthorized) {
      setOrgError('Tick the box to confirm you own these websites or are authorised to check them.');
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
      setOrgError(
        invalid.length > 0
          ? `No valid URLs found (invalid: ${invalid.slice(0, 3).join(', ')}).`
          : 'Enter at least one public website URL (one per line).'
      );
      return;
    }

    const batch = uniqueUrls.slice(0, 3);
    setOrgError(
      uniqueUrls.length > 3
        ? `Free Organisation scan covers 3 sites — Growth/Business cover more with monitoring. Scanning the first 3 of ${uniqueUrls.length} entered.`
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
        const graded = auditWebsiteSnapshot({ targetUrl: res.snapshot.targetUrl, rawHeaders: res.rawJson });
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

    setOrgLastScannedAt(new Date().toISOString());
    setOrgScanning(false);
    setOrgProgress(null);
    setOrgEditing(false);
  }, [orgAuthorized, orgUrlsText]);

  const effectiveTargetUrl = fromOrgSite?.url ?? targetUrl;
  const effectiveRawSnapshot = fromOrgSite?.rawJson ?? webSnapshot;
  const urlCheck = useMemo(() => validateAuditUrl(effectiveTargetUrl), [effectiveTargetUrl]);
  const effectiveUrl = urlCheck.valid ? urlCheck.url : 'https://yourcompany.com';
  const isWebSample = !fromOrgSite && (!webSnapshot.trim() || webSnapshot.trim() === SAMPLE_WEBSITE_SNAPSHOT.trim());

  const webResult = useMemo(
    () => auditWebsiteSnapshot({ targetUrl: effectiveUrl, rawHeaders: effectiveRawSnapshot }),
    [effectiveUrl, effectiveRawSnapshot]
  );

  // Ensure the very first top finding is open by default on initial render
  useEffect(() => {
    if (webResult.findings.length > 0 && Object.keys(openTopIds).length === 0) {
      setOpenTopIds({ [webResult.findings[0].id]: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [webResult.hostname]);

  const topFindings = webResult.findings.slice(0, 3);
  const allChecksCount = webResult.findings.length + webResult.passedChecks.length;
  const visiblePassed = expandAllPassed ? webResult.passedChecks : webResult.passedChecks.slice(0, 4);
  const hiddenPassedCount = Math.max(0, webResult.passedChecks.length - 4);

  const curlCmd = useMemo(() => generateWebsiteCurlCommand(effectiveUrl), [effectiveUrl]);
  const webScript = useMemo(() => generateWebsiteAuditScript(effectiveUrl), [effectiveUrl]);

  // Org computations sorted worst-first
  const sortedOrgEntries = useMemo(() => {
    return [...orgEntries].sort((a, b) => {
      if (a.status === 'error' && b.status !== 'error') return -1;
      if (b.status === 'error' && a.status !== 'error') return 1;
      return (a.result?.score ?? -1) - (b.result?.score ?? -1);
    });
  }, [orgEntries]);

  const groupSummary = useMemo(() => buildPortfolioGroupSummary(orgEntries), [orgEntries]);
  const soonestOrgTls = useMemo(() => {
    let min: number | null = null;
    for (const e of orgEntries) {
      const d = e.result?.tlsDaysRemaining;
      if (typeof d === 'number' && Number.isFinite(d)) {
        if (min === null || d < min) min = d;
      }
    }
    return min;
  }, [orgEntries]);

  // GitHub mode computations
  const repoCheck = useMemo(() => normalizeGitHubRepoSlug(repoInput), [repoInput]);
  const effectiveRepo = repoCheck.valid ? repoCheck.slug : 'owner/repo';
  const ghQuickCmd = useMemo(() => generateGitHubQuickCommand(effectiveRepo), [effectiveRepo]);
  const ghScript = useMemo(() => generateGitHubAuditScript(effectiveRepo), [effectiveRepo]);
  const workspaceWorkflows = useMemo(() => auditWorkspaceWorkflows(activeReport.files), [activeReport.files]);
  const ghResult = useMemo<GitHubAuditResult | null>(() => {
    const trimmed = ghJsonInput.trim();
    const extraWfs = workflowInput.trim() ? [{ path: '.github/workflows/pasted.yml', content: workflowInput }] : [];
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
      setGhParseError(null);
      return auditGitHubRepoJson(trimmed, extraWfs);
    } catch {
      setGhParseError('Could not parse GitHub JSON — paste valid output from the collector script or gh api.');
      return null;
    }
  }, [effectiveRepo, ghJsonInput, workflowInput]);

  function copyWithFeedback(key: string, text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  }

  function handleOpenOrgSite(entry: PortfolioSiteEntry) {
    if (entry.status !== 'ok' || !entry.rawJson) return;
    setFromOrgSite({ url: entry.url, rawJson: entry.rawJson, checkedAt: entry.checkedAt });
    setWebAuthorized(true);
    setShowRescanBar(false);
    setShowMonitoring(false);
    setCheckFilter('all');
    setExpandAllPassed(false);
    const graded = auditWebsiteSnapshot({ targetUrl: entry.url, rawHeaders: entry.rawJson });
    setOpenTopIds(graded.findings[0] ? { [graded.findings[0].id]: true } : {});
    setOpenAllIds({});
    onChangeMode('website');
  }


  function defaultDueDateValue(): string {
    const d = new Date(Date.now() + 7 * 86400000);
    return d.toISOString().slice(0, 10);
  }

  function openAssignPanel(f: ExternalFinding) {
    setAssignFinding(f);
    setVendorName('');
    setVendorEmail('');
    setVendorDueDate(defaultDueDateValue());
    setAssignFeedback(null);
    setAssignError(null);
  }

  function closeAssignPanel() {
    setAssignFinding(null);
    setAssignFeedback(null);
    setAssignError(null);
  }

  // Escape closes the assign panel
  useEffect(() => {
    if (!assignFinding) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeAssignPanel();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [assignFinding]);

  function buildAssignment(f: ExternalFinding) {
    return {
      domain: webResult.hostname,
      findingId: f.id,
      title: f.title,
      severity: f.severity,
      fixRecord: f.fixCommand,
      remediation: f.remediation,
      vendorName: vendorName.trim() || undefined,
      dueDate: vendorDueDate
        ? new Date(`${vendorDueDate}T23:59:59`).toISOString()
        : new Date(Date.now() + 7 * 86400000).toISOString(),
    };
  }

  function vendorMessage(f: ExternalFinding, link: string): string {
    const hello = vendorName.trim() ? `Hello ${vendorName.trim()},` : 'Hello,';
    const due = vendorDueDate
      ? ` Please complete it by ${new Date(`${vendorDueDate}T00:00:00`).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' })}.`
      : '';
    return `${hello} one security fix for ${webResult.hostname}: ${f.title}.${due} Exact record and steps (no login needed): ${link} Please mark it done there — we will rescan to confirm.`;
  }

  /** Build link, save as assigned, return {link, message} or null on validation error. */
  function prepareVendorShare(f: ExternalFinding): { link: string; message: string } | null {
    const email = vendorEmail.trim();
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setAssignError('That vendor email does not look valid. Fix it or leave it blank.');
      return null;
    }
    setAssignError(null);
    const assignment = buildAssignment(f);
    const link = buildVendorFixLink(window.location.origin + window.location.pathname, assignment);
    const now = new Date().toISOString();
    saveFixAssignment({
      id: `${webResult.hostname}-${f.id}`,
      assignment,
      status: 'assigned',
      createdAt: now,
      updatedAt: now,
    });
    return { link, message: vendorMessage(f, link) };
  }

  const assignPanel = assignFinding ? (
    <div
      className="no-print fixed inset-0 z-50 grid place-items-end bg-slate-950/55 backdrop-blur-sm sm:place-items-center sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label={`Send fix to vendor: ${assignFinding.title}`}
      onClick={(e) => { if (e.target === e.currentTarget) closeAssignPanel(); }}
    >
      <div className="max-h-[92dvh] w-full overflow-y-auto rounded-t-3xl bg-white p-5 shadow-2xl sm:max-w-[520px] sm:rounded-3xl sm:p-6">
        <div className="flex items-start gap-3">
          <div className="min-w-0 flex-1">
            <h2 className="text-[18px] font-bold tracking-tight text-[#0f172a]">Send to vendor</h2>
            <p className="mt-0.5 text-[13.5px] leading-snug text-[#64748b]">
              {assignFinding.title} · {webResult.hostname}. Your vendor gets one no-login link with the
              exact fix. It expires in 14 days and closes only when a rescan confirms it.
            </p>
          </div>
          <button
            type="button"
            onClick={closeAssignPanel}
            aria-label="Close send to vendor panel"
            className="inline-flex min-h-[48px] min-w-[48px] shrink-0 cursor-pointer items-center justify-center rounded-full border border-[#e5e7eb] text-[#334155] hover:bg-[#f8fafc] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4 space-y-3">
          <div>
            <label htmlFor="vendor-name" className="mb-1 block text-[13px] font-semibold text-[#0f172a]">
              Vendor name <span className="font-normal text-[#64748b]">(who owns this fix?)</span>
            </label>
            <input
              id="vendor-name"
              type="text"
              autoComplete="organization"
              value={vendorName}
              onChange={(e) => setVendorName(e.target.value)}
              placeholder="e.g. Sharma Web Solutions"
              className="min-h-[52px] w-full rounded-xl border border-[#e5e7eb] bg-white px-3.5 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8] focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/15"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="vendor-email" className="mb-1 block text-[13px] font-semibold text-[#0f172a]">
                Vendor email <span className="font-normal text-[#64748b]">(optional)</span>
              </label>
              <input
                id="vendor-email"
                type="email"
                autoComplete="email"
                inputMode="email"
                value={vendorEmail}
                onChange={(e) => setVendorEmail(e.target.value)}
                placeholder="vendor@example.in"
                className="min-h-[52px] w-full rounded-xl border border-[#e5e7eb] bg-white px-3.5 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8] focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/15"
              />
            </div>
            <div>
              <label htmlFor="vendor-due" className="mb-1 block text-[13px] font-semibold text-[#0f172a]">
                Due date
              </label>
              <input
                id="vendor-due"
                type="date"
                value={vendorDueDate}
                min={new Date().toISOString().slice(0, 10)}
                onChange={(e) => setVendorDueDate(e.target.value)}
                className="min-h-[52px] w-full rounded-xl border border-[#e5e7eb] bg-white px-3.5 text-[16px] text-[#0f172a] outline-none focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/15"
              />
            </div>
          </div>

          <div>
            <p className="mb-1 text-[13px] font-semibold text-[#0f172a]">Message preview</p>
            <p className="max-h-32 overflow-y-auto whitespace-pre-wrap break-words rounded-xl border border-[#eef2f7] bg-[#f8fafc] px-3.5 py-3 text-[13.5px] leading-relaxed text-[#334155]">
              {vendorMessage(assignFinding, '[vendor link]')}
            </p>
          </div>

          {assignError && (
            <p role="alert" className="rounded-lg bg-[#fef2f2] px-3 py-2 text-[13.5px] font-medium text-[#b91c1c]">{assignError}</p>
          )}
          {assignFeedback && (
            <p role="status" className="rounded-lg bg-[#f0fdf4] px-3 py-2 text-[13.5px] font-medium text-[#15803d]">{assignFeedback}</p>
          )}

          <div className="grid gap-2 sm:grid-cols-3">
            <button
              type="button"
              onClick={() => {
                const prepared = prepareVendorShare(assignFinding);
                if (!prepared) return;
                navigator.clipboard?.writeText(prepared.link).catch(() => {});
                setAssignFeedback('Vendor link copied — saved to your dashboard as assigned.');
              }}
              className="inline-flex min-h-[52px] cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-4 text-[14.5px] font-semibold text-white shadow-[0_10px_24px_rgba(29,78,216,0.28)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35"
            >
              <Copy className="h-4 w-4" aria-hidden="true" /> Copy vendor link
            </button>
            <button
              type="button"
              onClick={() => {
                const prepared = prepareVendorShare(assignFinding);
                if (!prepared) return;
                window.open(`https://wa.me/?text=${encodeURIComponent(prepared.message)}`, '_blank', 'noopener,noreferrer');
                setAssignFeedback('WhatsApp opened — saved to your dashboard as assigned.');
              }}
              className="inline-flex min-h-[52px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-[#bbf7d0] bg-[#f0fdf4] px-4 text-[14.5px] font-semibold text-[#15803d] transition hover:bg-[#dcfce7] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#15803d]/25"
            >
              <MessageCircle className="h-4 w-4" aria-hidden="true" /> Share on WhatsApp
            </button>
            <button
              type="button"
              onClick={() => {
                const prepared = prepareVendorShare(assignFinding);
                if (!prepared) return;
                const subject = `Security fix for ${webResult.hostname}: ${assignFinding.title}`;
                window.location.href = `mailto:${encodeURIComponent(vendorEmail.trim())}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(prepared.message)}`;
                setAssignFeedback('Email opened — saved to your dashboard as assigned.');
              }}
              className="inline-flex min-h-[52px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-[#e5e7eb] bg-white px-4 text-[14.5px] font-semibold text-[#0f172a] transition hover:bg-[#f8fafc] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
            >
              <Mail className="h-4 w-4" aria-hidden="true" /> Send by email
            </button>
          </div>
          <p className="text-center text-[12.5px] text-[#64748b]">
            Nothing is stored on our server — the fix travels inside the link. Track it in Dashboard.
          </p>
        </div>
      </div>
    </div>
  ) : null;

  function renderFindingRow(
    f: ExternalFinding,
    openMap: Record<string, boolean>,
    setOpenMap: React.Dispatch<React.SetStateAction<Record<string, boolean>>>,
    prefix: string
  ) {
    const key = `${prefix}-${f.id}`;
    const isOpen = Boolean(openMap[f.id]);
    const fw = mapRuleCodeToFrameworks(f.code);
    const copyId = `fix-${key}`;
    return (
      <div key={key} className="border-t border-[#e5e7eb] first:border-t-0">
        <button
          type="button"
          onClick={() => setOpenMap((prev) => ({ ...prev, [f.id]: !prev[f.id] }))}
          aria-expanded={isOpen}
          className="w-full min-h-[52px] flex items-center gap-3 px-4 sm:px-[18px] py-3 text-left hover:bg-[#fafbfc] transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1d4ed8]/40"
        >
          <span
            className={`text-[12px] font-semibold px-2 py-0.5 rounded-full shrink-0 w-[68px] text-center ${severityPillClass(
              f.severity
            )}`}
          >
            {severityLabel(f.severity)}
          </span>
          <span className="flex-1 min-w-0">
            <span className="block font-medium text-[15px] text-[#0f172a] leading-snug">{f.title}</span>
            <span className="block sm:hidden text-[12px] text-[#64748b] mt-0.5">{findingAreaLabel(f)}</span>
          </span>
          <span className="hidden sm:inline text-[13px] text-[#64748b] w-[86px] text-right shrink-0">
            {findingAreaLabel(f)}
          </span>
          <ChevronRight
            className={`h-4 w-4 text-[#64748b] shrink-0 transition-transform duration-150 ${
              isOpen ? 'rotate-90' : ''
            }`}
            aria-hidden="true"
          />
        </button>

        {isOpen && (
          <div className="px-[18px] sm:pl-[98px] pb-4 text-[14px] text-[#334155] space-y-2.5">
            <p className="leading-relaxed">
              {f.impact} {f.remediation}
            </p>
            {f.fixCommand && (
              <div className="relative group">
                <pre className="bg-[#0f172a] text-[#e2e8f0] rounded-lg px-3.5 py-3 pr-16 font-mono text-[12.5px] leading-relaxed overflow-x-auto">
                  {f.fixCommand}
                </pre>
                <button
                  type="button"
                  onClick={() => copyWithFeedback(copyId, f.fixCommand ?? '')}
                  className="absolute top-2 right-2 min-h-[36px] px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 text-white text-[11px] font-medium inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKey === copyId ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedKey === copyId ? 'Copied' : 'Copy'}
                </button>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-[#64748b] pt-0.5">
              {f.code && <span className="font-mono">{f.code}</span>}
              <span>Observed: {redactSecrets(f.observed).slice(0, 90)}</span>
              <span>· DPDP: {fw.dpdpRule6}</span>
              <button
                type="button"
                onClick={() =>
                  copyWithFeedback(
                    `jira-${key}`,
                    buildJiraTicketText(f, prefix === 'gh' ? (ghResult?.repo ?? effectiveRepo) : webResult.targetUrl)
                  )
                }
                className="text-[#1d4ed8] hover:underline cursor-pointer min-h-[36px] inline-flex items-center"
              >
                {copiedKey === `jira-${key}` ? 'Jira copied' : 'Copy Jira'}
              </button>
              {prefix !== 'gh' && (
                <button
                  type="button"
                  onClick={() => openAssignPanel(f)}
                  className="text-[#1d4ed8] hover:underline cursor-pointer min-h-[48px] inline-flex items-center font-semibold focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1d4ed8]/40 rounded-md px-1"
                  title="Assign this fix to your vendor with a no-login link. Expires in 14 days."
                >
                  Send to vendor
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  // ==================== WEBSITE SCAN VIEW (MOCKUP "RESULT") ====================
  if (mode === 'website') {
    const emailScore = webResult.dnsScore;
    const emailGrade = emailScore !== null ? scoreToGrade(emailScore) : null;
    const tlsDays = webResult.tlsDaysRemaining;
    const dnsSourceLabel = webResult.dns?.dnsSource;

    return (
      <div className="space-y-0">
        {assignPanel}
        {/* Print-only header */}
        <div className="print-only mb-5 pb-3 border-b border-[#e5e7eb]">
          <div className="text-[18px] font-bold text-[#0f172a]">Comply OS — Website Security Report</div>
          <div className="text-[13px] text-[#64748b]">
            {webResult.targetUrl} · Combined {webResult.grade} ({webResult.score}/100) · Scoring {webResult.scoringVersion}
          </div>
        </div>

        {/* Breadcrumb */}
        <div className="no-print text-[13px] text-[#64748b] mb-3.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            {fromOrgSite ? (
              <button
                type="button"
                onClick={() => onChangeMode('org')}
                className="text-[#1d4ed8] hover:underline cursor-pointer min-h-[36px] inline-flex items-center"
              >
                Organisation scan
              </button>
            ) : (
              <button
                type="button"
                onClick={onGoHome}
                className="text-[#1d4ed8] hover:underline cursor-pointer min-h-[36px] inline-flex items-center"
              >
                Home
              </button>
            )}
            <span className="mx-2">/</span>
            <span>{isWebSample ? 'Scan a website' : webResult.hostname}</span>
          </div>
          {webScanning && (
            <span className="inline-flex items-center gap-1.5 text-[#1d4ed8] font-medium">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Scanning {urlCheck.valid ? urlCheck.hostname : 'website'}...
            </span>
          )}
        </div>

        {/* Scan / Rescan bar (shown when no real scan yet OR toggled via Rescan) */}
        {(isWebSample || showRescanBar) && !webScanning && (
          <div className="no-print bg-white border border-[#e5e7eb] rounded-xl p-4 sm:p-5 mb-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleRunLiveWebAudit();
              }}
              className="space-y-3"
            >
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  inputMode="url"
                  value={targetUrl}
                  onChange={(e) => {
                    patchState({ targetUrl: e.target.value });
                    if (webScanError) setWebScanError(null);
                  }}
                  placeholder="Enter your website"
                  aria-label="Website URL"
                  className="flex-1 min-w-0 min-h-[48px] px-3 py-2 text-[16px] text-[#0f172a] bg-white border border-[#e5e7eb] rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d4ed8]/15 focus:border-[#1d4ed8]"
                />
                <button
                  type="submit"
                  className="min-h-[48px] px-5 py-2 rounded-lg bg-[#1d4ed8] hover:bg-[#1e40af] text-white text-[15px] font-semibold whitespace-nowrap cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35"
                >
                  Scan website
                </button>
                {showRescanBar && !isWebSample && (
                  <button
                    type="button"
                    onClick={() => setShowRescanBar(false)}
                    className="min-h-[48px] px-4 py-2 rounded-lg border border-[#e5e7eb] text-[14px] font-medium text-[#64748b] hover:text-[#0f172a] cursor-pointer"
                  >
                    Cancel
                  </button>
                )}
              </div>
              <label className="inline-flex items-center gap-2 text-[13px] text-[#64748b] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={webAuthorized}
                  onChange={(e) => {
                    setWebAuthorized(e.target.checked);
                    if (e.target.checked && webScanError?.startsWith('Tick')) setWebScanError(null);
                  }}
                  className="h-5 w-5 rounded border-slate-300 accent-[#1d4ed8] cursor-pointer"
                />
                I own this website or am authorised to check it
              </label>
              {webScanError && (
                <p role="alert" className="text-[13px] font-medium text-[#b91c1c] flex items-center gap-1.5">
                  <AlertCircle className="h-4 w-4 shrink-0" />
                  {webScanError}
                </p>
              )}
              {isWebSample && (
                <p className="text-[12.5px] text-[#64748b]">
                  Showing an illustrative sample report below until you scan your own website.
                </p>
              )}
            </form>
          </div>
        )}

        {/* Scan error banner when bar is hidden */}
        {!showRescanBar && !isWebSample && webScanError && (
          <div role="alert" className="no-print mb-4 rounded-xl border border-[#fecaca] bg-[#fef2f2] px-4 py-3 text-[13.5px] text-[#b91c1c] flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{webScanError}</span>
          </div>
        )}

        {/* Loading skeleton */}
        {webScanning ? (
          <div className="bg-white border border-[#e5e7eb] rounded-xl p-8 text-center space-y-2">
            <Loader2 className="h-6 w-6 animate-spin text-[#1d4ed8] mx-auto" />
            <div className="text-[15px] font-semibold text-[#0f172a]">
              Checking headers, TLS certificate, and email DNS…
            </div>
            <p className="text-[13px] text-[#64748b]">
              Read-only scan usually takes 2–5 seconds.
            </p>
          </div>
        ) : (
          <div className="flex flex-col">
            {/* Hero Grade Card (.head) */}
            <section className="order-1 print-card bg-white border border-[#e5e7eb] rounded-2xl p-4 sm:p-[22px] flex flex-wrap sm:flex-nowrap items-center gap-3.5 sm:gap-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
              <div
                className={`w-[72px] h-[72px] sm:w-[84px] sm:h-[84px] rounded-[18px] grid place-items-center text-[34px] sm:text-[38px] font-bold shrink-0 ring-1 ring-inset ring-[#0f172a]/5 ${gradeTileClass(
                  webResult.grade
                )}`}
                aria-label={`Overall grade ${webResult.grade}`}
              >
                {webResult.grade}
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-[20px] sm:text-[22px] font-bold tracking-[-0.015em] text-[#0f172a] truncate">
                    {isWebSample ? 'Sample site (demo)' : webResult.hostname}
                  </h2>
                  {isWebSample && (
                    <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-[#f1f5f9] text-[#475569]">
                      Demo
                    </span>
                  )}
                </div>
                <p className="text-[15px] sm:text-[16px] text-[#334155] mt-1 leading-snug">
                  {buildResultHeadline(webResult)}
                </p>
                {webResult.subdomains && webResult.subdomains.length > 0 && (
                  <p className="text-[12.5px] text-[#64748b] mt-1.5 leading-snug">
                    {webResult.subdomains.length} subdomains found via certificate transparency:{' '}
                    {webResult.subdomains.slice(0, 6).join(', ')}{webResult.subdomains.length > 6 ? '…' : ''}
                  </p>
                )}
              </div>
              <div className="no-print flex items-center gap-2 shrink-0 w-full sm:w-auto">
                <button
                  type="button"
                  onClick={() => {
                    if (!isWebSample && webAuthorized) {
                      void handleRunLiveWebAudit(webResult.targetUrl);
                    } else {
                      setShowRescanBar(true);
                    }
                  }}
                  className="min-h-[48px] flex-1 sm:flex-none justify-center px-3.5 py-2 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[14px] font-semibold text-[#0f172a] inline-flex items-center gap-1.5 cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
                >
                  <RefreshCw className="h-3.5 w-3.5 text-[#64748b]" />
                  Rescan
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const link = buildShareLink(window.location.origin + window.location.pathname, {
                      domain: webResult.hostname, grade: webResult.grade, score: webResult.score,
                      date: new Date().toISOString(),
                      topFindings: webResult.findings.slice(0, 5).map((f) => ({ title: f.title, severity: f.severity })),
                    });
                    copyWithFeedback('share-link', link);
                  }}
                  className="min-h-[48px] flex-1 sm:flex-none justify-center px-3.5 py-2 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[14px] font-semibold text-[#0f172a] inline-flex items-center gap-1.5 cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
                  title="Copy a redacted, expiring share link (30 days, no server storage)"
                >
                  {copiedKey === 'share-link' ? 'Link copied' : 'Copy share link'}
                </button>
                <div className="relative flex-1 sm:flex-none" ref={dlMenuRef}>
                  <button
                    type="button"
                    onClick={() => setShowDownloadMenu((v) => !v)}
                    className="min-h-[48px] flex-1 sm:flex-none justify-center px-3.5 py-2 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[14px] font-semibold text-[#0f172a] inline-flex items-center gap-1.5 cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
                  >
                    <Download className="h-3.5 w-3.5 text-[#64748b]" />
                    Download report
                  </button>
                  {showDownloadMenu && (
                    <div className="absolute right-0 top-[calc(100%+6px)] w-48 bg-white border border-[#e5e7eb] rounded-xl shadow-[0_10px_28px_rgba(15,23,42,0.08)] p-1 z-30">
                      <button
                        type="button"
                        onClick={() => {
                          setShowDownloadMenu(false);
                          window.print();
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Printer className="h-3.5 w-3.5 text-[#64748b]" />
                        Print / Save PDF
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowDownloadMenu(false);
                          triggerLocalDownload(
                            `comply-os-${webResult.hostname}.md`,
                            exportWebsiteAuditMarkdown(webResult),
                            'text/markdown'
                          );
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5 text-[#64748b]" />
                        Markdown (.md)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowDownloadMenu(false);
                          triggerLocalDownload(
                            `comply-os-${webResult.hostname}.json`,
                            exportWebsiteAuditJson(webResult),
                            'application/json'
                          );
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5 text-[#64748b]" />
                        Machine JSON (.json)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowDownloadMenu(false);
                          triggerLocalDownload(
                            `comply-os-${webResult.hostname}-executive-briefing.html`,
                            buildExecutiveBriefingHtml({
                              domain: webResult.hostname, grade: webResult.grade, score: webResult.score,
                              scannedAt: new Date().toISOString(),
                              findings: webResult.findings.map((f) => ({ title: f.title, severity: f.severity, fix: f.remediation })),
                              certDaysRemaining: typeof tlsDays === 'number' ? tlsDays : null,
                            }),
                            'text/html'
                          );
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5 text-[#64748b]" />
                        Executive briefing (print to PDF)
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </section>

            {/* 4 KPI Tiles (.tiles) */}
            <section className="order-3 md:order-2 grid grid-cols-2 md:grid-cols-4 gap-2.5 sm:gap-3 mt-3" aria-label="Scan scores">
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Overall</div>
                <div className="text-[22px] font-bold tracking-[-0.01em] text-[#0f172a] tabular-nums">
                  {webResult.score}{' '}
                  <small className="text-[13px] font-medium text-[#64748b]">/ 100</small>
                </div>
              </div>
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Browser &amp; connection safety <span className="text-[#94a3b8]">· Headers &amp; TLS</span></div>
                <div className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${scoreTextClass(webResult.webOnlyScore)}`}>
                  {webResult.webOnlyScore}{' '}
                  <small className="text-[13px] font-medium text-[#64748b]">{webResult.webOnlyGrade}</small>
                </div>
              </div>
              {emailScore !== null && emailGrade && (
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Email spoofing protection <span className="text-[#94a3b8]">· SPF · DMARC · DKIM</span></div>
                {emailScore !== null && emailGrade ? (
                  <div className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${scoreTextClass(emailScore)}`}>
                    {emailScore}{' '}
                    <small className="text-[13px] font-medium text-[#64748b]">{emailGrade}</small>
                  </div>
                ) : null}
              </div>
              )}
              {typeof tlsDays === 'number' && Number.isFinite(tlsDays) && (
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Certificate expires in</div>
                {typeof tlsDays === 'number' && Number.isFinite(tlsDays) ? (
                  <div
                    className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${
                      tlsDays < 14 ? 'text-[#b91c1c]' : tlsDays < 30 ? 'text-[#b45309]' : 'text-[#15803d]'
                    }`}
                  >
                    {tlsDays}{' '}
                    <small className="text-[13px] font-medium text-[#64748b]">days</small>
                  </div>
                ) : null}
              </div>
              )}
            </section>

            {/* FIX THESE FIRST */}
            {topFindings.length > 0 && (
              <section className="order-2 md:order-3">
                <h3 className="text-[13px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mt-5 md:mt-8 mb-2.5">
                  Fix these first
                </h3>
                <div className="bg-white border border-[#e5e7eb] rounded-xl overflow-hidden">
                  {topFindings.map((f) => renderFindingRow(f, openTopIds, setOpenTopIds, 'top'))}
                </div>
              </section>
            )}

            {/* ALL CHECKS */}
            <section className="order-4">
              <h3 className="text-[13px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mt-8 mb-2.5">
                All checks
              </h3>
              <div className="no-print flex flex-wrap gap-1.5 mb-2.5">
                <button
                  type="button"
                  onClick={() => setCheckFilter('all')}
                  className={`min-h-[48px] px-4 py-2 rounded-full text-[14px] font-semibold border transition-colors cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 ${
                    checkFilter === 'all'
                      ? 'bg-[#0f172a] border-[#0f172a] text-white'
                      : 'bg-white border-[#e5e7eb] text-[#64748b] hover:text-[#0f172a]'
                  }`}
                >
                  All {allChecksCount}
                </button>
                <button
                  type="button"
                  onClick={() => setCheckFilter('fix')}
                  className={`min-h-[48px] px-4 py-2 rounded-full text-[14px] font-semibold border transition-colors cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 ${
                    checkFilter === 'fix'
                      ? 'bg-[#0f172a] border-[#0f172a] text-white'
                      : 'bg-white border-[#e5e7eb] text-[#64748b] hover:text-[#0f172a]'
                  }`}
                >
                  Needs fixing {webResult.findings.length}
                </button>
                <button
                  type="button"
                  onClick={() => setCheckFilter('pass')}
                  className={`min-h-[48px] px-4 py-2 rounded-full text-[14px] font-semibold border transition-colors cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 ${
                    checkFilter === 'pass'
                      ? 'bg-[#0f172a] border-[#0f172a] text-white'
                      : 'bg-white border-[#e5e7eb] text-[#64748b] hover:text-[#0f172a]'
                  }`}
                >
                  Passed {webResult.passedChecks.length}
                </button>
              </div>

              <div className="bg-white border border-[#e5e7eb] rounded-xl overflow-hidden">
                {(checkFilter === 'all' || checkFilter === 'fix') &&
                  webResult.findings.map((f) => renderFindingRow(f, openAllIds, setOpenAllIds, 'all'))}

                {(checkFilter === 'all' || checkFilter === 'pass') &&
                  visiblePassed.map((check, i) => (
                    <div
                      key={`pass-${i}`}
                      className="border-t border-[#e5e7eb] first:border-t-0 px-4 sm:px-[18px] py-3.5 min-h-[52px] flex items-center gap-3"
                    >
                      <span className="text-[12px] font-semibold px-2 py-0.5 rounded-full shrink-0 w-[68px] text-center bg-[#f0fdf4] text-[#15803d]">
                        Passed
                      </span>
                      <span className="flex-1 min-w-0 font-medium text-[15px] text-[#0f172a]">
                        {check}
                      </span>
                      <span className="hidden sm:inline text-[13px] text-[#64748b] w-[86px] text-right shrink-0">
                        {/SPF|DMARC|DKIM|CAA/i.test(check)
                          ? 'Email'
                          : /TLS|HTTP|certificate/i.test(check)
                            ? 'TLS'
                            : 'Headers'}
                      </span>
                    </div>
                  ))}

                {(checkFilter === 'all' || checkFilter === 'pass') && hiddenPassedCount > 0 && !expandAllPassed && (
                  <button
                    type="button"
                    onClick={() => setExpandAllPassed(true)}
                    className="no-print w-full min-h-[52px] border-t border-[#e5e7eb] px-4 sm:px-[18px] py-3.5 flex items-center justify-between text-left hover:bg-[#fafbfc] cursor-pointer"
                  >
                    <span className="text-[14px] text-[#64748b] sm:pl-[80px]">
                      {hiddenPassedCount} more passed check{hiddenPassedCount === 1 ? '' : 's'}
                    </span>
                    <ChevronRight className="h-4 w-4 text-[#64748b]" />
                  </button>
                )}

                {checkFilter === 'fix' && webResult.findings.length === 0 && (
                  <div className="px-[18px] py-6 text-[14px] text-[#15803d] text-center">
                    No issues found in this scan.
                  </div>
                )}
                {checkFilter === 'pass' && webResult.passedChecks.length === 0 && (
                  <div className="px-[18px] py-6 text-[14px] text-[#64748b] text-center">
                    No passed checks recorded yet.
                  </div>
                )}
              </div>
            </section>

            {/* Upsell banner (.upsell) */}
            <section className="order-4 no-print mt-5 bg-[#eff4ff] border border-[#dbe5ff] rounded-xl px-[18px] py-4 flex flex-wrap sm:flex-nowrap items-center gap-4">
              <div className="flex-1 min-w-0 text-[15px]">
                <strong className="text-[#0f172a]">Keep it this way.</strong>{' '}
                <span className="text-[#64748b]">
                  {typeof tlsDays === 'number' && Number.isFinite(tlsDays) ? `Your certificate expires in ${tlsDays} days. ` : ''}Get alerted before it expires, or if email DNS or a security header changes.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setShowMonitoring((v) => !v)}
                className="min-h-[48px] w-full sm:w-auto px-5 py-2 rounded-lg bg-[#1d4ed8] hover:bg-[#1e40af] text-white text-[15px] font-semibold whitespace-nowrap cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35"
              >
                {showMonitoring ? 'Hide options' : 'Start monitoring'}
              </button>
            </section>

            {showMonitoring && (
              <div className="order-4 mt-4">
                <DetailedAuditCard
                  targetUrl={webResult.targetUrl}
                  hostname={webResult.hostname}
                  grade={webResult.grade}
                  score={webResult.score}
                  findingCount={webResult.findings.length}
                />
              </div>
            )}

            {/* Collapsible Scope disclosure */}
            <details className="order-4 mt-5 text-[13px] text-[#64748b]">
              <summary className="cursor-pointer hover:text-[#0f172a] font-semibold text-[14px] text-[#334155] min-h-[48px] flex items-center">
                What this scan covers — and what it could not check
              </summary>
              <div className="mt-2 space-y-1 leading-relaxed">
                <p>{FREE_WEBSITE_SCAN_SCOPE}</p>
                <p>{FREE_WEBSITE_SCAN_LIMITATIONS}</p>
                <p className="font-mono text-[12px]">
                  Scoring version: {webResult.scoringVersion}
                  {dnsSourceLabel ? ` · DNS: ${dnsSourceLabel}` : ''}
                </p>
              </div>
            </details>

            {/* Quiet power-user drawer: server snippets, manual headers, collector script */}
            <details className="order-4 no-print mt-4 text-[13px] text-[#64748b]">
              <summary className="cursor-pointer hover:text-[#0f172a] font-medium min-h-[48px] flex items-center">
                Server fix snippets, manual header paste &amp; offline collector
              </summary>
              <div className="mt-3 bg-white border border-[#e5e7eb] rounded-xl p-4 sm:p-5 space-y-4">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[#0f172a]">Ready-to-paste security headers</span>
                    <div className="flex gap-1">
                      {(['nginx', 'htaccess', 'express', 'vercel'] as SnippetPlatform[]).map((p) => (
                        <button
                          key={p}
                          type="button"
                          onClick={() => setSnippetTab(p)}
                          className={`px-2.5 py-1 rounded-md text-[12px] font-medium cursor-pointer ${
                            snippetTab === p ? 'bg-[#eff4ff] text-[#1d4ed8]' : 'text-[#64748b] hover:bg-[#f1f5f9]'
                          }`}
                        >
                          {p === 'htaccess' ? '.htaccess' : p}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="relative">
                    <pre className="bg-[#0f172a] text-[#e2e8f0] rounded-lg px-3.5 py-3 pr-16 font-mono text-[12px] overflow-x-auto">
                      {webResult.hardeningSnippets[snippetTab]}
                    </pre>
                    <button
                      type="button"
                      onClick={() => copyWithFeedback('snippet', webResult.hardeningSnippets[snippetTab])}
                      className="absolute top-2 right-2 px-2 py-1 rounded-md bg-white/10 hover:bg-white/20 text-white text-[11px] cursor-pointer"
                    >
                      {copiedKey === 'snippet' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                </div>

                <div className="pt-3 border-t border-[#e5e7eb] flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => copyWithFeedback('curl', curlCmd)}
                    className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[12.5px] font-medium text-[#0f172a] cursor-pointer"
                  >
                    {copiedKey === 'curl' ? 'Copied curl command' : 'Copy curl command'}
                  </button>
                  <button
                    type="button"
                    onClick={() => triggerLocalDownload('comply-os-web-audit.mjs', webScript, 'text/javascript')}
                    className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[12.5px] font-medium text-[#0f172a] cursor-pointer"
                  >
                    Download local collector (.mjs)
                  </button>
                  <button
                    type="button"
                    onClick={() => webFileInputRef.current?.click()}
                    className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[12.5px] font-medium text-[#0f172a] inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Import JSON / headers
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (webResult.finalHeaders.trim()) {
                        onSyncHeadersToSelfCheck(webResult.finalHeaders);
                        setSyncedNotice(true);
                        setTimeout(() => setSyncedNotice(false), 2000);
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[12.5px] font-medium text-[#0f172a] cursor-pointer"
                  >
                    {syncedNotice ? 'Sent to Ethical Testing' : 'Send headers to checklist'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeMode('github')}
                    className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[12.5px] font-medium text-[#1d4ed8] cursor-pointer"
                  >
                    Audit GitHub / CI →
                  </button>
                  <input
                    ref={webFileInputRef}
                    type="file"
                    accept=".json,.txt,.headers"
                    className="hidden"
                    onChange={async (e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const txt = await file.text();
                      setFromOrgSite(null);
                      patchState({ webSnapshot: txt });
                      e.target.value = '';
                    }}
                  />
                </div>
              </div>
            </details>
          </div>
        )}
      </div>
    );
  }

  // ==================== ORGANISATION SCAN VIEW (MOCKUP "ORG") ====================
  if (mode === 'org') {
    const hasResults = orgEntries.length > 0;
    const calloutToneClass =
      groupSummary.dmarcIssueCount === groupSummary.scannedSites && groupSummary.scannedSites > 0
        ? 'border-l-[#b91c1c]'
        : groupSummary.dmarcIssueCount > 0 || groupSummary.spfIssueCount > 0
          ? 'border-l-[#b45309]'
          : 'border-l-[#15803d]';

    return (
      <div className="space-y-0">
        {assignPanel}
        {/* Print-only header */}
        <div className="print-only mb-5 pb-3 border-b border-[#e5e7eb]">
          <div className="text-[18px] font-bold text-[#0f172a]">{orgName}</div>
          <div className="text-[13px] text-[#64748b]">
            Comply OS Organisation Scan · {groupSummary.scannedSites} website(s) · Scoring {WEB_SCORING_VERSION}
          </div>
        </div>

        {/* Org Header (.orghead) */}
        <div className="flex flex-wrap items-end gap-3 mb-4">
          <div className="flex-1 min-w-[200px]">
            <input
              type="text"
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              aria-label="Organisation group name"
              className="w-full text-[22px] font-bold tracking-[-0.015em] text-[#0f172a] bg-transparent border-0 outline-none focus:bg-white focus:ring-2 focus:ring-[#1d4ed8]/20 rounded-md px-1 -ml-1"
            />
            <div className="text-[14px] text-[#64748b]">
              {hasResults
                ? `${orgEntries.length} website${orgEntries.length === 1 ? '' : 's'} · ${formatScanTime(orgLastScannedAt)}`
                : 'Free Organisation scan covers 3 sites — Growth/Business cover more with monitoring.'}
            </div>
          </div>

          <div className="no-print flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setOrgEditing((v) => !v)}
              className="px-2.5 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[13px] font-medium text-[#0f172a] cursor-pointer"
            >
              {orgEditing && hasResults ? 'Hide editor' : 'Edit sites'}
            </button>
            {hasResults && (
              <>
                <button
                  type="button"
                  disabled={orgScanning}
                  onClick={() => void handleRunOrgScan()}
                  className="px-2.5 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[13px] font-medium text-[#0f172a] disabled:opacity-50 cursor-pointer"
                >
                  {orgScanning ? 'Scanning...' : 'Rescan all'}
                </button>
                <div className="relative" ref={orgDlRef}>
                  <button
                    type="button"
                    onClick={() => setShowOrgDownloadMenu((v) => !v)}
                    className="min-h-[48px] flex-1 sm:flex-none justify-center px-3.5 py-2 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[14px] font-semibold text-[#0f172a] inline-flex items-center gap-1.5 cursor-pointer focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25"
                  >
                    <Download className="h-3.5 w-3.5 text-[#64748b]" />
                    Download report
                  </button>
                  {showOrgDownloadMenu && (
                    <div className="absolute right-0 top-[calc(100%+6px)] w-44 bg-white border border-[#e5e7eb] rounded-xl shadow-[0_10px_28px_rgba(15,23,42,0.08)] p-1 z-30">
                      <button
                        type="button"
                        onClick={() => {
                          setShowOrgDownloadMenu(false);
                          window.print();
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Printer className="h-3.5 w-3.5 text-[#64748b]" />
                        Print / Save PDF
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowOrgDownloadMenu(false);
                          triggerLocalDownload(
                            'comply-os-org-report.md',
                            exportPortfolioMarkdown(sortedOrgEntries),
                            'text/markdown'
                          );
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5 text-[#64748b]" />
                        Markdown (.md)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowOrgDownloadMenu(false);
                          triggerLocalDownload(
                            'comply-os-org-report.csv',
                            exportPortfolioCsv(sortedOrgEntries),
                            'text/csv'
                          );
                        }}
                        className="w-full min-h-[48px] flex items-center gap-2 px-3 py-2 text-[14px] text-[#0f172a] hover:bg-[#f8fafc] rounded-lg cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5 text-[#64748b]" />
                        Spreadsheet (.csv)
                      </button>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>

        {/* Edit sites card */}
        {(orgEditing || !hasResults) && (
          <div className="no-print bg-white border border-[#e5e7eb] rounded-xl p-5 mb-4 space-y-3">
            <label className="block text-[13px] font-semibold text-[#0f172a]" htmlFor="org-urls">
              Enter up to 3 website URLs on the free scan (one per line)
            </label>
            <textarea
              id="org-urls"
              rows={4}
              value={orgUrlsText}
              onChange={(e) => {
                setOrgUrlsText(e.target.value);
                if (orgError) setOrgError(null);
              }}
              placeholder={'example.edu.in\nlaw.example.edu.in\nmba.example.edu.in'}
              className="w-full px-3 py-2.5 text-[14px] font-mono text-[#0f172a] bg-[#f8fafc] border border-[#e5e7eb] rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d4ed8]/15 focus:border-[#1d4ed8]"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-[13px] text-[#64748b] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={orgAuthorized}
                  onChange={(e) => {
                    setOrgAuthorized(e.target.checked);
                    if (e.target.checked && orgError?.startsWith('Tick')) setOrgError(null);
                  }}
                  className="h-4 w-4 rounded border-slate-300 accent-[#1d4ed8] cursor-pointer"
                />
                I own these websites or am authorised to check them
              </label>
              <button
                type="button"
                disabled={orgScanning}
                onClick={() => void handleRunOrgScan()}
                className="px-4 py-2 rounded-lg bg-[#1d4ed8] hover:bg-[#1e40af] text-white text-[14px] font-semibold disabled:opacity-50 inline-flex items-center gap-2 cursor-pointer"
              >
                {orgScanning && <Loader2 className="h-4 w-4 animate-spin" />}
                {orgScanning
                  ? `Scanning ${orgProgress?.current ?? 1}/${orgProgress?.total ?? 1}…`
                  : 'Scan websites'}
              </button>
            </div>
            {orgProgress && (
              <div className="text-[12.5px] text-[#1d4ed8]">
                Scanning <strong>{orgProgress.label}</strong> ({orgProgress.current} of {orgProgress.total})…
              </div>
            )}
            {orgError && (
              <p role="alert" className="text-[13px] font-medium text-[#b91c1c]">
                {orgError}
              </p>
            )}
          </div>
        )}

        {/* Group Summary Callout & Table */}
        {hasResults && (
          <>
            <div
              className={`print-card bg-white border border-[#e5e7eb] border-l-4 ${calloutToneClass} rounded-[10px] px-[18px] py-4`}
            >
              <b className="block text-[15px] text-[#0f172a] mb-0.5">{groupSummary.headline}</b>
              <span className="text-[14px] text-[#64748b]">
                {groupSummary.takeaways.slice(0, 2).join(' ')}
                {soonestOrgTls !== null && soonestOrgTls < 30
                  ? ` Next certificate expires in ${soonestOrgTls} day(s).`
                  : ''}
              </span>
            </div>

            {/* 4 KPI Tiles */}
            <section className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-3">
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Group grade</div>
                <div className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${scoreTextClass(groupSummary.avgScore)}`}>
                  {scoreToGrade(groupSummary.avgScore)}{' '}
                  <small className="text-[13px] font-medium text-[#64748b]">
                    {groupSummary.avgScore} / 100
                  </small>
                </div>
              </div>
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">DMARC issues</div>
                <div
                  className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${
                    groupSummary.dmarcIssueCount > 0 ? 'text-[#b91c1c]' : 'text-[#15803d]'
                  }`}
                >
                  {groupSummary.dmarcIssueCount}{' '}
                  <small className="text-[13px] font-medium text-[#64748b]">
                    of {groupSummary.scannedSites}
                  </small>
                </div>
              </div>
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">SPF missing or invalid</div>
                <div
                  className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${
                    groupSummary.spfIssueCount > 0 ? 'text-[#b91c1c]' : 'text-[#15803d]'
                  }`}
                >
                  {groupSummary.spfIssueCount}{' '}
                  <small className="text-[13px] font-medium text-[#64748b]">
                    of {groupSummary.scannedSites}
                  </small>
                </div>
              </div>
              <div className="print-card bg-white border border-[#e5e7eb] rounded-xl px-4 py-3.5">
                <div className="text-[12.5px] text-[#64748b]">Next certificate expiry</div>
                {soonestOrgTls !== null ? (
                  <div
                    className={`text-[22px] font-bold tracking-[-0.01em] tabular-nums ${
                      soonestOrgTls < 14
                        ? 'text-[#b91c1c]'
                        : soonestOrgTls < 30
                          ? 'text-[#b45309]'
                          : 'text-[#15803d]'
                    }`}
                  >
                    {soonestOrgTls}{' '}
                    <small className="text-[13px] font-medium text-[#64748b]">days</small>
                  </div>
                ) : (
                  <div className="text-[22px] font-bold text-[#64748b]">—</div>
                )}
              </div>
            </section>

            {/* Sites table sorted worst first */}
            <section>
              <h3 className="text-[13px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mt-8 mb-2.5">
                Sites, worst first
              </h3>
              <div className="bg-white border border-[#e5e7eb] rounded-xl overflow-x-auto">
                <table className="w-full border-collapse min-w-[600px]">
                  <thead>
                    <tr className="border-b border-[#e5e7eb] text-[12px] uppercase tracking-[0.05em] text-[#64748b] font-semibold text-left">
                      <th className="py-2.5 px-4">Website</th>
                      <th className="py-2.5 px-4">Website and TLS</th>
                      <th className="py-2.5 px-4">SPF</th>
                      <th className="py-2.5 px-4">DMARC</th>
                      <th className="py-2.5 px-4 text-right">Certificate</th>
                      <th className="py-2.5 px-3 w-8" />
                    </tr>
                  </thead>
                  <tbody>
                    {sortedOrgEntries.map((entry) => {
                      const r = entry.result;
                      const spf = friendlySpfLabel(r);
                      const dm = friendlyDmarcLabel(r);
                      const days = r?.tlsDaysRemaining;
                      const clickable = entry.status === 'ok' && Boolean(entry.rawJson);
                      return (
                        <tr
                          key={entry.url}
                          onClick={() => clickable && handleOpenOrgSite(entry)}
                          className={`border-t border-[#e5e7eb] first:border-t-0 text-[14.5px] ${
                            clickable ? 'hover:bg-[#fafbfc] cursor-pointer' : ''
                          }`}
                        >
                          <td className="py-3 px-4 font-medium text-[#0f172a] whitespace-nowrap">
                            {r ? (
                              <span
                                className={`inline-grid place-items-center w-[30px] h-[30px] rounded-lg font-bold text-[14px] mr-2.5 align-middle ${gradeTileClass(
                                  r.grade
                                )}`}
                              >
                                {r.grade}
                              </span>
                            ) : (
                              <span className="inline-grid place-items-center w-[30px] h-[30px] rounded-lg font-bold text-[14px] mr-2.5 align-middle bg-[#f1f5f9] text-[#64748b]">
                                !
                              </span>
                            )}
                            {entry.hostname}
                          </td>
                          <td className="py-3 px-4 text-[#64748b] tabular-nums whitespace-nowrap">
                            {r ? `${r.webOnlyGrade} · ${r.webOnlyScore}` : entry.error?.slice(0, 32) ?? 'Error'}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            {r ? (
                              <span className={`text-[12.5px] font-semibold px-2.5 py-0.5 rounded-full ${statusPillClass(spf.tone)}`}>
                                {spf.label}
                              </span>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            {r ? (
                              <span className={`text-[12.5px] font-semibold px-2.5 py-0.5 rounded-full ${statusPillClass(dm.tone)}`}>
                                {dm.label}
                              </span>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td
                            className={`py-3 px-4 text-right tabular-nums whitespace-nowrap ${
                              typeof days === 'number' && days < 30 ? 'text-[#b45309] font-medium' : 'text-[#64748b]'
                            }`}
                          >
                            {typeof days === 'number' ? `${days} days` : '—'}
                          </td>
                          <td className="py-3 px-3 text-right text-[#64748b]">
                            {clickable && <ChevronRight className="h-4 w-4 inline" />}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[13px] text-[#64748b]">
                <span>Click a site to open its report.</span>
                <span className="font-mono text-[12px]">Scoring {WEB_SCORING_VERSION}</span>
              </div>
            </section>
          </>
        )}
      </div>
    );
  }

  // ==================== GITHUB & CI AUDIT VIEW ====================
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-[22px] font-bold tracking-[-0.015em] text-[#0f172a]">
            GitHub &amp; CI audit
          </h2>
          <p className="text-[14px] text-[#64748b]">
            Inspect repository governance, branch protection, and GitHub Actions YAML locally. Tokens never leave your machine.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onOpenCodeAudit()}
          className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[13px] font-medium text-[#0f172a] cursor-pointer"
        >
          Open code audit →
        </button>
      </div>

      <section className="bg-white border border-[#e5e7eb] rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={repoInput}
            onChange={(e) => patchState({ repoInput: e.target.value })}
            placeholder="owner/repo (e.g. mnijhara/Compy-OS)"
            className="flex-1 min-w-0 px-3 py-2 text-[14px] text-[#0f172a] bg-[#f8fafc] border border-[#e5e7eb] rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d4ed8]/15 focus:border-[#1d4ed8]"
          />
          <button
            type="button"
            onClick={() => copyWithFeedback('ghcmd', ghQuickCmd)}
            className="px-3 py-2 rounded-lg border border-[#e5e7eb] bg-white hover:bg-[#f8fafc] text-[13px] font-medium text-[#0f172a] whitespace-nowrap cursor-pointer"
          >
            {copiedKey === 'ghcmd' ? 'Copied gh cmd' : 'Copy gh api command'}
          </button>
          <button
            type="button"
            onClick={() => triggerLocalDownload('comply-os-github-audit.mjs', ghScript, 'text/javascript')}
            className="px-3 py-2 rounded-lg bg-[#1d4ed8] hover:bg-[#1e40af] text-white text-[13px] font-semibold whitespace-nowrap cursor-pointer"
          >
            Download collector (.mjs)
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[12.5px]">
              <label className="font-semibold text-[#0f172a]" htmlFor="gh-json">GitHub metadata JSON</label>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => patchState({ ghJsonInput: SAMPLE_GITHUB_AUDIT_JSON })}
                  className="text-[#1d4ed8] hover:underline cursor-pointer"
                >
                  Load sample
                </button>
                <button
                  type="button"
                  onClick={() => ghFileInputRef.current?.click()}
                  className="text-[#1d4ed8] hover:underline cursor-pointer"
                >
                  Upload file
                </button>
              </div>
            </div>
            <textarea
              id="gh-json"
              rows={6}
              value={ghJsonInput}
              onChange={(e) => patchState({ ghJsonInput: e.target.value })}
              placeholder="Paste output from comply-os-github-audit.mjs or gh api..."
              className="w-full px-3 py-2 text-[12.5px] font-mono bg-[#f8fafc] border border-[#e5e7eb] rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d4ed8]/15"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[12.5px]">
              <label className="font-semibold text-[#0f172a]" htmlFor="gh-wf">Workflow YAML (optional)</label>
              <button
                type="button"
                onClick={() => patchState({ workflowInput: SAMPLE_WORKFLOW_YAML })}
                className="text-[#1d4ed8] hover:underline cursor-pointer"
              >
                Load sample
              </button>
            </div>
            <textarea
              id="gh-wf"
              rows={6}
              value={workflowInput}
              onChange={(e) => patchState({ workflowInput: e.target.value })}
              placeholder="Paste .github/workflows/*.yml to check GHA-001..007..."
              className="w-full px-3 py-2 text-[12.5px] font-mono bg-[#f8fafc] border border-[#e5e7eb] rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d4ed8]/15"
            />
          </div>
        </div>
        <input
          ref={ghFileInputRef}
          type="file"
          accept=".json,.txt"
          className="hidden"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            patchState({ ghJsonInput: await f.text() });
            e.target.value = '';
          }}
        />
        {ghParseError && <p className="text-[13px] text-[#b91c1c]">{ghParseError}</p>}
        {workspaceWorkflows.workflowFiles.length > 0 && (
          <p className="text-[12.5px] text-[#64748b]">
            Also scanned {workspaceWorkflows.workflowFiles.length} workflow file(s) from your loaded workspace ({workspaceWorkflows.findings.length} finding(s)).
          </p>
        )}
      </section>

      {ghResult && (
        <>
          <section className="bg-white border border-[#e5e7eb] rounded-xl p-5 flex flex-wrap items-center gap-4">
            <div className={`w-[64px] h-[64px] rounded-[14px] grid place-items-center text-[28px] font-bold shrink-0 ${gradeTileClass(ghResult.grade)}`}>
              {ghResult.grade}
            </div>
            <div className="flex-1 min-w-0">
              <h3 className="text-[18px] font-bold text-[#0f172a] truncate">{ghResult.repo}</h3>
              <p className="text-[13.5px] text-[#64748b]">
                {ghResult.score}/100 · {ghResult.visibility} · {ghResult.workflowsScanned} workflow(s) · {ghResult.findings.length} finding(s)
              </p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload('comply-os-github-report.md', exportGitHubAuditMarkdown(ghResult), 'text/markdown')
                }
                className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] text-[13px] font-medium text-[#0f172a] hover:bg-[#f8fafc] cursor-pointer"
              >
                Download .md
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload('comply-os-github-report.json', exportGitHubAuditJson(ghResult), 'application/json')
                }
                className="px-3 py-1.5 rounded-lg border border-[#e5e7eb] text-[13px] font-medium text-[#0f172a] hover:bg-[#f8fafc] cursor-pointer"
              >
                Download .json
              </button>
            </div>
          </section>

          {ghResult.findings.length > 0 && (
            <div className="bg-white border border-[#e5e7eb] rounded-xl overflow-hidden">
              {ghResult.findings.map((f) => renderFindingRow(f, openAllIds, setOpenAllIds, 'gh'))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
