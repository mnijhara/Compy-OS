import { redactSecrets } from './export';
import {
  FREE_WEBSITE_SCAN_LIMITATIONS,
  FREE_WEBSITE_SCAN_SCOPE,
  mapRuleCodeToFrameworks,
} from './frameworks';
import { auditSecurityHeaders, type HeaderAuditFinding, type HeaderAuditResult } from './selfAssessment';
import type { FindingSeverity, LocalFile } from './types';

export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export const WEB_SCORING_VERSION = 'web-2026.12.4';

export interface EmailDnsInfo {
  domain: string;
  spf: string[];
  dmarc: string[];
  caa: string[];
  dkimSelectorsFound: string[];
  mxCount: number;
  dnsSource?: string;
}

export interface DnsCheckStatus {
  state: 'na' | 'missing' | 'duplicate' | 'permissive' | 'neutral' | 'monitor' | 'partial' | 'ok' | 'enforced';
  label: string;
  tone: 'ok' | 'warn' | 'bad' | 'muted';
  isIssue: boolean;
}

export function countSpfDnsLookups(spfRecord: string): number {
  const tokens = spfRecord.trim().split(/\s+/);
  let count = 0;
  for (const raw of tokens) {
    const t = raw.replace(/^[+\-~?]/, '').toLowerCase();
    if (
      t.startsWith('include:') ||
      t.startsWith('exists:') ||
      t.startsWith('redirect=') ||
      t === 'a' ||
      t.startsWith('a:') ||
      t.startsWith('a/') ||
      t === 'mx' ||
      t.startsWith('mx:') ||
      t.startsWith('mx/') ||
      t === 'ptr' ||
      t.startsWith('ptr:')
    ) {
      count++;
    }
  }
  return count;
}

export function classifySpfStatus(dns?: EmailDnsInfo | null): DnsCheckStatus {
  if (!dns) return { state: 'na', label: '—', tone: 'muted', isIssue: false };
  const noMail = dns.mxCount === 0;
  if (dns.spf.length === 0) {
    return {
      state: 'missing',
      label: noMail ? 'Missing (no mail)' : 'Missing',
      tone: noMail ? 'warn' : 'bad',
      isIssue: true,
    };
  }
  if (dns.spf.length > 1) {
    return {
      state: 'duplicate',
      label: `Duplicate (${dns.spf.length} records)`,
      tone: 'bad',
      isIssue: true,
    };
  }
  const val = dns.spf[0];
  if (/\+all\b/i.test(val)) {
    return { state: 'permissive', label: 'Weak (+all)', tone: 'bad', isIssue: true };
  }
  if (/\?all\b/i.test(val)) {
    return { state: 'neutral', label: 'Weak (?all)', tone: 'warn', isIssue: true };
  }
  const lookups = countSpfDnsLookups(val);
  if (lookups > 10) {
    return { state: 'neutral', label: `Too many lookups (${lookups}/10)`, tone: 'bad', isIssue: true };
  }
  return {
    state: 'ok',
    label: noMail && /-all\b/i.test(val) ? 'OK (no mail)' : 'OK',
    tone: 'ok',
    isIssue: false,
  };
}

export function classifyDmarcStatus(dns?: EmailDnsInfo | null): DnsCheckStatus {
  if (!dns) return { state: 'na', label: '—', tone: 'muted', isIssue: false };
  if (dns.dmarc.length === 0) {
    return { state: 'missing', label: 'Missing', tone: 'bad', isIssue: true };
  }
  if (dns.dmarc.length > 1) {
    return {
      state: 'duplicate',
      label: `Duplicate (${dns.dmarc.length} records)`,
      tone: 'bad',
      isIssue: true,
    };
  }
  const val = dns.dmarc[0];
  const pMatch = /\bp\s*=\s*(none|quarantine|reject)\b/i.exec(val);
  const policy = pMatch?.[1]?.toLowerCase() ?? 'none';
  const pctMatch = /\bpct\s*=\s*(\d{1,3})\b/i.exec(val);
  const pct = pctMatch ? Math.min(100, Math.max(0, parseInt(pctMatch[1], 10))) : 100;

  if (policy === 'none') {
    return { state: 'monitor', label: 'p=none', tone: 'warn', isIssue: true };
  }
  if (pct === 0) {
    return { state: 'monitor', label: `p=${policy} (pct=0%)`, tone: 'warn', isIssue: true };
  }
  if (pct < 100) {
    return { state: 'partial', label: `p=${policy} (${pct}%)`, tone: 'warn', isIssue: true };
  }
  return { state: 'enforced', label: 'Enforced', tone: 'ok', isIssue: false };
}

export interface ExternalFinding {
  id: string;
  code?: string;
  source: 'headers' | 'tls' | 'redirects' | 'discovery' | 'dns' | 'github' | 'workflow';
  severity: FindingSeverity;
  title: string;
  observed: string;
  impact: string;
  remediation: string;
  fixCommand?: string;
}

export interface WebsiteAuditResult {
  targetUrl: string;
  hostname: string;
  isHttps: boolean;
  scoringVersion: string;
  score: number;
  grade: SecurityGrade;
  webOnlyScore: number;
  webOnlyGrade: SecurityGrade;
  dnsScore: number | null;
  statusChain: string[];
  finalHeaders: string;
  tlsProtocol?: string;
  tlsDaysRemaining?: number | null;
  tlsCertValid?: boolean | null;
  tlsCertError?: string;
  tlsIssuer?: string;
  httpRedirectsToHttps?: boolean | null;
  dns?: EmailDnsInfo | null;
  subdomains?: string[];
  headerResult: HeaderAuditResult;
  findings: ExternalFinding[];
  passedChecks: string[];
  bySeverity: Record<FindingSeverity, number>;
  hardeningSnippets: {
    nginx: string;
    express: string;
    vercel: string;
    htaccess: string;
  };
}

export interface GitHubAuditResult {
  repo: string;
  score: number;
  grade: SecurityGrade;
  visibility: string;
  defaultBranch: string;
  findings: ExternalFinding[];
  passedChecks: string[];
  bySeverity: Record<FindingSeverity, number>;
  workflowsScanned: number;
}

const SEVERITY_DEDUCTION: Record<FindingSeverity, number> = {
  critical: 25,
  high: 12,
  medium: 6,
  low: 2,
};

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function scoreToGrade(score: number): SecurityGrade {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Overall website score: weighted average of the two sub-scores shown on
 * the report, so the headline number always adds up from its parts.
 * Website & TLS counts 60%, email DNS 40%. Without DNS data the overall
 * score is simply the website score.
 */
export function combineWebsiteScores(webOnlyScore: number, dnsScore: number | null): number {
  if (dnsScore === null) return Math.round(webOnlyScore);
  return Math.round(webOnlyScore * 0.6 + dnsScore * 0.4);
}

export interface GradeProjection {
  fixes: number;
  projectedScore: number;
  projectedGrade: SecurityGrade;
}

/**
 * Project the score/grade after fixing the top `n` findings (largest
 * severity deductions first), using the same SEVERITY_DEDUCTION table
 * that produced the current score. This is real scoring maths, not a
 * guess: score = 100 - sum(deductions), so removing a finding adds its
 * deduction back, capped at 100.
 *
 * Approximation since v1.29: the overall website score is a 60/40
 * weighted average of the website and email sub-scores, so a fix moves
 * the overall score by roughly 60% (website finding) or 40% (DNS
 * finding) of its deduction, not the full deduction added back here.
 * The projection therefore remains directionally right but can
 * overstate the gain by a few points; treat the projected grade as
 * approximate until it is recomputed from the sub-scores.
 */
export function projectGradeAfterTopFixes(
  findings: { severity: FindingSeverity }[],
  currentScore: number,
  n = 3
): GradeProjection {
  const fixes = Math.max(0, Math.min(Math.floor(n), findings.length));
  const regained = [...findings]
    .sort((a, b) => SEVERITY_DEDUCTION[b.severity] - SEVERITY_DEDUCTION[a.severity])
    .slice(0, fixes)
    .reduce((sum, f) => sum + SEVERITY_DEDUCTION[f.severity], 0);
  const projectedScore = Math.min(100, Math.max(0, currentScore) + regained);
  return { fixes, projectedScore, projectedGrade: scoreToGrade(projectedScore) };
}

export interface ExecutiveAuditSummary {
  verdictLabel: 'Strong Posture' | 'Good Baseline' | 'Needs Hardening' | 'High Risk';
  headline: string;
  topPriorities: ExternalFinding[];
}

export function buildExecutiveAuditSummary(input: {
  subject: 'website' | 'repository';
  score: number;
  bySeverity: Record<FindingSeverity, number>;
  findings: ExternalFinding[];
}): ExecutiveAuditSummary {
  const { subject, score, bySeverity, findings } = input;
  const label = subject === 'website' ? 'website' : 'repository';
  const topPriorities = findings.slice(0, 3);

  if (bySeverity.critical > 0) {
    return {
      verdictLabel: 'High Risk',
      headline: `Your ${label} has ${bySeverity.critical} critical issue(s) that should be fixed immediately.`,
      topPriorities,
    };
  }
  if (bySeverity.high > 0 || score < 65) {
    return {
      verdictLabel: 'Needs Hardening',
      headline: `Your ${label} is reachable and working, with ${bySeverity.high} high-priority security gap(s) to close.`,
      topPriorities,
    };
  }
  if (findings.length === 0 || score >= 90) {
    return {
      verdictLabel: 'Strong Posture',
      headline:
        findings.length === 0
          ? `Excellent — no passive security issues were detected on this ${label}.`
          : `Strong baseline — only ${findings.length} minor improvement(s) remain.`,
      topPriorities,
    };
  }
  return {
    verdictLabel: 'Good Baseline',
    headline: `Solid setup — ${findings.length} medium/low hardening tweak(s) will push this ${label} to an A.`,
    topPriorities,
  };
}

function summarizeFindings(findings: ExternalFinding[]) {
  const bySeverity: Record<FindingSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  let deduction = 0;
  for (const f of findings) {
    bySeverity[f.severity]++;
    deduction += SEVERITY_DEDUCTION[f.severity];
  }
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const score = Math.max(0, 100 - deduction);
  return { bySeverity, score, grade: scoreToGrade(score) };
}

export function validateAuditUrl(raw: string): { valid: true; url: string; hostname: string; isHttps: boolean } | { valid: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a target website URL (e.g. https://app.yourcompany.com).' };
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, error: 'Only http:// and https:// URLs are supported.' };
    }
    if (!parsed.hostname || !parsed.hostname.includes('.') && parsed.hostname !== 'localhost') {
      return { valid: false, error: 'Enter a valid hostname (e.g. https://complyos.online).' };
    }
    return {
      valid: true,
      url: parsed.origin + (parsed.pathname === '/' ? '' : parsed.pathname),
      hostname: parsed.hostname,
      isHttps: parsed.protocol === 'https:',
    };
  } catch {
    return { valid: false, error: 'Invalid URL format.' };
  }
}

export function normalizeGitHubRepoSlug(raw: string): { valid: true; slug: string } | { valid: false; error: string } {
  const trimmed = raw.trim().replace(/\.git$/i, '').replace(/\/+$/, '');
  if (!trimmed) {
    return { valid: false, error: 'Enter a GitHub repository as owner/repo or full github.com URL.' };
  }
  const urlMatch = /^https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/i.exec(trimmed);
  if (urlMatch) {
    return { valid: true, slug: `${urlMatch[1]}/${urlMatch[2]}` };
  }
  const slugMatch = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(trimmed);
  if (slugMatch) {
    return { valid: true, slug: `${slugMatch[1]}/${slugMatch[2]}` };
  }
  return { valid: false, error: 'Use owner/repo format (e.g. mnijhara/Compy-OS).' };
}

function shellEscapeDoubleQuoted(value: string): string {
  return value.replace(/(["\\$`])/g, '\\$1');
}

export function generateWebsiteCurlCommand(targetUrl: string): string {
  const safe = shellEscapeDoubleQuoted(targetUrl);
  return `curl -sSIL --max-redirs 5 "${safe}"`;
}

export interface ExposedPathHit {
  path: string;
  status: number;
}

export interface LiveWebsiteSnapshotPayload {
  tool: string;
  mode?: string;
  targetUrl: string;
  checkedAt: string;
  rawHeaders: string;
  tlsProtocol: string;
  tlsDaysRemaining: number | null;
  tlsCertValid?: boolean | null;
  tlsCertError?: string;
  tlsIssuer?: string;
  httpRedirectsToHttps?: boolean | null;
  securityTxt: string;
  robotsTxt: string;
  dns?: EmailDnsInfo | null;
  exposedPaths?: ExposedPathHit[];
  subdomains?: string[];
  cookieFindings?: Array<{ name: string; missing: string[] }>;
  cspFindings?: Array<{ issue: string; directive: string | null; detail: string }>;
}

function parseExposedPathsPayload(raw: unknown): ExposedPathHit[] {
  if (!Array.isArray(raw)) return [];
  const out: ExposedPathHit[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    if (typeof obj.path === 'string' && typeof obj.status === 'number') {
      out.push({ path: obj.path, status: obj.status });
    }
  }
  return out;
}

function parseEmailDnsPayload(raw: unknown): EmailDnsInfo | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const toStrArray = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : [];
  const domain = typeof obj.domain === 'string' ? obj.domain.trim() : '';
  if (!domain) return null;
  return {
    domain,
    spf: toStrArray(obj.spf),
    dmarc: toStrArray(obj.dmarc),
    caa: toStrArray(obj.caa),
    dkimSelectorsFound: toStrArray(obj.dkimSelectorsFound),
    mxCount: typeof obj.mxCount === 'number' && Number.isFinite(obj.mxCount) ? obj.mxCount : 0,
    ...(typeof obj.dnsSource === 'string' && obj.dnsSource.trim() ? { dnsSource: obj.dnsSource.trim() } : {}),
  };
}

export type LiveWebsiteAuditFetchResult =
  | { ok: true; snapshot: LiveWebsiteSnapshotPayload; rawJson: string }
  | { ok: false; error: string; unavailable?: boolean };

export async function runLiveWebsiteAudit(
  rawUrl: string,
  fetchImpl: typeof fetch = fetch
): Promise<LiveWebsiteAuditFetchResult> {
  const checked = validateAuditUrl(rawUrl);
  if (!checked.valid) {
    return { ok: false, error: checked.error };
  }
  try {
    const res = await fetchImpl('/api/website-audit.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: checked.url }),
      signal: typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal ? AbortSignal.timeout(20000) : undefined,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> | null = null;
    try {
      const json = JSON.parse(text) as unknown;
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        parsed = json as Record<string, unknown>;
      }
    } catch {
      parsed = null;
    }

    if (!parsed) {
      return {
        ok: false,
        unavailable: true,
        error:
          'Instant live audit service is unavailable on this host (use the local collector script or paste curl headers below).',
      };
    }

    if (!res.ok) {
      const msg = typeof parsed.error === 'string' ? parsed.error : `Audit request failed (HTTP ${res.status}).`;
      return { ok: false, error: msg };
    }

    const snapshot: LiveWebsiteSnapshotPayload = {
      tool: typeof parsed.tool === 'string' ? parsed.tool : 'Comply OS Website Audit',
      mode: typeof parsed.mode === 'string' ? parsed.mode : 'server-passive',
      targetUrl: typeof parsed.targetUrl === 'string' ? parsed.targetUrl : checked.url,
      checkedAt: typeof parsed.checkedAt === 'string' ? parsed.checkedAt : new Date().toISOString(),
      rawHeaders: typeof parsed.rawHeaders === 'string' ? parsed.rawHeaders : '',
      tlsProtocol: typeof parsed.tlsProtocol === 'string' ? parsed.tlsProtocol : '',
      tlsDaysRemaining: typeof parsed.tlsDaysRemaining === 'number' ? parsed.tlsDaysRemaining : null,
      tlsCertValid: typeof parsed.tlsCertValid === 'boolean' ? parsed.tlsCertValid : null,
      tlsCertError: typeof parsed.tlsCertError === 'string' ? parsed.tlsCertError : '',
      tlsIssuer: typeof parsed.tlsIssuer === 'string' ? parsed.tlsIssuer : '',
      httpRedirectsToHttps: typeof parsed.httpRedirectsToHttps === 'boolean' ? parsed.httpRedirectsToHttps : null,
      securityTxt: typeof parsed.securityTxt === 'string' ? parsed.securityTxt : '',
      robotsTxt: typeof parsed.robotsTxt === 'string' ? parsed.robotsTxt : '',
      dns: parseEmailDnsPayload(parsed.dns),
      exposedPaths: parseExposedPathsPayload(parsed.exposedPaths),
      subdomains: Array.isArray(parsed.subdomains) ? parsed.subdomains.filter((x): x is string => typeof x === 'string').slice(0, 50) : [],
      cookieFindings: Array.isArray(parsed.cookieFindings) ? (parsed.cookieFindings as Array<{ name: string; missing: string[] }>) : [],
      cspFindings: Array.isArray(parsed.cspFindings) ? (parsed.cspFindings as Array<{ issue: string; directive: string | null; detail: string }>) : [],
    };
    return {
      ok: true,
      snapshot,
      rawJson: JSON.stringify(snapshot, null, 2),
    };
  } catch {
    return {
      ok: false,
      unavailable: true,
      error:
        'Could not reach the same-origin audit endpoint. For offline or internal VPN sites, use the local collector script below.',
    };
  }
}

export type DetailedAuditPlan = 'one_time' | 'monitoring';

export type DetailedAuditSubscribeResult =
  | { ok: true; id: string; plan: DetailedAuditPlan; email: string; targetUrl: string; createdAt: string }
  | { ok: false; error: string; unavailable?: boolean };

export async function submitDetailedAuditSubscription(
  input: {
    email: string;
    targetUrl: string;
    plan: DetailedAuditPlan;
    grade?: SecurityGrade;
    score?: number;
    note?: string;
  },
  fetchImpl: typeof fetch = fetch
): Promise<DetailedAuditSubscribeResult> {
  const email = input.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, error: 'Please enter a valid work email address.' };
  }
  try {
    const res = await fetchImpl('/api/subscribe.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        targetUrl: input.targetUrl,
        plan: input.plan,
        grade: input.grade ?? '',
        score: input.score ?? null,
        ...(input.note?.trim() ? { note: input.note.trim().slice(0, 300) } : {}),
      }),
      signal: typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal ? AbortSignal.timeout(10000) : undefined,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> | null = null;
    try {
      const json = JSON.parse(text) as unknown;
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        parsed = json as Record<string, unknown>;
      }
    } catch {
      parsed = null;
    }
    if (!parsed) {
      return {
        ok: false,
        unavailable: true,
        error: 'Subscription endpoint is unavailable on this host.',
      };
    }
    if (!res.ok) {
      return {
        ok: false,
        error: typeof parsed.error === 'string' ? parsed.error : `Subscription failed (HTTP ${res.status}).`,
      };
    }
    return {
      ok: true,
      id: typeof parsed.id === 'string' ? parsed.id : 'sub_ok',
      plan: parsed.plan === 'monitoring' ? 'monitoring' : 'one_time',
      email: typeof parsed.email === 'string' ? parsed.email : email,
      targetUrl: typeof parsed.targetUrl === 'string' ? parsed.targetUrl : input.targetUrl,
      createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : new Date().toISOString(),
    };
  } catch {
    return {
      ok: false,
      unavailable: true,
      error: 'Could not reach the subscription endpoint.',
    };
  }
}

export function generateGitHubQuickCommand(slug: string): string {
  const safe = shellEscapeDoubleQuoted(slug);
  return `gh api repos/${safe} --jq '{full_name,private,archived,default_branch,license:.license.spdx_id,security_and_analysis}'`;
}

function mapHeaderFinding(h: HeaderAuditFinding): ExternalFinding {
  return {
    id: h.id,
    code: h.id.toUpperCase(),
    source: 'headers',
    severity: h.severity,
    title: h.title,
    observed: h.observed,
    impact: h.impact,
    remediation: h.remediation,
    fixCommand: h.recommendedHeader,
  };
}

function buildHardeningSnippets() {
  return {
    nginx: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
server_tokens off;`,
    express: `import helmet from 'helmet';
app.disable('x-powered-by');
app.use(helmet({
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
    },
  },
}));`,
    vercel: `{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" },
        { "key": "Cross-Origin-Opener-Policy", "value": "same-origin" }
      ]
    }
  ]
}`,
    htaccess: `<IfModule mod_headers.c>
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "DENY"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
  Header always set Cross-Origin-Opener-Policy "same-origin"
  Header always unset X-Powered-By
</IfModule>`,
  };
}

export function auditWebsiteSnapshot(input: {
  targetUrl: string;
  rawHeaders: string;
  tlsProtocol?: string;
  tlsDaysRemaining?: number | null;
  tlsCertValid?: boolean | null;
  tlsCertError?: string;
  tlsIssuer?: string;
  httpRedirectsToHttps?: boolean | null;
  securityTxt?: string;
  robotsTxt?: string;
  dns?: EmailDnsInfo | null;
  exposedPaths?: ExposedPathHit[];
  subdomains?: string[];
  cookieFindings?: Array<{ name: string; missing: string[] }>;
  cspFindings?: Array<{ issue: string; directive: string | null; detail: string }>;
}): WebsiteAuditResult {
  const checkedUrl = validateAuditUrl(input.targetUrl);
  const url = checkedUrl.valid ? checkedUrl.url : input.targetUrl.trim();
  const hostname = checkedUrl.valid ? checkedUrl.hostname : 'unknown';
  const isHttps = checkedUrl.valid ? checkedUrl.isHttps : /^https:/i.test(url);

  let effectiveRaw = input.rawHeaders.trim();
  let effectiveTlsProtocol = input.tlsProtocol?.trim() || '';
  let effectiveTlsDays = input.tlsDaysRemaining ?? null;
  let effectiveTlsCertValid: boolean | null = input.tlsCertValid ?? null;
  let effectiveTlsCertError = input.tlsCertError?.trim() || '';
  let effectiveTlsIssuer = input.tlsIssuer?.trim() || '';
  let effectiveHttpRedirect: boolean | null = input.httpRedirectsToHttps ?? null;
  let effectiveSecurityTxt = input.securityTxt?.trim() || '';
  let effectiveRobotsTxt = input.robotsTxt?.trim() || '';
  let effectiveDns: EmailDnsInfo | null = input.dns ?? null;
  let effectiveExposedPaths: ExposedPathHit[] = input.exposedPaths ?? [];
  let effectiveSubdomains: string[] = input.subdomains ?? [];
  let effectiveCookieFindings = input.cookieFindings ?? [];
  let effectiveCspFindings = input.cspFindings ?? [];

  // Allow directly pasting JSON output from comply-os-web-audit.mjs or /api/website-audit.php
  if (effectiveRaw.startsWith('{')) {
    try {
      const parsed = JSON.parse(effectiveRaw) as Record<string, unknown>;
      if (typeof parsed.rawHeaders === 'string') {
        effectiveRaw = parsed.rawHeaders;
      }
      if (!effectiveTlsProtocol && typeof parsed.tlsProtocol === 'string') {
        effectiveTlsProtocol = parsed.tlsProtocol;
      }
      if (effectiveTlsDays === null && typeof parsed.tlsDaysRemaining === 'number') {
        effectiveTlsDays = parsed.tlsDaysRemaining;
      }
      if (effectiveTlsCertValid === null && typeof parsed.tlsCertValid === 'boolean') {
        effectiveTlsCertValid = parsed.tlsCertValid;
      }
      if (!effectiveTlsCertError && typeof parsed.tlsCertError === 'string') {
        effectiveTlsCertError = parsed.tlsCertError;
      }
      if (!effectiveTlsIssuer && typeof parsed.tlsIssuer === 'string') {
        effectiveTlsIssuer = parsed.tlsIssuer;
      }
      if (effectiveHttpRedirect === null && typeof parsed.httpRedirectsToHttps === 'boolean') {
        effectiveHttpRedirect = parsed.httpRedirectsToHttps;
      }
      if (!effectiveSecurityTxt && typeof parsed.securityTxt === 'string') {
        effectiveSecurityTxt = parsed.securityTxt;
      }
      if (!effectiveRobotsTxt && typeof parsed.robotsTxt === 'string') {
        effectiveRobotsTxt = parsed.robotsTxt;
      }
      if (!effectiveDns && parsed.dns) {
        effectiveDns = parseEmailDnsPayload(parsed.dns);
      }
      if (effectiveExposedPaths.length === 0 && parsed.exposedPaths) {
        effectiveExposedPaths = parseExposedPathsPayload(parsed.exposedPaths);
      }
      if (effectiveSubdomains.length === 0 && Array.isArray(parsed.subdomains)) {
        effectiveSubdomains = parsed.subdomains.filter((x): x is string => typeof x === 'string').slice(0, 50);
      }
      if (effectiveCookieFindings.length === 0 && Array.isArray(parsed.cookieFindings)) {
        effectiveCookieFindings = parsed.cookieFindings as typeof effectiveCookieFindings;
      }
      if (effectiveCspFindings.length === 0 && Array.isArray(parsed.cspFindings)) {
        effectiveCspFindings = parsed.cspFindings as typeof effectiveCspFindings;
      }
    } catch {
      // Treat as raw headers text if not valid JSON
    }
  }

  // Extract HTTP status chain & keep only the final response block for header grading
  const statusChain: string[] = [];
  const blocks = effectiveRaw.split(/\r?\n\r?\n+/).filter((b) => b.trim().length > 0);
  let finalHeaderBlock = effectiveRaw;
  for (const block of blocks) {
    const firstLine = block.trim().split(/\r?\n/)[0] ?? '';
    if (/^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(firstLine)) {
      statusChain.push(firstLine.trim());
      finalHeaderBlock = block;
    }
  }

  const headerResult = auditSecurityHeaders(finalHeaderBlock);
  const findings: ExternalFinding[] = headerResult.findings.map(mapHeaderFinding);
  for (const cf of effectiveCookieFindings) {
    findings.push({ id: `cookie-${cf.name}`, code: 'WEB-COOKIE-001', source: 'headers', severity: 'medium',
      title: `Cookie "${cf.name}" missing security flags`,
      observed: `Set-Cookie ${cf.name} lacks ${cf.missing.join(', ')}`,
      impact: 'Session cookies without Secure/HttpOnly/SameSite are easier to steal or abuse cross-site.',
      remediation: 'Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.' });
  }
  for (const cf of effectiveCspFindings) {
    if (cf.issue === 'missing-csp') continue; // already covered by header checks
    findings.push({ id: `csp-${cf.issue}-${cf.directive ?? 'policy'}`, code: 'WEB-CSP-001', source: 'headers', severity: cf.issue.startsWith('unsafe') || cf.issue === 'wildcard-source' ? 'high' : 'low',
      title: `Weak Content-Security-Policy${cf.directive ? ` (${cf.directive})` : ''}`,
      observed: cf.detail,
      impact: 'Weak CSP lets injected scripts run and data leave to arbitrary origins.',
      remediation: 'Remove unsafe-inline/unsafe-eval and wildcards; set default-src, object-src, base-uri and frame-ancestors.' });
  }
  const passedChecks: string[] = [...headerResult.passedChecks];

  // HTTPS scheme check
  if (!isHttps && hostname !== 'localhost') {
    findings.push({
      id: 'web-no-https',
      code: 'WEB-HTTPS-001',
      source: 'redirects',
      severity: 'critical',
      title: 'Site uses HTTP, not HTTPS',
      observed: url,
      impact: 'Traffic is unencrypted in transit and vulnerable to interception and injection.',
      remediation: 'Enable TLS with a valid certificate and permanently redirect all HTTP requests to HTTPS.',
      fixCommand: 'return 301 https://$host$request_uri;',
    });
  } else if (isHttps) {
    passedChecks.push('HTTPS transport scheme specified');
  }

  // Redirect chain hygiene
  if (statusChain.length > 3) {
    findings.push({
      id: 'web-long-redirects',
      code: 'WEB-REDIR-001',
      source: 'redirects',
      severity: 'low',
      title: `Long HTTP redirect chain (${statusChain.length - 1} hops)`,
      observed: statusChain.join(' → '),
      impact: 'Excessive redirects slow Time to First Byte and can break automated webhook/API clients.',
      remediation: 'Consolidate redirects so HTTP/www variants jump directly to the canonical HTTPS URL in a single 301 hop.',
    });
  } else if (statusChain.length > 0) {
    const finalStatus = statusChain[statusChain.length - 1];
    if (/\b403\b/.test(finalStatus)) {
      findings.push({
        id: 'web-403-challenge',
        code: 'WEB-REDIR-002',
        source: 'redirects',
        severity: 'low',
        title: 'Site returned HTTP 403',
        observed: finalStatus,
        impact: 'Strict edge challenges can block automated health monitors, webhook callers, or security auditors.',
        remediation: 'Confirm the 403 is intentional (e.g. WAF policy). For public status/docs endpoints, consider allowlisting synthetic monitors.',
      });
    } else if (/\b200\b/.test(finalStatus)) {
      passedChecks.push(`Final response status OK (${finalStatus})`);
    }
  }

  // TLS protocol & cert expiry checks
  if (effectiveTlsProtocol) {
    if (/TLSv?1\.[01]\b|SSLv/i.test(effectiveTlsProtocol)) {
      findings.push({
        id: 'web-tls-legacy',
        code: 'WEB-TLS-001',
        source: 'tls',
        severity: 'high',
        title: 'Deprecated TLS version in use',
        observed: effectiveTlsProtocol,
        impact: 'TLS 1.0/1.1 suffer from known cryptographic weaknesses and fail PCI DSS / SOC 2 baselines.',
        remediation: 'Disable TLS 1.0 and 1.1 on your reverse proxy/CDN and enforce TLS 1.2+ (prefer TLS 1.3).',
        fixCommand: 'ssl_protocols TLSv1.2 TLSv1.3;',
      });
    } else {
      passedChecks.push(`Modern TLS protocol negotiated (${effectiveTlsProtocol})`);
    }
  }

  if (effectiveTlsDays !== null && Number.isFinite(effectiveTlsDays)) {
    if (effectiveTlsDays <= 0) {
      findings.push({
        id: 'web-tls-expired',
        code: 'WEB-TLS-002',
        source: 'tls',
        severity: 'critical',
        title: 'TLS certificate has expired',
        observed: `${effectiveTlsDays} days remaining`,
        impact: 'Browsers block visitors with full-page security warnings and API integrations fail immediately.',
        remediation: 'Renew the TLS certificate immediately and verify automated ACME/certbot renewal timers.',
      });
    } else if (effectiveTlsDays < 14) {
      findings.push({
        id: 'web-tls-expiring-soon',
        code: 'WEB-TLS-003',
        source: 'tls',
        severity: 'high',
        title: `TLS certificate expires in ${effectiveTlsDays} day(s)`,
        observed: `${effectiveTlsDays} days remaining`,
        impact: 'Imminent risk of site outage if automated renewal fails.',
        remediation: 'Trigger renewal immediately and set alerting at 30 days and 14 days before expiry.',
      });
    } else if (effectiveTlsDays < 30) {
      findings.push({
        id: 'web-tls-expiring',
        code: 'WEB-TLS-004',
        source: 'tls',
        severity: 'medium',
        title: `TLS certificate expires in ${effectiveTlsDays} days`,
        observed: `${effectiveTlsDays} days remaining`,
        impact: 'Renewal window is tight; verify auto-renewal jobs are healthy.',
        remediation: 'Check certificate auto-renewal logs and ensure DNS/HTTP-01 validation still passes.',
      });
    } else {
      passedChecks.push(`TLS certificate healthy (${effectiveTlsDays} days remaining)`);
    }
  }

  // /.well-known/security.txt check
  if (effectiveSecurityTxt) {
    if (/Contact:/i.test(effectiveSecurityTxt)) {
      passedChecks.push('RFC 9116 security.txt publishes vulnerability Contact');
      const expMatch = /^Expires:\s*(.+)$/im.exec(effectiveSecurityTxt);
      if (expMatch) {
        const expMs = Date.parse(expMatch[1].trim());
        if (!Number.isNaN(expMs) && expMs < Date.now()) {
          findings.push({
            id: 'web-security-txt-expired',
            code: 'WEB-SECTXT-001',
            source: 'discovery',
            severity: 'low',
            title: 'security.txt has expired',
            observed: expMatch[1].trim(),
            impact: 'Security researchers may treat your vulnerability disclosure policy as stale.',
            remediation: 'Update the Expires field in /.well-known/security.txt to a date 6–12 months ahead.',
          });
        }
      }
    } else {
      findings.push({
        id: 'web-security-txt-incomplete',
        code: 'WEB-SECTXT-002',
        source: 'discovery',
        severity: 'low',
        title: 'security.txt missing Contact',
        observed: effectiveSecurityTxt.slice(0, 120),
        impact: 'Researchers have no clear channel to responsibly report discovered issues.',
        remediation: 'Add a Contact: mailto:security@yourcompany.com line and an Expires: RFC 3339 date.',
        fixCommand: 'Contact: mailto:security@yourcompany.com\nExpires: 2027-12-31T00:00:00.000Z',
      });
    }
  } else if (headerResult.parsedHeaderCount > 0) {
    findings.push({
      id: 'web-security-txt-missing',
      code: 'WEB-SECTXT-003',
      source: 'discovery',
      severity: 'low',
      title: 'No security.txt file',
      observed: 'Not included in snapshot',
      impact: 'Without a security.txt file, ethical researchers cannot easily reach your security team.',
      remediation: 'Publish /.well-known/security.txt with Contact and Expires fields per RFC 9116.',
      fixCommand: 'Contact: mailto:security@yourcompany.com\nExpires: 2027-12-31T00:00:00.000Z',
    });
  }

  // robots.txt sensitive path disclosure check
  if (effectiveRobotsTxt) {
    const sensitive = Array.from(
      new Set(
        (effectiveRobotsTxt.match(/Disallow:\s*\/(?:admin|internal|backup|backups|\.env|\.git|debug|staging|graphql|swagger|phpinfo|wp-admin|config)[^\s]*/gi) ?? [])
          .map((m) => m.trim())
      )
    );
    if (sensitive.length > 0) {
      findings.push({
        id: 'web-robots-disclosure',
        code: 'WEB-ROBOTS-001',
        source: 'discovery',
        severity: 'low',
        title: 'robots.txt lists sensitive paths',
        observed: sensitive.slice(0, 5).join(', '),
        impact: 'Automated reconnaissance reads robots.txt directly to enumerate hidden admin/debug endpoints.',
        remediation: 'Protect sensitive endpoints with authentication/IP allowlists rather than advertising them in Disallow entries.',
      });
    } else {
      passedChecks.push('robots.txt does not disclose obvious sensitive admin/backup paths');
    }
  }

  // Email Domain Security & CAA DNS checks (free scan)
  if (effectiveDns) {
    const dnsDomain = effectiveDns.domain;
    const noMail = effectiveDns.mxCount === 0;
    // 1. SPF
    if (effectiveDns.spf.length === 0) {
      findings.push({
        id: 'dns-spf-missing',
        code: 'DNS-SPF-001',
        source: 'dns',
        severity: 'high',
        title: 'No SPF record',
        observed: noMail
          ? `No MX record and no v=spf1 TXT record found on ${dnsDomain}`
          : `No v=spf1 TXT record found on ${dnsDomain}`,
        impact: noMail
          ? 'Even without mail servers, attackers can impersonate this domain in phishing emails unless you explicitly declare that it sends no mail.'
          : 'Anyone can spoof emails pretending to come from your domain, exposing staff, students, and customers to phishing.',
        remediation: noMail
          ? `If ${dnsDomain} sends no email, publish a null-sender SPF record ("v=spf1 -all") to reject spoofed mail. If you send mail via an external service without MX, authorize only that provider instead.`
          : `Publish a TXT record on ${dnsDomain} authorizing only your mail providers (e.g., Google Workspace, Microsoft 365, or Zoho) and ending with -all or ~all.`,
        fixCommand: noMail
          ? `${dnsDomain}. TXT "v=spf1 -all"`
          : `${dnsDomain}. TXT "v=spf1 include:_spf.google.com ~all"`,
      });
    } else if (effectiveDns.spf.length > 1) {
      findings.push({
        id: 'dns-spf-multiple',
        code: 'DNS-SPF-002',
        source: 'dns',
        severity: 'high',
        title: 'Multiple SPF records',
        observed: `${effectiveDns.spf.length} records: ${effectiveDns.spf.join(' | ')}`,
        impact: 'RFC 7208 treats multiple SPF records as a permanent error (PermError). Mail servers cannot evaluate either record and may reject or spam-folder legitimate email.',
        remediation: `Merge all authorized mechanisms into ONE single v=spf1 TXT record on ${dnsDomain} and delete the duplicate record(s).`,
      });
    } else {
      const spfVal = effectiveDns.spf[0];
      if (/\+all\b/i.test(spfVal)) {
        findings.push({
          id: 'dns-spf-permissive',
          code: 'DNS-SPF-002',
          source: 'dns',
          severity: 'high',
          title: 'Overly permissive SPF record (+all)',
          observed: spfVal,
          impact: '+all explicitly authorizes every IP on the internet to send email as your domain.',
          remediation: 'Replace +all with -all (hard fail) or ~all (soft fail) after listing authorized senders.',
          fixCommand: spfVal.replace(/\+all\b/i, '~all'),
        });
      } else if (/\?all\b/i.test(spfVal)) {
        findings.push({
          id: 'dns-spf-neutral',
          code: 'DNS-SPF-002',
          source: 'dns',
          severity: 'medium',
          title: 'SPF record uses neutral ?all',
          observed: spfVal,
          impact: 'Neutral SPF provides weak protection against domain spoofing.',
          remediation: 'Tighten ?all to ~all or -all once all legitimate sending services are listed.',
        });
      } else {
        const spfLookups = countSpfDnsLookups(spfVal);
        if (spfLookups > 10) {
          findings.push({
            id: 'dns-spf-lookups',
            code: 'DNS-SPF-003',
            source: 'dns',
            severity: 'high',
            title: 'SPF record exceeds 10 DNS lookups',
            observed: spfVal,
            impact: 'Mail servers return a PermError when an SPF record requires more than 10 DNS lookups (and included providers add even more).',
            remediation: 'Remove unused include: entries or flatten static sender IPs into ip4:/ip6: mechanisms so total lookups stay at or below 10.',
          });
        } else {
          passedChecks.push(
            noMail && /-all\b/i.test(spfVal)
              ? `Null-sender SPF ("sends no mail") configured on ${dnsDomain} (${spfVal.slice(0, 90)})`
              : `SPF record configured on ${dnsDomain} (${spfLookups}/10 top-level lookups)`
          );
        }
        if (/(?:^|\s)[+\-~?]?ptr(?::|\s|$)/i.test(spfVal)) {
          findings.push({
            id: 'dns-spf-ptr',
            code: 'DNS-SPF-004',
            source: 'dns',
            severity: 'low',
            title: 'SPF record uses deprecated ptr',
            observed: spfVal,
            impact: 'RFC 7208 strongly discourages ptr because it is slow, unreliable, and can cause DNS lookup timeouts.',
            remediation: 'Replace ptr with explicit ip4:/ip6: or include: directives for your mail servers.',
          });
        }
      }
    }

    // 2. DMARC
    if (effectiveDns.dmarc.length === 0) {
      findings.push({
        id: 'dns-dmarc-missing',
        code: 'DNS-DMARC-001',
        source: 'dns',
        severity: 'high',
        title: 'No DMARC record',
        observed: noMail
          ? `No MX record and no v=DMARC1 TXT record at _dmarc.${dnsDomain}`
          : `No v=DMARC1 TXT record found at _dmarc.${dnsDomain}`,
        impact: noMail
          ? 'Attackers can still spoof this unused mail domain unless DMARC explicitly tells receivers to reject forged mail.'
          : 'Without DMARC, mail receivers have no instruction to quarantine or reject spoofed emails claiming to be from your domain.',
        remediation: noMail
          ? `Because ${dnsDomain} has no MX record, publish a strict reject DMARC record if it sends no email.`
          : `Start with a monitoring DMARC TXT record at _dmarc.${dnsDomain} (p=none with rua=), then move to p=quarantine and p=reject.`,
        fixCommand: noMail
          ? `_dmarc.${dnsDomain}. TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"`
          : `_dmarc.${dnsDomain}. TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@${dnsDomain}; pct=100"`,
      });
    } else if (effectiveDns.dmarc.length > 1) {
      findings.push({
        id: 'dns-dmarc-multiple',
        code: 'DNS-DMARC-002',
        source: 'dns',
        severity: 'high',
        title: 'Multiple DMARC records',
        observed: `${effectiveDns.dmarc.length} records: ${effectiveDns.dmarc.join(' | ')}`,
        impact: 'RFC 7489 permits only one DMARC record per domain; multiple records cause receivers to ignore DMARC policy entirely.',
        remediation: `Delete the duplicate TXT record(s) at _dmarc.${dnsDomain} so only one v=DMARC1 record remains.`,
      });
    } else {
      const dmarcVal = effectiveDns.dmarc[0];
      const policyMatch = /\bp\s*=\s*(none|quarantine|reject)\b/i.exec(dmarcVal);
      const policy = policyMatch?.[1]?.toLowerCase() ?? 'none';
      const pctMatch = /\bpct\s*=\s*(\d{1,3})\b/i.exec(dmarcVal);
      const pct = pctMatch ? Math.min(100, Math.max(0, parseInt(pctMatch[1], 10))) : 100;
      const hasRua = /\brua\s*=\s*mailto:/i.test(dmarcVal);

      if (policy === 'none') {
        findings.push({
          id: 'dns-dmarc-none',
          code: 'DNS-DMARC-002',
          source: 'dns',
          severity: 'medium',
          title: 'DMARC in monitor-only mode (p=none)',
          observed: dmarcVal,
          impact: 'p=none reports spoofing attempts but does not block or quarantine forged messages.',
          remediation: hasRua
            ? 'After reviewing aggregate reports (rua=), advance the policy to p=quarantine and eventually p=reject.'
            : `Add rua=mailto:dmarc@${dnsDomain} so you receive reports, then advance the policy to p=quarantine and p=reject.`,
          fixCommand: dmarcVal.replace(/\bp\s*=\s*none\b/i, 'p=quarantine'),
        });
      } else if (pct === 0) {
        findings.push({
          id: 'dns-dmarc-pct-zero',
          code: 'DNS-DMARC-003',
          source: 'dns',
          severity: 'high',
          title: 'DMARC policy disabled (pct=0)',
          observed: dmarcVal,
          impact: 'Setting pct=0 tells mail receivers to apply your reject/quarantine policy to 0% of failing emails — effectively monitor-only.',
          remediation: 'Gradually increase pct= (e.g., 10 → 50 → 100) once legitimate senders pass SPF/DKIM.',
          fixCommand: dmarcVal.replace(/\bpct\s*=\s*0\b/i, 'pct=100'),
        });
      } else if (pct < 100) {
        findings.push({
          id: 'dns-dmarc-pct-partial',
          code: 'DNS-DMARC-003',
          source: 'dns',
          severity: 'medium',
          title: `DMARC covers only ${pct}% of mail`,
          observed: dmarcVal,
          impact: `${100 - pct}% of failing spoofed messages are still not quarantined or rejected.`,
          remediation: 'Once reports confirm no legitimate mail is failing, increase pct= to 100 for full enforcement.',
          fixCommand: dmarcVal.replace(/\bpct\s*=\s*\d+/i, 'pct=100'),
        });
      } else {
        passedChecks.push(`DMARC policy enforced (${policy}, 100%) on _dmarc.${dnsDomain}`);
      }
    }

    // 3. Common DKIM selector check (only when domain has mail servers)
    if (effectiveDns.dkimSelectorsFound.length > 0) {
      passedChecks.push(`DKIM selector(s) detected on ${dnsDomain}: ${effectiveDns.dkimSelectorsFound.join(', ')}`);
    } else if (!noMail) {
      findings.push({
        id: 'dns-dkim-not-found',
        code: 'DNS-DKIM-001',
        source: 'dns',
        severity: 'low',
        title: 'No DKIM record found',
        observed: 'Checked default, google, selector1, selector2, k1, s1, s2, zoho',
        impact: 'If DKIM is not enabled, outbound mail cannot be cryptographically verified against tampering. (Custom selectors are not auto-discovered.)',
        remediation: 'Confirm DKIM signing is enabled in your email provider (Google Workspace, Microsoft 365, Zoho, etc.). Ignore if you already use a custom selector.',
      });
    }

    // 4. CAA record (restricts which CAs can issue TLS certificates)
    if (effectiveDns.caa.length > 0) {
      passedChecks.push(`CAA certificate restriction published on ${dnsDomain} (${effectiveDns.caa.length} record(s))`);
    } else {
      findings.push({
        id: 'dns-caa-missing',
        code: 'DNS-CAA-001',
        source: 'dns',
        severity: 'low',
        title: 'No CAA record',
        observed: `No CAA record on ${dnsDomain}`,
        impact: 'Any public Certificate Authority can issue certificates for your domain if validation is ever hijacked.',
        remediation: 'Publish a DNS CAA record listing only your approved CA (e.g., letsencrypt.org or pki.goog).',
        fixCommand: `${dnsDomain}. CAA 0 issue "letsencrypt.org"`,
      });
    }
  }

  // TLS certificate trust / hostname verification check
  if (isHttps && effectiveTlsCertValid === false) {
    findings.push({
      id: 'web-tls-invalid-cert',
      code: 'WEB-TLS-005',
      source: 'tls',
      severity: 'critical',
      title: 'TLS certificate is not trusted',
      observed: effectiveTlsCertError || 'Self-signed, untrusted chain, expired, or hostname mismatch',
      impact: 'Visitors see full-page browser security warnings, API clients fail, and connections are vulnerable to interception.',
      remediation: 'Install a valid certificate issued by a trusted CA matching the exact domain/SAN and include the full intermediate chain.',
    });
  } else if (isHttps && effectiveTlsCertValid === true) {
    passedChecks.push(
      effectiveTlsIssuer
        ? `TLS certificate chain & hostname verified (issuer: ${effectiveTlsIssuer})`
        : 'TLS certificate chain & hostname verified'
    );
  }

  // Plaintext HTTP -> HTTPS redirect verification
  if (isHttps && effectiveHttpRedirect === false) {
    findings.push({
      id: 'web-http-no-redirect',
      code: 'WEB-HTTPS-002',
      source: 'redirects',
      severity: 'high',
      title: 'HTTP does not redirect to HTTPS',
      observed: `http://${hostname}/ returned HTTP 200 instead of 301/302 to https://`,
      impact: 'First-time visitors typing the domain without https:// browse unencrypted until HSTS is cached.',
      remediation: 'Configure a permanent 301 redirect from port 80 (HTTP) to HTTPS for all routes.',
      fixCommand: 'return 301 https://$host$request_uri;',
    });
  } else if (isHttps && effectiveHttpRedirect === true) {
    passedChecks.push('Plaintext http:// redirects to HTTPS');
  }

  // Exposed sensitive/admin paths (read-only HEAD status codes with SPA canary guard)
  for (const hit of effectiveExposedPaths) {
    const isCriticalPath = hit.path === '/.env' || hit.path === '/.git/HEAD';
    findings.push({
      id: `web-exposed-${hit.path.replace(/[^a-z0-9]/gi, '-')}`,
      code: 'WEB-EXP-001',
      source: 'discovery',
      severity: isCriticalPath && hit.status === 200 ? 'critical' : hit.status === 200 ? 'high' : 'low',
      title: `Sensitive path is public: ${hit.path}`,
      observed: `${url}${hit.path} returned HTTP ${hit.status}`,
      impact: isCriticalPath
        ? 'Exposed .env or .git metadata can leak database passwords, API keys, and full source code.'
        : 'Publicly exposed admin/diagnostic paths expand the brute-force and exploit attack surface.',
      remediation: isCriticalPath
        ? 'Block access to dotfiles immediately in web server config and rotate any exposed credentials.'
        : 'Restrict admin/debug pages behind VPN, IP allowlist, or SSO, or remove phpinfo.php from production.',
      fixCommand: 'location ~ /\\.(env|git) { deny all; return 404; }',
    });
  }

  // Outdated server software version check (beyond generic version banner disclosure)
  const serverVersionMatch = /\b(Apache\/2\.[02]|nginx\/1\.(?:1[0-8]|[0-9])\b|PHP\/(?:5|7)\.|IIS\/[678]\.)/i.exec(finalHeaderBlock);
  if (serverVersionMatch) {
    findings.push({
      id: 'web-outdated-server',
      code: 'WEB-SRV-001',
      source: 'headers',
      severity: 'high',
      title: 'Outdated server software exposed',
      observed: serverVersionMatch[1],
      impact: 'End-of-life web server or PHP branches no longer receive security patches and are targeted by automated exploits.',
      remediation: 'Upgrade to a currently supported LTS release (e.g., nginx 1.26+, Apache 2.4.x, PHP 8.2/8.3+) and hide version banners.',
    });
  }

  const webOnlyDeduction = findings
    .filter((f) => f.source !== 'dns')
    .reduce((sum, f) => sum + SEVERITY_DEDUCTION[f.severity], 0);
  const webOnlyScore = Math.max(0, 100 - webOnlyDeduction);
  const webOnlyGrade = scoreToGrade(webOnlyScore);
  const dnsScore = effectiveDns
    ? Math.max(
        0,
        100 -
          findings
            .filter((f) => f.source === 'dns')
            .reduce((sum, f) => sum + SEVERITY_DEDUCTION[f.severity], 0)
      )
    : null;

  const { bySeverity } = summarizeFindings(findings);
  const score = combineWebsiteScores(webOnlyScore, dnsScore);
  const grade = scoreToGrade(score);
  return {
    targetUrl: url,
    hostname,
    isHttps,
    scoringVersion: WEB_SCORING_VERSION,
    score,
    grade,
    webOnlyScore,
    webOnlyGrade,
    dnsScore,
    statusChain,
    finalHeaders: finalHeaderBlock.trim(),
    tlsProtocol: effectiveTlsProtocol || undefined,
    tlsDaysRemaining: effectiveTlsDays,
    tlsCertValid: effectiveTlsCertValid,
    tlsCertError: effectiveTlsCertError || undefined,
    tlsIssuer: effectiveTlsIssuer || undefined,
    httpRedirectsToHttps: effectiveHttpRedirect,
    dns: effectiveDns,
    subdomains: effectiveSubdomains,
    headerResult,
    findings,
    passedChecks,
    bySeverity,
    hardeningSnippets: buildHardeningSnippets(),
  };
}

export function auditGitHubActionsYaml(filePath: string, content: string): ExternalFinding[] {
  const findings: ExternalFinding[] = [];
  const lines = content.split(/\r?\n/);

  // GHA-001: pull_request_target + checkout of PR head
  if (
    /\bpull_request_target\b/.test(content) &&
    /github\.event\.pull_request\.head\.(?:sha|ref)/.test(content)
  ) {
    findings.push({
      id: `gha-pr-target-${filePath}`,
      code: 'GHA-001',
      source: 'workflow',
      severity: 'critical',
      title: 'Dangerous pull_request_target checking out untrusted PR head code',
      observed: filePath,
      impact: 'Fork PRs execute arbitrary code with access to repository secrets and write tokens ("pwn request").',
      remediation: 'Use pull_request instead of pull_request_target, or never check out PR head refs inside privileged workflows.',
    });
  }

  // GHA-002: Script injection via ${{ github.event.* }} in run:
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (t.startsWith('#')) return;
    if (
      /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|commits)\.[^}]*(?:title|body|message|head_ref|name)\s*\}\}/i.test(line)
    ) {
      findings.push({
        id: `gha-inj-${filePath}-${idx + 1}`,
        code: 'GHA-002',
        source: 'workflow',
        severity: 'high',
        title: 'Potential GitHub Actions script injection from untrusted event field',
        observed: `${filePath}:${idx + 1} — ${redactSecrets(t.slice(0, 120))}`,
        impact: 'Malicious PR titles, branch names, or issue comments can execute arbitrary shell commands in CI.',
        remediation: 'Pass event values via env: variables and quote "$VAR" inside run: blocks instead of ${{ ... }} interpolation.',
      });
    }
  });

  // GHA-003: Missing permissions block or write-all
  if (/permissions:\s*write-all/i.test(content)) {
    findings.push({
      id: `gha-perm-write-all-${filePath}`,
      code: 'GHA-003',
      source: 'workflow',
      severity: 'high',
      title: 'Workflow grants overly broad permissions: write-all',
      observed: filePath,
      impact: 'Any compromised step or dependency gains full write access to contents, packages, and deployments.',
      remediation: 'Declare least-privilege top-level permissions (e.g., permissions: { contents: read }).',
      fixCommand: 'permissions:\n  contents: read',
    });
  } else if (!/^\s*permissions:/m.test(content)) {
    findings.push({
      id: `gha-perm-missing-${filePath}`,
      code: 'GHA-003',
      source: 'workflow',
      severity: 'medium',
      title: 'Workflow omits explicit least-privilege permissions: block',
      observed: filePath,
      impact: 'Relies on repository default GITHUB_TOKEN scope, which may allow unintended writes.',
      remediation: 'Add top-level permissions: contents: read and grant write scopes only on jobs that require them.',
      fixCommand: 'permissions:\n  contents: read',
    });
  }

  // GHA-004: Third-party actions pinned to @main / @master
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (t.startsWith('#')) return;
    const m = /uses:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@([^\s#]+)/.exec(t);
    if (!m) return;
    const actionRef = `${m[1]}@${m[2]}`;
    const ref = m[2];
    if (/^(?:main|master|HEAD|latest)$/i.test(ref)) {
      findings.push({
        id: `gha-mutable-${filePath}-${idx + 1}`,
        code: 'GHA-004',
        source: 'workflow',
        severity: 'high',
        title: `Action pinned to mutable branch (${actionRef})`,
        observed: `${filePath}:${idx + 1}`,
        impact: 'Upstream force-pushes or compromised branches execute untrusted code automatically in your CI pipeline.',
        remediation: 'Pin third-party actions to an immutable 40-character commit SHA (or at minimum an explicit release tag).',
      });
    } else if (!/^[0-9a-f]{40}$/i.test(ref)) {
      findings.push({
        id: `gha-tag-pin-${filePath}-${idx + 1}`,
        code: 'GHA-004',
        source: 'workflow',
        severity: 'low',
        title: `Action pinned to tag instead of commit SHA (${actionRef})`,
        observed: `${filePath}:${idx + 1}`,
        impact: 'Git tags can technically be moved upstream if an action maintainer account is compromised.',
        remediation: 'For high-assurance repos, pin uses: to the full 40-character commit SHA with the version tag in a trailing comment.',
      });
    }
  });

  // GHA-005: Remote script piped directly into shell (curl|sh, wget|bash)
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (t.startsWith('#')) return;
    if (/\b(?:curl|wget)\b[^|#\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i.test(t)) {
      findings.push({
        id: `gha-curl-pipe-${filePath}-${idx + 1}`,
        code: 'GHA-005',
        source: 'workflow',
        severity: 'high',
        title: 'Remote script piped directly to shell without checksum verification',
        observed: `${filePath}:${idx + 1} — ${redactSecrets(t.slice(0, 120))}`,
        impact: 'Compromised download endpoints or transient MITM responses execute arbitrary code inside CI runners.',
        remediation: 'Download to a file, verify its SHA-256 checksum (or GPG signature), or install via a pinned action/package.',
      });
    }
  });

  // GHA-006: OIDC id-token: write without environment protection gate
  if (/id-token:\s*write/i.test(content) && !/^\s*environment:/m.test(content)) {
    findings.push({
      id: `gha-oidc-no-env-${filePath}`,
      code: 'GHA-006',
      source: 'workflow',
      severity: 'medium',
      title: 'OIDC id-token: write granted without an explicit environment: gate',
      observed: filePath,
      impact: 'Workflows may mint cloud federation tokens without environment approval or deployment branch restrictions.',
      remediation: 'Scope id-token: write to the specific deploy job and attach a protected environment: with required reviewers.',
    });
  }

  // GHA-007: Missing timeout-minutes on CI jobs
  if (/^\s*jobs:/m.test(content) && !/^\s*timeout-minutes:/m.test(content)) {
    findings.push({
      id: `gha-no-timeout-${filePath}`,
      code: 'GHA-007',
      source: 'workflow',
      severity: 'low',
      title: 'Workflow omits timeout-minutes: (hung jobs default to 6 hours)',
      observed: filePath,
      impact: 'Stalled builds or compromised processes consume runner minutes and delay release queues.',
      remediation: 'Set explicit timeout-minutes: (e.g. 15 or 30) on every job.',
      fixCommand: 'timeout-minutes: 15',
    });
  }

  return findings;
}

export function auditWorkspaceWorkflows(files: LocalFile[]): {
  workflowFiles: LocalFile[];
  findings: ExternalFinding[];
} {
  const workflowFiles = files.filter((f) =>
    /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(f.path.replace(/\\/g, '/'))
  );
  const findings: ExternalFinding[] = [];
  for (const wf of workflowFiles) {
    findings.push(...auditGitHubActionsYaml(wf.path, wf.content));
  }
  return { workflowFiles, findings };
}

export function auditGitHubRepoJson(
  rawJson: string,
  extraWorkflows: { path: string; content: string }[] = []
): GitHubAuditResult {
  const findings: ExternalFinding[] = [];
  const passedChecks: string[] = [];

  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  const repo = typeof parsed.full_name === 'string'
    ? parsed.full_name
    : typeof parsed.repo === 'string'
      ? parsed.repo
      : 'unknown/repo';
  const isPrivate = Boolean(parsed.private);
  const archived = Boolean(parsed.archived);
  const defaultBranch = typeof parsed.default_branch === 'string' ? parsed.default_branch : 'main';

  if (archived) {
    findings.push({
      id: 'gh-archived',
      code: 'GH-ARCH-001',
      source: 'github',
      severity: 'low',
      title: 'Repository is archived (no active patches)',
      observed: repo,
      impact: 'Archived dependencies remain unpatched against newly disclosed CVEs.',
      remediation: 'Confirm no production system still consumes code or packages from this archived repository.',
    });
  }

  // License check for public repos
  const license = parsed.license && typeof parsed.license === 'object'
    ? (parsed.license as Record<string, unknown>).spdx_id
    : parsed.license;
  if (!isPrivate && (!license || license === 'NOASSERTION')) {
    findings.push({
      id: 'gh-license-missing',
      code: 'GH-LIC-001',
      source: 'github',
      severity: 'low',
      title: 'Public repository lacks a clear SPDX license',
      observed: String(license ?? 'None'),
      impact: 'Creates legal ambiguity for enterprise consumers and compliance audits.',
      remediation: 'Add a LICENSE file matching your organization policy (e.g., MIT, Apache-2.0, or proprietary notice).',
    });
  }

  // Security & Analysis settings
  const sec = (parsed.security_and_analysis && typeof parsed.security_and_analysis === 'object')
    ? (parsed.security_and_analysis as Record<string, { status?: string } | undefined>)
    : null;

  if (sec) {
    if (sec.secret_scanning?.status === 'enabled') {
      passedChecks.push('GitHub Secret Scanning enabled');
    } else {
      findings.push({
        id: 'gh-secret-scanning-off',
        code: 'GH-SEC-001',
        source: 'github',
        severity: 'high',
        title: 'GitHub Secret Scanning is disabled or not confirmed',
        observed: sec.secret_scanning?.status ?? 'disabled',
        impact: 'Accidental commits containing cloud tokens or API keys may go undetected.',
        remediation: 'Enable Secret Scanning in Settings → Code security and analysis.',
      });
    }

    if (sec.secret_scanning_push_protection?.status === 'enabled') {
      passedChecks.push('Secret Scanning Push Protection enabled');
    } else {
      findings.push({
        id: 'gh-push-protection-off',
        code: 'GH-SEC-002',
        source: 'github',
        severity: 'high',
        title: 'Secret Scanning Push Protection is disabled',
        observed: sec.secret_scanning_push_protection?.status ?? 'disabled',
        impact: 'Developers can push leaked credentials straight to GitHub before alerts fire.',
        remediation: 'Enable Push Protection so GitHub blocks secret pushes prior to commit acceptance.',
      });
    }

    if (sec.dependabot_security_updates?.status === 'enabled') {
      passedChecks.push('Dependabot Security Updates enabled');
    } else {
      findings.push({
        id: 'gh-dependabot-off',
        code: 'GH-DEP-001',
        source: 'github',
        severity: 'medium',
        title: 'Dependabot Security Updates not enabled',
        observed: sec.dependabot_security_updates?.status ?? 'disabled',
        impact: 'Vulnerable transitive packages do not receive automated security bump PRs.',
        remediation: 'Enable Dependabot alerts and automated security updates in repository settings.',
      });
    }
  } else {
    findings.push({
      id: 'gh-security-metadata-missing',
      code: 'GH-META-001',
      source: 'github',
      severity: 'medium',
      title: 'security_and_analysis metadata unavailable (public/unauthenticated view)',
      observed: 'Not present in JSON',
      impact: 'Cannot verify secret scanning, push protection, or Dependabot status without repo admin token.',
      remediation: 'Re-run comply-os-github-audit.mjs with GITHUB_TOKEN scoped to read repository security metadata.',
    });
  }

  // Branch protection object (optional from script)
  const bp = parsed.branch_protection && typeof parsed.branch_protection === 'object'
    ? (parsed.branch_protection as Record<string, unknown>)
    : null;
  if (bp) {
    if (bp.protected === true) {
      passedChecks.push(`Default branch "${defaultBranch}" is protected`);
      if (bp.required_reviews === 0 || bp.required_reviews === false) {
        findings.push({
          id: 'gh-no-pr-reviews',
          code: 'GH-BP-002',
          source: 'github',
          severity: 'high',
          title: `Default branch "${defaultBranch}" does not require PR reviews`,
          observed: 'required_approving_review_count = 0',
          impact: 'Single-author changes can land straight in production without peer security review.',
          remediation: 'Require at least 1–2 approving reviews (with code owners) before merging.',
        });
      } else if (typeof bp.required_reviews === 'number' && bp.required_reviews >= 1) {
        passedChecks.push(`PR reviews required (${bp.required_reviews})`);
      }
      if (bp.allow_force_pushes === true) {
        findings.push({
          id: 'gh-force-push',
          code: 'GH-BP-003',
          source: 'github',
          severity: 'high',
          title: `Force pushes allowed on "${defaultBranch}"`,
          observed: 'allow_force_pushes = true',
          impact: 'History rewrites destroy audit trails and signed commit provenance.',
          remediation: 'Disable force pushes on the default branch in Branch Protection Rules / Rulesets.',
        });
      }
      if (bp.required_status_checks === false) {
        findings.push({
          id: 'gh-no-status-checks',
          code: 'GH-BP-004',
          source: 'github',
          severity: 'medium',
          title: `Required CI status checks not enforced on "${defaultBranch}"`,
          observed: 'required_status_checks = false',
          impact: 'Failing security/test workflows do not prevent merge to main.',
          remediation: 'Require Comply OS / CI checks to pass before merging pull requests.',
        });
      }
    } else if (bp.protected === false) {
      findings.push({
        id: 'gh-unprotected-branch',
        code: 'GH-BP-001',
        source: 'github',
        severity: 'critical',
        title: `Default branch "${defaultBranch}" has no branch protection`,
        observed: 'protected = false',
        impact: 'Direct pushes, force pushes, and unreviewed changes can alter production code at any time.',
        remediation: 'Enable branch protection or a GitHub Ruleset requiring PR reviews, status checks, and linear history.',
      });
    }
  }

  // Open alerts summary (optional from script)
  if (typeof parsed.open_dependabot_alerts === 'number' && parsed.open_dependabot_alerts > 0) {
    findings.push({
      id: 'gh-open-dependabot',
      code: 'GH-DEP-002',
      source: 'github',
      severity: parsed.open_dependabot_alerts >= 5 ? 'high' : 'medium',
      title: `${parsed.open_dependabot_alerts} open Dependabot security alert(s)`,
      observed: `${parsed.open_dependabot_alerts} open`,
      impact: 'Known vulnerable dependencies remain active in the repository.',
      remediation: 'Triage and merge Dependabot security update PRs starting with Critical/High CVEs.',
    });
  } else if (parsed.open_dependabot_alerts === 0) {
    passedChecks.push('Zero open Dependabot security alerts');
  }

  // Embedded workflows from comply-os-github-audit.mjs or extra passed files
  const embeddedWfs = Array.isArray(parsed.workflows)
    ? (parsed.workflows as { path?: string; content?: string }[])
        .filter((w): w is { path: string; content: string } => typeof w?.path === 'string' && typeof w?.content === 'string')
    : [];
  const allWorkflows = [...embeddedWfs, ...extraWorkflows];
  const seenWf = new Set<string>();
  let workflowsScanned = 0;
  for (const wf of allWorkflows) {
    if (seenWf.has(wf.path)) continue;
    seenWf.add(wf.path);
    workflowsScanned++;
    findings.push(...auditGitHubActionsYaml(wf.path, wf.content));
  }

  const { bySeverity, score, grade } = summarizeFindings(findings);
  return {
    repo,
    score,
    grade,
    visibility: isPrivate ? 'Private' : 'Public',
    defaultBranch,
    findings,
    passedChecks,
    bySeverity,
    workflowsScanned,
  };
}

export function generateWebsiteAuditScript(targetUrl: string): string {
  const safeUrl = JSON.stringify(targetUrl);
  return `#!/usr/bin/env node
/**
 * Comply OS Defensive Live Website Audit Script (comply-os-web-audit.mjs)
 * Performs ONLY passive HTTP HEAD/GET and TLS handshake inspection. Zero exploit probes.
 * Requires Node.js 18+. Zero external dependencies.
 *
 * Usage:
 *   node comply-os-web-audit.mjs ${safeUrl} > website-audit.json
 * Then paste or import website-audit.json into Comply OS -> Website & GitHub Audit.
 */
import tls from 'node:tls';

const targetInput = process.argv[2] || ${safeUrl};
const parsed = new URL(/^https?:\\/\\//i.test(targetInput) ? targetInput : \`https://\${targetInput}\`);

async function inspectTls(hostname, port) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 5000 }, () => {
      const protocol = socket.getProtocol() || '';
      const cert = socket.getPeerCertificate();
      let daysRemaining = null;
      if (cert?.valid_to) {
        daysRemaining = Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86_400_000);
      }
      socket.end();
      resolve({ protocol, daysRemaining });
    });
    socket.on('error', () => resolve({ protocol: '', daysRemaining: null }));
    socket.on('timeout', () => { socket.destroy(); resolve({ protocol: '', daysRemaining: null }); });
  });
}

async function safeGetText(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(5000), redirect: 'follow' });
    if (!res.ok) return '';
    return (await res.text()).slice(0, 8000);
  } catch {
    return '';
  }
}

async function main() {
  const res = await fetch(parsed.toString(), { method: 'GET', redirect: 'follow', signal: AbortSignal.timeout(8000) });
  const headerLines = [\`HTTP/1.1 \${res.status} \${res.statusText}\`];
  res.headers.forEach((value, key) => headerLines.push(\`\${key}: \${value}\`));
  const tlsInfo = parsed.protocol === 'https:'
    ? await inspectTls(parsed.hostname, Number(parsed.port || 443))
    : { protocol: '', daysRemaining: null };
  const securityTxt = await safeGetText(\`\${parsed.origin}/.well-known/security.txt\`);
  const robotsTxt = await safeGetText(\`\${parsed.origin}/robots.txt\`);

  console.log(JSON.stringify({
    tool: 'Comply OS Website Audit',
    targetUrl: parsed.origin,
    checkedAt: new Date().toISOString(),
    rawHeaders: headerLines.join('\\n'),
    tlsProtocol: tlsInfo.protocol,
    tlsDaysRemaining: tlsInfo.daysRemaining,
    securityTxt,
    robotsTxt,
  }, null, 2));
}

main().catch((err) => {
  console.error('Website audit failed:', err.message);
  process.exit(1);
});
`;
}

export function generateGitHubAuditScript(repoSlug: string): string {
  const safeRepo = JSON.stringify(repoSlug);
  return `#!/usr/bin/env node
/**
 * Comply OS Defensive GitHub Repository Audit Script (comply-os-github-audit.mjs)
 * Runs locally using optional GITHUB_TOKEN env var (never uploaded anywhere else).
 * Requires Node.js 18+. Zero external dependencies.
 *
 * Usage:
 *   GITHUB_TOKEN=ghp_... node comply-os-github-audit.mjs ${safeRepo} > github-audit.json
 * Then paste or import github-audit.json into Comply OS -> Website & GitHub Audit.
 */
const repo = process.argv[2] || ${safeRepo};
const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';
const headers = {
  'Accept': 'application/vnd.github+json',
  'User-Agent': 'Comply-OS-Local-Auditor',
  ...(token ? { 'Authorization': \`Bearer \${token}\` } : {}),
};

async function ghGet(path) {
  try {
    const res = await fetch(\`https://api.github.com\${path}\`, { headers, signal: AbortSignal.timeout(8000) });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function main() {
  const meta = await ghGet(\`/repos/\${repo}\`);
  if (!meta) throw new Error(\`Unable to read metadata for \${repo}. Verify repo name and GITHUB_TOKEN permissions.\`);
  const branch = meta.default_branch || 'main';
  const protection = await ghGet(\`/repos/\${repo}/branches/\${encodeURIComponent(branch)}/protection\`);
  const depAlerts = await ghGet(\`/repos/\${repo}/dependabot/alerts?state=open&per_page=100\`);
  const wfDir = await ghGet(\`/repos/\${repo}/contents/.github/workflows\`);
  const workflows = [];
  if (Array.isArray(wfDir)) {
    for (const item of wfDir) {
      if (item?.type === 'file' && /\\.ya?ml$/i.test(item.name) && item.download_url) {
        try {
          const r = await fetch(item.download_url, { headers, signal: AbortSignal.timeout(5000) });
          if (r.ok) workflows.push({ path: item.path, content: await r.text() });
        } catch {}
      }
    }
  }

  console.log(JSON.stringify({
    tool: 'Comply OS GitHub Audit',
    full_name: meta.full_name,
    private: meta.private,
    archived: meta.archived,
    default_branch: branch,
    license: meta.license?.spdx_id ?? null,
    security_and_analysis: meta.security_and_analysis ?? null,
    branch_protection: protection ? {
      protected: true,
      required_reviews: protection.required_pull_request_reviews?.required_approving_review_count ?? 0,
      allow_force_pushes: Boolean(protection.allow_force_pushes?.enabled),
      required_status_checks: Boolean(protection.required_status_checks),
    } : { protected: false },
    open_dependabot_alerts: Array.isArray(depAlerts) ? depAlerts.length : undefined,
    workflows,
    checkedAt: new Date().toISOString(),
  }, null, 2));
}

main().catch((err) => {
  console.error('GitHub audit failed:', err.message);
  process.exit(1);
});
`;
}

export interface PortfolioSiteEntry {
  url: string;
  hostname: string;
  status: 'ok' | 'error';
  error?: string;
  checkedAt: string;
  result?: WebsiteAuditResult;
  rawJson?: string;
}

function csvCell(value: string | number | null | undefined): string {
  const s = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export interface PortfolioGroupSummary {
  totalSites: number;
  scannedSites: number;
  avgScore: number;
  avgWebOnlyScore: number;
  spfIssueCount: number;
  spfMissingCount: number;
  spfDuplicateCount: number;
  spfWeakCount: number;
  dmarcIssueCount: number;
  dmarcMissingCount: number;
  dmarcMonitorCount: number;
  dmarcDuplicateCount: number;
  noMailSites: string[];
  headline: string;
  takeaways: string[];
}

export function buildPortfolioGroupSummary(entries: PortfolioSiteEntry[]): PortfolioGroupSummary {
  const okEntries = entries.filter((e) => e.status === 'ok' && e.result);
  const n = okEntries.length;
  const avgScore = n > 0 ? Math.round(okEntries.reduce((s, e) => s + (e.result?.score ?? 0), 0) / n) : 0;
  const avgWebOnlyScore = n > 0 ? Math.round(okEntries.reduce((s, e) => s + (e.result?.webOnlyScore ?? 0), 0) / n) : 0;

  const spfMissing: string[] = [];
  const spfDuplicate: string[] = [];
  const spfWeak: string[] = [];
  const dmarcMissing: string[] = [];
  const dmarcMonitor: string[] = [];
  const dmarcDuplicate: string[] = [];
  const noMailSites: string[] = [];
  let missingHsts = 0;
  let missingCsp = 0;
  let soonestTls: { host: string; days: number } | null = null;

  for (const e of okEntries) {
    const r = e.result!;
    const spf = classifySpfStatus(r.dns);
    const dmarc = classifyDmarcStatus(r.dns);
    if (r.dns && r.dns.mxCount === 0) noMailSites.push(r.hostname);
    if (spf.state === 'missing') spfMissing.push(r.hostname);
    if (spf.state === 'duplicate') spfDuplicate.push(r.hostname);
    if (spf.state === 'permissive' || spf.state === 'neutral') spfWeak.push(r.hostname);
    if (dmarc.state === 'missing') dmarcMissing.push(r.hostname);
    if (dmarc.state === 'monitor' || dmarc.state === 'partial') dmarcMonitor.push(r.hostname);
    if (dmarc.state === 'duplicate') dmarcDuplicate.push(r.hostname);
    if (r.findings.some((f) => f.id === 'hdr-hsts-missing')) missingHsts++;
    if (r.findings.some((f) => f.id === 'hdr-csp-missing')) missingCsp++;
    if (typeof r.tlsDaysRemaining === 'number' && Number.isFinite(r.tlsDaysRemaining)) {
      if (!soonestTls || r.tlsDaysRemaining < soonestTls.days) {
        soonestTls = { host: r.hostname, days: r.tlsDaysRemaining };
      }
    }
  }

  const spfIssueCount = spfMissing.length + spfDuplicate.length + spfWeak.length;
  const dmarcIssueCount = dmarcMissing.length + dmarcMonitor.length + dmarcDuplicate.length;
  const takeaways: string[] = [];

  if (dmarcMissing.length > 0) {
    const prefix = dmarcMissing.length === n && n > 1 ? `All ${n} of ${n} sites` : `${dmarcMissing.length} of ${n} site(s)`;
    takeaways.push(`${prefix} have no DMARC record (${dmarcMissing.slice(0, 4).join(', ')}${dmarcMissing.length > 4 ? '…' : ''}) — publish DMARC first to stop email spoofing.`);
  }
  if (dmarcDuplicate.length > 0) {
    takeaways.push(`${dmarcDuplicate.length} site(s) have duplicate DMARC records (${dmarcDuplicate.join(', ')}) — invalid per RFC 7489; keep only one.`);
  }
  if (spfDuplicate.length > 0) {
    takeaways.push(`${spfDuplicate.length} site(s) have duplicate SPF records (${spfDuplicate.join(', ')}) — mail servers treat this as a PermError; merge into one record.`);
  }
  if (spfMissing.length > 0) {
    takeaways.push(`${spfMissing.length} of ${n} site(s) lack an SPF record (${spfMissing.slice(0, 4).join(', ')}${spfMissing.length > 4 ? '…' : ''}).`);
  }
  if (noMailSites.length > 0) {
    takeaways.push(`${noMailSites.length} site(s) have no mail server (MX) record (${noMailSites.join(', ')}) — if they send no email, publish "v=spf1 -all" and DMARC "p=reject" instead of mail-provider rules.`);
  }
  if (dmarcMonitor.length > 0) {
    takeaways.push(`${dmarcMonitor.length} site(s) keep DMARC in monitor-only mode (p=none) — plan rollout to p=quarantine / p=reject.`);
  }
  if (missingHsts > 0 || missingCsp > 0) {
    takeaways.push(`Browser hardening gaps: ${missingHsts} site(s) lack HSTS and ${missingCsp} lack Content-Security-Policy.`);
  }
  if (soonestTls && soonestTls.days < 30) {
    takeaways.push(`Soonest TLS certificate expiry: ${soonestTls.days} day(s) on ${soonestTls.host}.`);
  }

  let headline = 'Run a scan across your organisation websites to generate a group summary.';
  if (n > 0) {
    if (dmarcIssueCount === n && n > 1) {
      headline = `All ${n} scanned sites lack an enforced DMARC policy — fix email authentication first across the group.`;
    } else if (spfDuplicate.length > 0) {
      headline = `Priority fix: ${spfDuplicate.length} site(s) have invalid duplicate SPF records (${spfDuplicate.join(', ')}), and ${dmarcIssueCount} of ${n} lack enforced DMARC.`;
    } else if (dmarcIssueCount > 0 || spfIssueCount > 0) {
      headline = `${dmarcIssueCount} of ${n} site(s) have DMARC issues and ${spfIssueCount} of ${n} have SPF issues — address those before minor header tweaks.`;
    } else {
      headline = `All ${n} scanned site(s) pass baseline SPF and DMARC checks — focus next on browser headers and TLS renewal hygiene.`;
    }
  }

  return {
    totalSites: entries.length,
    scannedSites: n,
    avgScore,
    avgWebOnlyScore,
    spfIssueCount,
    spfMissingCount: spfMissing.length,
    spfDuplicateCount: spfDuplicate.length,
    spfWeakCount: spfWeak.length,
    dmarcIssueCount,
    dmarcMissingCount: dmarcMissing.length,
    dmarcMonitorCount: dmarcMonitor.length,
    dmarcDuplicateCount: dmarcDuplicate.length,
    noMailSites,
    headline,
    takeaways,
  };
}

export function exportPortfolioCsv(entries: PortfolioSiteEntry[]): string {
  const header = [
    'URL',
    'Hostname',
    'Status',
    'Scoring_Version',
    'Combined_Grade',
    'Combined_Score',
    'Web_Only_Score',
    'DNS_Score',
    'Critical',
    'High',
    'Medium',
    'Low',
    'MX_Count',
    'SPF_Status',
    'DMARC_Status',
    'CAA_Status',
    'TLS_Days_Remaining',
    'Checked_At',
    'Rule_Codes',
    'DPDP_Rule_6_Controls',
    'Scope_Note',
  ].join(',');

  const rows = entries.map((e) => {
    if (e.status !== 'ok' || !e.result) {
      return [
        csvCell(e.url),
        csvCell(e.hostname),
        csvCell('error'),
        csvCell(WEB_SCORING_VERSION),
        csvCell('—'),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(''),
        csvCell(e.checkedAt),
        csvCell(e.error ?? 'Scan failed'),
        csvCell(''),
        csvCell(FREE_WEBSITE_SCAN_SCOPE),
      ].join(',');
    }
    const r = e.result;
    const spfState = classifySpfStatus(r.dns).label;
    const dmarcState = classifyDmarcStatus(r.dns).label;
    const caaState = !r.dns ? 'n/a' : r.dns.caa.length > 0 ? 'Present' : 'Missing';
    const codes = Array.from(new Set(r.findings.map((f) => f.code).filter(Boolean))).join('; ');
    const dpdp = Array.from(new Set(r.findings.map((f) => mapRuleCodeToFrameworks(f.code).dpdpRule6))).join('; ');
    return [
      csvCell(r.targetUrl),
      csvCell(r.hostname),
      csvCell('ok'),
      csvCell(r.scoringVersion),
      csvCell(r.grade),
      csvCell(r.score),
      csvCell(r.webOnlyScore),
      csvCell(r.dnsScore ?? ''),
      csvCell(r.bySeverity.critical),
      csvCell(r.bySeverity.high),
      csvCell(r.bySeverity.medium),
      csvCell(r.bySeverity.low),
      csvCell(r.dns?.mxCount ?? ''),
      csvCell(spfState),
      csvCell(dmarcState),
      csvCell(caaState),
      csvCell(r.tlsDaysRemaining ?? ''),
      csvCell(e.checkedAt),
      csvCell(codes),
      csvCell(dpdp),
      csvCell(FREE_WEBSITE_SCAN_SCOPE),
    ].join(',');
  });

  return [header, ...rows].join('\n');
}

export function exportPortfolioMarkdown(entries: PortfolioSiteEntry[]): string {
  const gs = buildPortfolioGroupSummary(entries);
  const lines = [
    '# Comply OS — Organisation Multi-Site Security Report',
    '',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Scoring Version:** \`${WEB_SCORING_VERSION}\` (Headers + TLS + Email DNS)`,
    `- **Sites Scanned:** ${gs.scannedSites} of ${gs.totalSites}`,
    `- **Average Combined Score:** ${gs.scannedSites > 0 ? `${scoreToGrade(gs.avgScore)} (${gs.avgScore}/100)` : '—'}`,
    `- **Average Web Headers & TLS Score:** ${gs.scannedSites > 0 ? `${scoreToGrade(gs.avgWebOnlyScore)} (${gs.avgWebOnlyScore}/100)` : '—'}`,
    `- **SPF Issues:** ${gs.spfIssueCount} of ${gs.scannedSites} site(s) (${gs.spfMissingCount} missing, ${gs.spfDuplicateCount} duplicate, ${gs.spfWeakCount} weak)`,
    `- **DMARC Issues:** ${gs.dmarcIssueCount} of ${gs.scannedSites} site(s) (${gs.dmarcMissingCount} missing, ${gs.dmarcMonitorCount} p=none, ${gs.dmarcDuplicateCount} duplicate)`,
    `- **Scope:** ${FREE_WEBSITE_SCAN_SCOPE}`,
    `- **Limitations:** ${FREE_WEBSITE_SCAN_LIMITATIONS}`,
    '',
    '## Group Summary',
    '',
    `**${gs.headline}**`,
    '',
    ...gs.takeaways.map((t) => `- ${t}`),
    '',
    '## Site Breakdown',
    '',
    '| Site | Combined | Web/TLS | DNS | MX | SPF | DMARC | TLS Days |',
    '| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
    ...entries.map((e) => {
      if (e.status !== 'ok' || !e.result) {
        return `| ${e.hostname} | Error | — | — | — | — | — | — |`;
      }
      const r = e.result;
      const spf = classifySpfStatus(r.dns).label;
      const dmarc = classifyDmarcStatus(r.dns).label;
      const mxLabel = !r.dns ? '—' : r.dns.mxCount === 0 ? 'None' : String(r.dns.mxCount);
      return `| ${r.hostname} | **${r.grade}** (${r.score}) | ${r.webOnlyGrade} (${r.webOnlyScore}) | ${r.dnsScore ?? '—'} | ${mxLabel} | ${spf} | ${dmarc} | ${r.tlsDaysRemaining ?? '—'} |`;
    }),
  ];
  return lines.join('\n');
}

export function exportWebsiteAuditMarkdown(result: WebsiteAuditResult): string {
  const lines = [
    `# Comply OS Passive Website Audit: ${result.hostname}`,
    '',
    `- **Target URL:** ${result.targetUrl}`,
    `- **Scoring Version:** \`${result.scoringVersion}\` (Headers + TLS + Email DNS)`,
    `- **Combined Grade:** ${result.grade} (${result.score}/100)`,
    `- **Headers & TLS Sub-Score:** ${result.webOnlyGrade} (${result.webOnlyScore}/100)`,
    ...(result.dnsScore !== null ? [`- **Email DNS Sub-Score:** ${result.dnsScore}/100`] : []),
    `- **Scope:** ${FREE_WEBSITE_SCAN_SCOPE}`,
    `- **Limitations:** ${FREE_WEBSITE_SCAN_LIMITATIONS}`,
    `- **Findings:** ${result.findings.length} (Critical: ${result.bySeverity.critical}, High: ${result.bySeverity.high}, Medium: ${result.bySeverity.medium}, Low: ${result.bySeverity.low})`,
    '',
    '## Findings',
    '',
    ...(result.findings.length === 0
      ? ['No passive header, TLS, or email DNS issues detected in this snapshot.']
      : result.findings.map((f) => {
          const fw = mapRuleCodeToFrameworks(f.code);
          return `- **[${f.severity.toUpperCase()}]${f.code ? ` \`${f.code}\`` : ''} ${f.title}** (${f.source})\n  - DPDP Rules Mapping: ${fw.dpdpRule6}\n  - Observed: \`${redactSecrets(f.observed)}\`\n  - Fix: ${f.remediation}`;
        })),
    '',
    '## Passed Checks',
    ...result.passedChecks.map((p) => `- ${p}`),
  ];
  return lines.join('\n');
}

export function exportWebsiteAuditJson(result: WebsiteAuditResult): string {
  return JSON.stringify(
    {
      schemaVersion: '1.14.0',
      scoringVersion: result.scoringVersion,
      tool: 'Comply OS Website Audit',
      exportedAt: new Date().toISOString(),
      targetUrl: result.targetUrl,
      hostname: result.hostname,
      isHttps: result.isHttps,
      score: result.score,
      grade: result.grade,
      webOnlyScore: result.webOnlyScore,
      webOnlyGrade: result.webOnlyGrade,
      dnsScore: result.dnsScore,
      scope: FREE_WEBSITE_SCAN_SCOPE,
      limitations: FREE_WEBSITE_SCAN_LIMITATIONS,
      statusChain: result.statusChain,
      tlsProtocol: result.tlsProtocol ?? null,
      tlsDaysRemaining: result.tlsDaysRemaining ?? null,
      tlsCertValid: result.tlsCertValid ?? null,
      tlsIssuer: result.tlsIssuer ?? null,
      httpRedirectsToHttps: result.httpRedirectsToHttps ?? null,
      dns: result.dns ?? null,
      bySeverity: result.bySeverity,
      findings: result.findings.map((f) => ({
        ...f,
        observed: redactSecrets(f.observed),
        frameworks: mapRuleCodeToFrameworks(f.code),
      })),
      passedChecks: result.passedChecks,
    },
    null,
    2
  );
}

export function exportGitHubAuditMarkdown(result: GitHubAuditResult): string {
  const lines = [
    `# Comply OS GitHub Repository Audit: ${result.repo}`,
    '',
    `- **Visibility:** ${result.visibility}`,
    `- **Default Branch:** ${result.defaultBranch}`,
    `- **Workflows Inspected:** ${result.workflowsScanned}`,
    `- **Grade:** ${result.grade} (${result.score}/100)`,
    `- **Findings:** ${result.findings.length} (Critical: ${result.bySeverity.critical}, High: ${result.bySeverity.high}, Medium: ${result.bySeverity.medium}, Low: ${result.bySeverity.low})`,
    '',
    '## Findings',
    '',
    ...(result.findings.length === 0
      ? ['No governance or workflow issues detected.']
      : result.findings.map((f) => {
          const fw = mapRuleCodeToFrameworks(f.code);
          return `- **[${f.severity.toUpperCase()}]${f.code ? ` \`${f.code}\`` : ''} ${f.title}** (${f.source})\n  - DPDP Rules Mapping: ${fw.dpdpRule6}\n  - Observed: \`${redactSecrets(f.observed)}\`\n  - Fix: ${f.remediation}`;
        })),
    '',
    '## Passed Checks',
    ...result.passedChecks.map((p) => `- ${p}`),
  ];
  return lines.join('\n');
}

export function exportGitHubAuditJson(result: GitHubAuditResult): string {
  return JSON.stringify(
    {
      schemaVersion: '1.12.0',
      tool: 'Comply OS GitHub Audit',
      exportedAt: new Date().toISOString(),
      repo: result.repo,
      visibility: result.visibility,
      defaultBranch: result.defaultBranch,
      workflowsScanned: result.workflowsScanned,
      score: result.score,
      grade: result.grade,
      bySeverity: result.bySeverity,
      findings: result.findings.map((f) => ({
        ...f,
        observed: redactSecrets(f.observed),
        frameworks: mapRuleCodeToFrameworks(f.code),
      })),
      passedChecks: result.passedChecks,
    },
    null,
    2
  );
}

export function exportUnifiedInfoSecDossierMarkdown(params: {
  codeReport: {
    projectName: string;
    sourceType?: string;
    summary: {
      totalFilesScanned: number;
      activeFindings: number;
      suppressedFindings: number;
      bySeverity: Record<FindingSeverity, number>;
    };
  };
  websiteResult: WebsiteAuditResult;
  githubResult: GitHubAuditResult | null;
  isWebSample?: boolean;
  isGhSample?: boolean;
}): string {
  const { codeReport, websiteResult, githubResult, isWebSample, isGhSample } = params;
  const isCodeSample = codeReport.sourceType === 'sample';
  const codeDeduction =
    codeReport.summary.bySeverity.critical * 20 +
    codeReport.summary.bySeverity.high * 8 +
    codeReport.summary.bySeverity.medium * 3 +
    codeReport.summary.bySeverity.low;
  const codeScore = Math.max(0, 100 - codeDeduction);
  const codeGrade = scoreToGrade(codeScore);
  const lines = [
    `# Comply OS Product Security & InfoSec Audit Dossier`,
    '',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Website Scan Scope:** ${FREE_WEBSITE_SCAN_SCOPE}`,
    `- **Limitations:** ${FREE_WEBSITE_SCAN_LIMITATIONS}`,
    '',
    '## Executive 3-Pillar Scorecard',
    '',
    '| Pillar | Target | Grade | Score | Critical | High | Medium | Low |',
    '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
    isCodeSample
      ? `| **Source Code** | Not scanned yet (sample demo hidden) | — | — | — | — | — | — |`
      : `| **Source Code** | ${codeReport.projectName} (${codeReport.summary.totalFilesScanned} files) | **${codeGrade}** | ${codeScore}/100 | ${codeReport.summary.bySeverity.critical} | ${codeReport.summary.bySeverity.high} | ${codeReport.summary.bySeverity.medium} | ${codeReport.summary.bySeverity.low} |`,
    isWebSample
      ? `| **Live Website** | Not scanned yet (sample demo hidden) | — | — | — | — | — | — |`
      : `| **Live Website** | ${websiteResult.hostname} | **${websiteResult.grade}** | ${websiteResult.score}/100 | ${websiteResult.bySeverity.critical} | ${websiteResult.bySeverity.high} | ${websiteResult.bySeverity.medium} | ${websiteResult.bySeverity.low} |`,
    githubResult && !isGhSample
      ? `| **GitHub / CI** | ${githubResult.repo} | **${githubResult.grade}** | ${githubResult.score}/100 | ${githubResult.bySeverity.critical} | ${githubResult.bySeverity.high} | ${githubResult.bySeverity.medium} | ${githubResult.bySeverity.low} |`
      : `| **GitHub / CI** | Not scanned yet | — | — | — | — | — | — |`,
    '',
    '---',
    '',
    exportWebsiteAuditMarkdown(websiteResult),
    ...(githubResult && !isGhSample ? ['', '---', '', exportGitHubAuditMarkdown(githubResult)] : []),
  ];
  return lines.join('\n');
}

export const SAMPLE_WEBSITE_SNAPSHOT = JSON.stringify(
  {
    tool: 'Comply OS Website Audit',
    targetUrl: 'https://portal.example-corp.internal',
    checkedAt: '2026-12-23T12:00:00.000Z',
    rawHeaders: `HTTP/1.1 301 Moved Permanently
Location: https://portal.example-corp.internal/

HTTP/2 200 OK
Server: nginx/1.18.0
X-Powered-By: Express
Content-Type: text/html; charset=utf-8
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Set-Cookie: session_id=redacted; Path=/
Cache-Control: public, max-age=600`,
    tlsProtocol: 'TLSv1.3',
    tlsDaysRemaining: 12,
    securityTxt: 'Contact: mailto:security@example-corp.internal\nExpires: 2024-01-01T00:00:00.000Z',
    robotsTxt: 'User-agent: *\nDisallow: /admin/\nDisallow: /internal/debug',
  },
  null,
  2
);

export const SAMPLE_GITHUB_AUDIT_JSON = JSON.stringify(
  {
    tool: 'Comply OS GitHub Audit',
    full_name: 'acme-corp/payments-gateway',
    private: false,
    archived: false,
    default_branch: 'main',
    license: null,
    security_and_analysis: {
      secret_scanning: { status: 'enabled' },
      secret_scanning_push_protection: { status: 'disabled' },
      dependabot_security_updates: { status: 'disabled' },
    },
    branch_protection: {
      protected: true,
      required_reviews: 0,
      allow_force_pushes: true,
      required_status_checks: false,
    },
    open_dependabot_alerts: 6,
    workflows: [
      {
        path: '.github/workflows/ci.yml',
        content: `name: CI
on: [pull_request_target]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "PR title: \${{ github.event.pull_request.title }}"`,
      },
    ],
  },
  null,
  2
);

export const SAMPLE_WORKFLOW_YAML = `name: Release Pipeline
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: some-org/deploy-action@main
      - run: echo "Deploying \${{ github.event.head_commit.message }}"`;
