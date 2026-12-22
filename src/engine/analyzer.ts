import { BUILTIN_RULES, DEFAULT_POLICY, compileCustomRules } from './rules';
import type {
  AuditFinding,
  AuditPolicy,
  AuditReport,
  AuditRule,
  AuditSummary,
  FindingCategory,
  FindingSeverity,
  LocalFile,
  SuppressionEntry,
} from './types';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
]);

const IGNORED_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
]);

const BINARY_EXTENSIONS = [
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pdf',
  '.zip',
  '.gz',
  '.tar',
  '.woff',
  '.woff2',
  '.ttf',
  '.mp4',
  '.webm',
  '.mp3',
  '.exe',
  '.dll',
  '.so',
];

export const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function shouldSkipFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/').toLowerCase();
  const segments = normalized.split('/').filter(Boolean);
  if (segments.length === 0) return false;
  const isTrailingSlash = normalized.endsWith('/');
  const dirSegments = isTrailingSlash ? segments : segments.slice(0, -1);
  if (dirSegments.some((seg) => IGNORED_DIRECTORIES.has(seg))) {
    return true;
  }
  if (!isTrailingSlash) {
    const fileName = segments[segments.length - 1];
    if (IGNORED_FILENAMES.has(fileName)) {
      return true;
    }
    if (BINARY_EXTENSIONS.some((ext) => fileName.endsWith(ext))) {
      return true;
    }
  }
  return false;
}

function getExtension(filePath: string): string {
  const base = filePath.split('/').pop() ?? filePath;
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot).toLowerCase() : '';
}

function ruleAppliesToFile(rule: AuditRule, filePath: string): boolean {
  if (!rule.fileExtensions && !rule.fileNamePatterns) {
    return true;
  }
  const ext = getExtension(filePath);
  const extMatch = rule.fileExtensions ? rule.fileExtensions.includes(ext) : false;
  const nameMatch = rule.fileNamePatterns
    ? rule.fileNamePatterns.some((re) => re.test(filePath))
    : false;
  return extMatch || nameMatch;
}

/**
 * Deterministic fingerprint so identical findings match across baseline and candidate builds
 * even if line numbers shift slightly during a feature rollout.
 */
export function computeFindingFingerprint(
  ruleId: string,
  filePath: string,
  snippet: string,
  detail?: string
): string {
  const normalizedPath = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  const normalizedSnippet = snippet.replace(/\s+/g, ' ').trim().slice(0, 120);
  const normalizedDetail = detail ? detail.replace(/\s+/g, ' ').trim().slice(0, 80) : '';
  const input = `${ruleId}::${normalizedPath}::${normalizedSnippet}::${normalizedDetail}`;
  let hash = 2166136261;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `fp_${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

export function isSuppressionExpired(
  entry: SuppressionEntry,
  nowMs: number = Date.now()
): boolean {
  if (!entry.expiresAt) return false;
  const dateStr = /^\d{4}-\d{2}-\d{2}$/.test(entry.expiresAt)
    ? `${entry.expiresAt}T23:59:59.999Z`
    : entry.expiresAt;
  const parsed = Date.parse(dateStr);
  if (Number.isNaN(parsed)) return false;
  return parsed < nowMs;
}

export interface ScanOptions {
  projectName: string;
  sourceType: AuditReport['sourceType'];
  policy?: AuditPolicy;
  suppressions?: SuppressionEntry[];
  rules?: AuditRule[];
}

export function runLocalAudit(
  files: LocalFile[],
  options: ScanOptions
): AuditReport {
  const start = Date.now();
  const policy = options.policy ?? DEFAULT_POLICY;
  const suppressions = options.suppressions ?? [];
  const customRules = options.rules ? [] : compileCustomRules(policy.customRules);
  const rules = [...(options.rules ?? BUILTIN_RULES), ...customRules].filter(
    (rule) => !policy.disabledRuleIds.includes(rule.id)
  );

  const suppressionMap = new Map<string, SuppressionEntry>();
  for (const s of suppressions) {
    suppressionMap.set(s.fingerprint, s);
  }

  const scannableFiles = files.filter((f) => !shouldSkipFile(f.path));
  const findings: AuditFinding[] = [];
  const seenIds = new Map<string, number>();
  let totalLinesScanned = 0;

  for (const file of scannableFiles) {
    const lines = file.content.split(/\r?\n/);
    totalLinesScanned += lines.length;

    for (const rule of rules) {
      if (!ruleAppliesToFile(rule, file.path)) {
        continue;
      }
      const matches = rule.match(file, lines);
      for (const m of matches) {
        const fingerprint = computeFindingFingerprint(
          rule.id,
          file.path,
          m.snippet,
          m.detail
        );
        const suppression = suppressionMap.get(fingerprint);
        const expired = suppression ? isSuppressionExpired(suppression, start) : false;
        const lineIdx = Math.max(0, m.line - 1);
        const contextBefore = lines.slice(Math.max(0, lineIdx - 2), lineIdx);
        const contextAfter = lines.slice(lineIdx + 1, Math.min(lines.length, lineIdx + 3));

        const baseId = `${fingerprint}_${m.line}`;
        const count = seenIds.get(baseId) ?? 0;
        seenIds.set(baseId, count + 1);
        const uniqueId = count === 0 ? baseId : `${baseId}_${count}`;

        findings.push({
          id: uniqueId,
          fingerprint,
          ruleId: rule.id,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          cweOrPattern: rule.cweOrPattern,
          filePath: file.path,
          line: m.line,
          column: m.column,
          snippet: m.snippet,
          rawLine: lines[lineIdx] ?? m.snippet,
          contextBefore,
          contextAfter,
          summary: rule.summary,
          blastRadius: rule.blastRadius,
          remediation: rule.remediation,
          safeExample: rule.safeExample,
          detail: m.detail,
          suppressed: Boolean(suppression) && !expired,
          suppressionReason: suppression?.reason,
          suppressionOwner: suppression?.owner,
          suppressionExpiresAt: suppression?.expiresAt,
          suppressionExpired: expired || undefined,
        });
      }
    }
  }

  findings.sort((a, b) => {
    if (Boolean(a.suppressed) !== Boolean(b.suppressed)) {
      return a.suppressed ? 1 : -1;
    }
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.filePath !== b.filePath) return a.filePath.localeCompare(b.filePath);
    return a.line - b.line;
  });

  const summary = summarizeFindings(
    findings,
    scannableFiles.length,
    totalLinesScanned,
    Math.max(1, Date.now() - start)
  );

  return {
    id: `audit_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    projectName: options.projectName,
    sourceType: options.sourceType,
    createdAt: new Date().toISOString(),
    findings,
    summary,
    files: scannableFiles,
  };
}

export function summarizeFindings(
  findings: AuditFinding[],
  totalFilesScanned: number,
  totalLinesScanned: number,
  durationMs: number
): AuditSummary {
  const bySeverity: Record<FindingSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const byCategory: Record<FindingCategory, number> = {
    security: 0,
    disruption: 0,
  };

  let activeFindings = 0;
  let suppressedFindings = 0;

  for (const finding of findings) {
    if (finding.suppressed) {
      suppressedFindings++;
      continue;
    }
    activeFindings++;
    bySeverity[finding.severity]++;
    byCategory[finding.category]++;
  }

  return {
    totalFilesScanned,
    totalLinesScanned,
    activeFindings,
    suppressedFindings,
    bySeverity,
    byCategory,
    durationMs,
  };
}

export function applySuppressionsToReport(
  report: AuditReport,
  suppressions: SuppressionEntry[]
): AuditReport {
  const nowMs = Date.now();
  const map = new Map(suppressions.map((s) => [s.fingerprint, s]));
  const updatedFindings = report.findings
    .map((f) => {
      const sup = map.get(f.fingerprint);
      const expired = sup ? isSuppressionExpired(sup, nowMs) : false;
      return {
        ...f,
        suppressed: Boolean(sup) && !expired,
        suppressionReason: sup?.reason,
        suppressionOwner: sup?.owner,
        suppressionExpiresAt: sup?.expiresAt,
        suppressionExpired: expired || undefined,
      };
    })
    .sort((a, b) => {
      if (Boolean(a.suppressed) !== Boolean(b.suppressed)) {
        return a.suppressed ? 1 : -1;
      }
      const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      if (sevDiff !== 0) return sevDiff;
      if (a.filePath !== b.filePath) return a.filePath.localeCompare(b.filePath);
      return a.line - b.line;
    });

  return {
    ...report,
    findings: updatedFindings,
    summary: summarizeFindings(
      updatedFindings,
      report.summary.totalFilesScanned,
      report.summary.totalLinesScanned,
      report.summary.durationMs
    ),
  };
}
