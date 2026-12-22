export type FindingCategory = 'security' | 'disruption';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export type GateVerdict = 'pass' | 'warn' | 'block';

export interface LocalFile {
  path: string;
  content: string;
  sizeBytes?: number;
}

export interface AuditRule {
  id: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  cweOrPattern: string;
  summary: string;
  blastRadius: string;
  remediation: string;
  safeExample: string;
  fileExtensions?: string[];
  fileNamePatterns?: RegExp[];
  match: (file: LocalFile, lines: string[]) => RuleMatch[];
}

export interface RuleMatch {
  line: number;
  column: number;
  snippet: string;
  detail?: string;
}

export interface AuditFinding {
  id: string;
  fingerprint: string;
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  cweOrPattern: string;
  filePath: string;
  line: number;
  column: number;
  snippet: string;
  rawLine?: string;
  contextBefore: string[];
  contextAfter: string[];
  summary: string;
  blastRadius: string;
  remediation: string;
  safeExample: string;
  detail?: string;
  suppressed?: boolean;
  suppressionReason?: string;
  suppressionOwner?: string;
  suppressionExpiresAt?: string;
  suppressionExpired?: boolean;
}

export interface SkippedFileInfo {
  path: string;
  reason: 'ignored' | 'binary' | 'too_large' | 'limit';
}

export interface SuppressionEntry {
  fingerprint: string;
  ruleId: string;
  filePath: string;
  reason: string;
  owner?: string;
  expiresAt?: string;
  createdAt: string;
}

export interface CustomRuleDefinition {
  id: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  pattern: string;
  caseInsensitive?: boolean;
  fileExtensions?: string[];
  remediation: string;
  cweOrPattern?: string;
}

export interface AuditPolicy {
  disabledRuleIds: string[];
  blockOnNewCritical: boolean;
  blockOnNewHighSecurity: boolean;
  blockOnNewHighDisruption: boolean;
  maxTotalCritical: number;
  maxTotalHigh: number;
  requireRollbackGuard: boolean;
  customRules?: CustomRuleDefinition[];
}

export interface AuditSummary {
  totalFilesScanned: number;
  totalLinesScanned: number;
  activeFindings: number;
  suppressedFindings: number;
  bySeverity: Record<FindingSeverity, number>;
  byCategory: Record<FindingCategory, number>;
  durationMs: number;
}

export interface AuditReport {
  id: string;
  projectName: string;
  sourceType: 'folder' | 'files' | 'paste' | 'sample';
  createdAt: string;
  findings: AuditFinding[];
  summary: AuditSummary;
  files: LocalFile[];
}

export interface RolloutDiffResult {
  id: string;
  baselineName: string;
  candidateName: string;
  createdAt: string;
  verdict: GateVerdict;
  reasons: string[];
  introduced: AuditFinding[];
  resolved: AuditFinding[];
  carriedOver: AuditFinding[];
  filesChanged: number;
  filesAdded: number;
  filesRemoved: number;
  baselineSummary: AuditSummary;
  candidateSummary: AuditSummary;
}

export interface HistoryRecord {
  id: string;
  kind: 'baseline' | 'rollout';
  title: string;
  subtitle: string;
  createdAt: string;
  verdict: GateVerdict;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  filesScanned: number;
  introducedCount?: number;
  resolvedCount?: number;
  report?: AuditReport;
  rollout?: RolloutDiffResult;
}
