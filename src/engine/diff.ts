import { DEFAULT_POLICY } from './rules';
import { SEVERITY_ORDER } from './analyzer';
import type {
  AuditFinding,
  AuditPolicy,
  AuditReport,
  GateVerdict,
  RolloutDiffResult,
} from './types';

function activeByFingerprint(findings: AuditFinding[]): Map<string, AuditFinding[]> {
  const map = new Map<string, AuditFinding[]>();
  for (const f of findings) {
    if (f.suppressed) continue;
    const list = map.get(f.fingerprint) ?? [];
    list.push(f);
    map.set(f.fingerprint, list);
  }
  return map;
}

export function evaluateFeatureRollout(
  baseline: AuditReport,
  candidate: AuditReport,
  policy: AuditPolicy = DEFAULT_POLICY
): RolloutDiffResult {
  const baseMap = activeByFingerprint(baseline.findings);
  const candMap = activeByFingerprint(candidate.findings);

  const introduced: AuditFinding[] = [];
  const carriedOver: AuditFinding[] = [];
  const resolved: AuditFinding[] = [];

  for (const [fp, candList] of candMap.entries()) {
    const baseList = baseMap.get(fp) ?? [];
    const matchedCount = Math.min(baseList.length, candList.length);
    for (let i = 0; i < matchedCount; i++) {
      carriedOver.push(candList[i]);
    }
    for (let i = matchedCount; i < candList.length; i++) {
      introduced.push(candList[i]);
    }
  }

  for (const [fp, baseList] of baseMap.entries()) {
    const candList = candMap.get(fp) ?? [];
    if (baseList.length > candList.length) {
      for (let i = candList.length; i < baseList.length; i++) {
        resolved.push(baseList[i]);
      }
    }
  }

  const sortFindings = (arr: AuditFinding[]) =>
    arr.sort((a, b) => {
      const s = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      if (s !== 0) return s;
      if (a.filePath !== b.filePath) return a.filePath.localeCompare(b.filePath);
      return a.line - b.line;
    });

  sortFindings(introduced);
  sortFindings(resolved);
  sortFindings(carriedOver);

  // Compute file diff statistics
  const baseFileMap = new Map(baseline.files.map((f) => [f.path, f.content]));
  const candFileMap = new Map(candidate.files.map((f) => [f.path, f.content]));
  let filesAdded = 0;
  let filesChanged = 0;
  let filesRemoved = 0;

  for (const [path, content] of candFileMap.entries()) {
    if (!baseFileMap.has(path)) {
      filesAdded++;
    } else if (baseFileMap.get(path) !== content) {
      filesChanged++;
    }
  }
  for (const path of baseFileMap.keys()) {
    if (!candFileMap.has(path)) {
      filesRemoved++;
    }
  }

  // Evaluate policy gate verdict
  const blockingReasons: string[] = [];
  const warningReasons: string[] = [];

  const newCriticals = introduced.filter((f) => f.severity === 'critical');
  const newHighSec = introduced.filter(
    (f) => f.severity === 'high' && f.category === 'security'
  );
  const newHighRel = introduced.filter(
    (f) => f.severity === 'high' && f.category === 'disruption'
  );
  const newMedOrLow = introduced.filter(
    (f) => f.severity === 'medium' || f.severity === 'low'
  );

  if (policy.blockOnNewCritical && newCriticals.length > 0) {
    blockingReasons.push(
      `Rollout introduces ${newCriticals.length} new Critical ${newCriticals.length === 1 ? 'risk' : 'risks'} (${newCriticals.map((f) => f.ruleId).join(', ')}).`
    );
  }
  if (policy.blockOnNewHighSecurity && newHighSec.length > 0) {
    blockingReasons.push(
      `Rollout introduces ${newHighSec.length} new High-severity security ${newHighSec.length === 1 ? 'vulnerability' : 'vulnerabilities'}.`
    );
  }
  if (policy.blockOnNewHighDisruption && newHighRel.length > 0) {
    blockingReasons.push(
      `Rollout introduces ${newHighRel.length} new High-severity service disruption ${newHighRel.length === 1 ? 'hazard' : 'hazards'}.`
    );
  }
  const destructiveMigrations = introduced.filter((f) => f.ruleId === 'REL-004');
  if (policy.requireRollbackGuard && destructiveMigrations.length > 0) {
    blockingReasons.push(
      `Rollback guard policy blocks ${destructiveMigrations.length} irreversible schema ${destructiveMigrations.length === 1 ? 'migration' : 'migrations'} (REL-004).`
    );
  }
  if (candidate.summary.bySeverity.critical > policy.maxTotalCritical) {
    blockingReasons.push(
      `Total Critical findings (${candidate.summary.bySeverity.critical}) exceeds local policy ceiling (${policy.maxTotalCritical}).`
    );
  }
  if (candidate.summary.bySeverity.high > policy.maxTotalHigh) {
    warningReasons.push(
      `Total High findings (${candidate.summary.bySeverity.high}) exceeds policy target (${policy.maxTotalHigh}).`
    );
  }
  if (newMedOrLow.length > 0) {
    warningReasons.push(
      `Rollout introduces ${newMedOrLow.length} Medium/Low advisory ${newMedOrLow.length === 1 ? 'finding' : 'findings'}.`
    );
  }

  let verdict: GateVerdict = 'pass';
  const reasons: string[] = [];

  if (blockingReasons.length > 0) {
    verdict = 'block';
    reasons.push(...blockingReasons, ...warningReasons);
  } else if (warningReasons.length > 0) {
    verdict = 'warn';
    reasons.push(...warningReasons);
  } else {
    verdict = 'pass';
    reasons.push(
      resolved.length > 0
        ? `Zero new blocking risks introduced and ${resolved.length} baseline ${resolved.length === 1 ? 'issue' : 'issues'} resolved.`
        : 'All local security and outage resilience checks passed with zero new risks.'
    );
  }

  return {
    id: `rollout_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    baselineName: baseline.projectName,
    candidateName: candidate.projectName,
    createdAt: new Date().toISOString(),
    verdict,
    reasons,
    introduced,
    resolved,
    carriedOver,
    filesChanged,
    filesAdded,
    filesRemoved,
    baselineSummary: baseline.summary,
    candidateSummary: candidate.summary,
  };
}
