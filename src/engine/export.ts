import type { AuditPolicy, AuditReport, RolloutDiffResult } from './types';

export function exportAuditMarkdown(report: AuditReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const lines: string[] = [
    `# Comply OS Audit Report: ${report.projectName}`,
    '',
    `- **Generated Locally:** ${new Date(report.createdAt).toLocaleString()}`,
    `- **Files Scanned:** ${report.summary.totalFilesScanned}`,
    `- **Lines Analyzed:** ${report.summary.totalLinesScanned}`,
    `- **Active Findings:** ${report.summary.activeFindings} (Critical: ${report.summary.bySeverity.critical}, High: ${report.summary.bySeverity.high}, Medium: ${report.summary.bySeverity.medium}, Low: ${report.summary.bySeverity.low})`,
    `- **Suppressed Findings:** ${report.summary.suppressedFindings}`,
    `- **Network Transmission:** 0 bytes (100% local execution)`,
    '',
    '## Active Findings',
    '',
  ];

  if (active.length === 0) {
    lines.push('No active security or service-disruption issues detected.');
  } else {
    for (const f of active) {
      lines.push(
        `### [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.title}`,
        `- **Category:** ${f.category === 'security' ? 'Security / Hack Risk' : 'Service Disruption'}`,
        `- **Location:** \`${f.filePath}:${f.line}\``,
        `- **Impact:** ${f.blastRadius}`,
        `- **Code:** \`${f.snippet}\``,
        `- **Remediation:** ${f.remediation}`,
        ''
      );
    }
  }

  return lines.join('\n');
}

export function exportRolloutMarkdown(diff: RolloutDiffResult): string {
  const verdictLabel =
    diff.verdict === 'block'
      ? 'BLOCK ROLLOUT'
      : diff.verdict === 'warn'
        ? 'PASS WITH WARNINGS'
        : 'PASS ROLLOUT';

  const lines: string[] = [
    `# Comply OS Feature Rollout Verdict: ${verdictLabel}`,
    '',
    `- **Baseline:** ${diff.baselineName}`,
    `- **Candidate Rollout:** ${diff.candidateName}`,
    `- **Evaluated Locally:** ${new Date(diff.createdAt).toLocaleString()}`,
    `- **Files Changed / Added / Removed:** ${diff.filesChanged} / ${diff.filesAdded} / ${diff.filesRemoved}`,
    `- **New Risks Introduced:** ${diff.introduced.length}`,
    `- **Baseline Risks Resolved:** ${diff.resolved.length}`,
    `- **Carried Over:** ${diff.carriedOver.length}`,
    '',
    '## Policy Reasons',
    ...diff.reasons.map((r) => `- ${r}`),
    '',
    '## New Risks Introduced in Candidate Rollout',
    '',
  ];

  if (diff.introduced.length === 0) {
    lines.push('No new security or service-disruption risks introduced.');
  } else {
    for (const f of diff.introduced) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.ruleId}** \`${f.filePath}:${f.line}\` — ${f.title}`,
        `  - Blast radius: ${f.blastRadius}`,
        `  - Fix: ${f.remediation}`
      );
    }
  }

  return lines.join('\n');
}

export function exportAuditSarif(report: AuditReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Comply OS',
            informationUri: 'local://comply-os',
            rules: Array.from(new Map(active.map((f) => [f.ruleId, f])).values()).map(
              (f) => ({
                id: f.ruleId,
                shortDescription: { text: f.title },
                fullDescription: { text: f.summary },
                help: { text: f.remediation },
                properties: {
                  category: f.category,
                  severity: f.severity,
                },
              })
            ),
          },
        },
        results: active.map((f) => ({
          ruleId: f.ruleId,
          level:
            f.severity === 'critical' || f.severity === 'high'
              ? 'error'
              : f.severity === 'medium'
                ? 'warning'
                : 'note',
          message: { text: `${f.title}: ${f.detail ?? f.summary}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: { startLine: f.line, startColumn: f.column },
              },
            },
          ],
          fingerprints: { complyOsFingerprint: f.fingerprint },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function generateLocalGateHookScript(policy: AuditPolicy): string {
  return `#!/usr/bin/env bash
# Comply OS Pre-Push / Local CI Gate Script
# Runs 100% locally on developer workstation or self-hosted runner. Zero external calls.

set -euo pipefail

POLICY_MAX_CRITICAL=${policy.maxTotalCritical}
POLICY_BLOCK_NEW_CRITICAL=${policy.blockOnNewCritical ? 'true' : 'false'}
POLICY_BLOCK_HIGH_SEC=${policy.blockOnNewHighSecurity ? 'true' : 'false'}
POLICY_BLOCK_HIGH_REL=${policy.blockOnNewHighDisruption ? 'true' : 'false'}

echo "[Comply OS] Scanning changed files locally against security & outage rules..."
CHANGED_FILES=$(git diff --cached --name-only --diff-filter=ACM || true)

if [ -z "$CHANGED_FILES" ]; then
  echo "[Comply OS] No staged files to inspect."
  exit 0
fi

ISSUES=0

for FILE in $CHANGED_FILES; do
  [ -f "$FILE" ] || continue
  if grep -nE "rejectUnauthorized:[[:space:]]*false|NODE_TLS_REJECT_UNAUTHORIZED=0" "$FILE" >/dev/null 2>&1; then
    echo "BLOCK [SEC-003] TLS verification disabled in $FILE"
    ISSUES=$((ISSUES + 1))
  fi
  if grep -nE "DROP[[:space:]]+TABLE|TRUNCATE[[:space:]]+TABLE|DROP[[:space:]]+COLUMN" "$FILE" >/dev/null 2>&1; then
    echo "BLOCK [REL-004] Destructive migration detected in $FILE"
    ISSUES=$((ISSUES + 1))
  fi
  if grep -nE "AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|BEGIN (RSA |EC )?PRIVATE KEY" "$FILE" >/dev/null 2>&1; then
    echo "BLOCK [SEC-001] Hardcoded credential detected in $FILE"
    ISSUES=$((ISSUES + 1))
  fi
done

if [ "$ISSUES" -gt "$POLICY_MAX_CRITICAL" ] && [ "$POLICY_BLOCK_NEW_CRITICAL" = "true" ]; then
  echo "[Comply OS] Rollout blocked locally ($ISSUES critical findings). Review in Comply OS UI."
  exit 1
fi

echo "[Comply OS] Local pre-push checks passed."
`;
}
