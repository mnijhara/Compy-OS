import type {
  AuditPolicy,
  AuditReport,
  CustomRuleDefinition,
  FindingCategory,
  FindingSeverity,
  RolloutDiffResult,
  SuppressionEntry,
} from './types';

export function exportAuditJson(report: AuditReport): string {
  return JSON.stringify(
    {
      tool: 'Comply OS',
      exportedAt: new Date().toISOString(),
      projectName: report.projectName,
      sourceType: report.sourceType,
      summary: report.summary,
      findings: report.findings.map(({ contextBefore: _b, contextAfter: _a, ...rest }) => rest),
    },
    null,
    2
  );
}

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

export function parseAndValidatePolicyJson(raw: string): AuditPolicy {
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Policy file must be a JSON object.');
  }
  const obj = parsed as Record<string, unknown>;
  const disabledRuleIds = Array.isArray(obj.disabledRuleIds)
    ? obj.disabledRuleIds.filter((id): id is string => typeof id === 'string')
    : [];
  const toNonNegInt = (val: unknown, fallback: number) =>
    typeof val === 'number' && Number.isFinite(val) && val >= 0
      ? Math.floor(val)
      : fallback;

  const validCategories = new Set<FindingCategory>(['security', 'disruption']);
  const validSeverities = new Set<FindingSeverity>(['critical', 'high', 'medium', 'low']);
  const customRules: CustomRuleDefinition[] = [];
  if (Array.isArray(obj.customRules)) {
    for (const rawRule of obj.customRules) {
      if (!rawRule || typeof rawRule !== 'object' || Array.isArray(rawRule)) continue;
      const r = rawRule as Record<string, unknown>;
      if (typeof r.id !== 'string' || typeof r.pattern !== 'string') continue;
      const id = r.id.trim();
      const pattern = r.pattern.trim();
      if (!id || !pattern || pattern.length > 240) continue;
      try {
        // Ensure regex compiles cleanly before accepting rule
        new RegExp(pattern, r.caseInsensitive === false ? 'g' : 'gi');
      } catch {
        continue;
      }
      const category = validCategories.has(r.category as FindingCategory)
        ? (r.category as FindingCategory)
        : 'security';
      const severity = validSeverities.has(r.severity as FindingSeverity)
        ? (r.severity as FindingSeverity)
        : 'medium';
      const fileExtensions = Array.isArray(r.fileExtensions)
        ? r.fileExtensions.filter((e): e is string => typeof e === 'string' && e.trim().length > 0)
        : undefined;
      customRules.push({
        id,
        title: typeof r.title === 'string' && r.title.trim() ? r.title.trim() : id,
        category,
        severity,
        pattern,
        caseInsensitive: r.caseInsensitive !== false,
        fileExtensions,
        remediation:
          typeof r.remediation === 'string' && r.remediation.trim()
            ? r.remediation.trim()
            : 'Review and refactor this match to comply with local policy.',
        cweOrPattern: typeof r.cweOrPattern === 'string' ? r.cweOrPattern.trim() : undefined,
      });
    }
  }

  return {
    disabledRuleIds,
    blockOnNewCritical:
      typeof obj.blockOnNewCritical === 'boolean' ? obj.blockOnNewCritical : true,
    blockOnNewHighSecurity:
      typeof obj.blockOnNewHighSecurity === 'boolean' ? obj.blockOnNewHighSecurity : true,
    blockOnNewHighDisruption:
      typeof obj.blockOnNewHighDisruption === 'boolean' ? obj.blockOnNewHighDisruption : true,
    maxTotalCritical: toNonNegInt(obj.maxTotalCritical, 0),
    maxTotalHigh: toNonNegInt(obj.maxTotalHigh, 5),
    requireRollbackGuard:
      typeof obj.requireRollbackGuard === 'boolean' ? obj.requireRollbackGuard : true,
    customRules,
  };
}

export function generateLocalGateHookScript(
  policy: AuditPolicy,
  suppressions: SuppressionEntry[] = []
): string {
  const disabledSet = new Set(policy.disabledRuleIds);
  const suppressedPairs = Array.from(
    new Set(suppressions.map((s) => `${s.ruleId}:${s.filePath.replace(/\\/g, '/').replace(/^\.\//, '')}`))
  );
  const checkEnabled = (ruleId: string) => !disabledSet.has(ruleId);
  const disabledList = policy.disabledRuleIds.join(' ');
  const suppressedBash = suppressedPairs
    .map((pair) => `'${pair.replace(/'/g, "'\\''")}'`)
    .join(' ');

  return `#!/usr/bin/env bash
# Comply OS Pre-Push / Local CI Gate Script
# Runs 100% locally on developer workstation or self-hosted runner. Zero external calls.

set -euo pipefail

POLICY_MAX_CRITICAL=${policy.maxTotalCritical}
POLICY_MAX_HIGH=${policy.maxTotalHigh}
POLICY_BLOCK_NEW_CRITICAL=${policy.blockOnNewCritical ? 'true' : 'false'}
POLICY_BLOCK_HIGH_SEC=${policy.blockOnNewHighSecurity ? 'true' : 'false'}
POLICY_BLOCK_HIGH_REL=${policy.blockOnNewHighDisruption ? 'true' : 'false'}
POLICY_REQUIRE_ROLLBACK_GUARD=${policy.requireRollbackGuard ? 'true' : 'false'}
DISABLED_RULES="${disabledList}"
SUPPRESSED_PAIRS=(${suppressedBash})

echo "[Comply OS] Scanning staged files locally against security & outage rules..."

is_suppressed() {
  local rule_id="$1"
  local file_path="\${2#./}"
  local pair
  if [ "\${#SUPPRESSED_PAIRS[@]}" -eq 0 ]; then
    return 1
  fi
  for pair in "\${SUPPRESSED_PAIRS[@]}"; do
    if [ "$pair" = "$rule_id:$file_path" ]; then
      return 0
    fi
  done
  return 1
}

CRIT_ISSUES=0
HIGH_SEC_ISSUES=0
HIGH_REL_ISSUES=0
ROLLBACK_ISSUES=0
SCANNED_COUNT=0

report_hit() {
  local severity="$1"
  local rule_id="$2"
  local file_path="$3"
  local message="$4"
  if is_suppressed "$rule_id" "$file_path"; then
    echo "SKIP [$rule_id] Suppressed by local policy in $file_path"
    return 0
  fi
  echo "[$severity] [$rule_id] $message in $file_path"
  case "$severity" in
    CRITICAL) CRIT_ISSUES=$((CRIT_ISSUES + 1)) ;;
    HIGH_SEC) HIGH_SEC_ISSUES=$((HIGH_SEC_ISSUES + 1)) ;;
    HIGH_REL) HIGH_REL_ISSUES=$((HIGH_REL_ISSUES + 1)) ;;
    ROLLBACK) ROLLBACK_ISSUES=$((ROLLBACK_ISSUES + 1)); CRIT_ISSUES=$((CRIT_ISSUES + 1)) ;;
  esac
}

while IFS= read -r -d '' FILE; do
  [ -f "$FILE" ] || continue
  SCANNED_COUNT=$((SCANNED_COUNT + 1))
${checkEnabled('SEC-001') ? `
  if grep -nE "(AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(sk|rk)_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----" "$FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-001 "$FILE" "Hardcoded credential or private key detected"
  fi` : ''}
${checkEnabled('SEC-002') ? `
  if grep -nE "(query|execute|raw)\\([[:space:]]*(\\\`[^\\\`]*(SELECT|INSERT|UPDATE|DELETE)[^\\\`]*\\\\\\$\\\\{|['\\\"][^'\\\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\\\"]*['\\\"][[:space:]]*\\\\+)" "$FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-002 "$FILE" "Possible SQL string interpolation"
  fi` : ''}
${checkEnabled('SEC-003') ? `
  if grep -nE "rejectUnauthorized:[[:space:]]*false|NODE_TLS_REJECT_UNAUTHORIZED=['\\"]?0|verify[[:space:]]*=[[:space:]]*False|InsecureSkipVerify:[[:space:]]*true" "$FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-003 "$FILE" "TLS certificate validation disabled"
  fi` : ''}
${checkEnabled('SEC-004') ? `
  if grep -nE "\\beval\\(|new[[:space:]]+Function\\(|subprocess\\.(run|Popen)\\(.*shell[[:space:]]*=[[:space:]]*True" "$FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-004 "$FILE" "Dynamic code execution or shell=True detected"
  fi` : ''}
${checkEnabled('SEC-005') ? `
  if grep -nE "dangerouslySetInnerHTML|\\.innerHTML[[:space:]]*=|document\\.write\\(" "$FILE" >/dev/null 2>&1; then
    if ! grep -qiE "DOMPurify\\.sanitize|sanitizeHtml" "$FILE"; then
      report_hit HIGH_SEC SEC-005 "$FILE" "Unsanitized HTML sink (XSS risk)"
    fi
  fi` : ''}
${checkEnabled('SEC-006') ? `
  if grep -nE "Access-Control-Allow-Origin['\\"]?[[:space:]]*[:=,][[:space:]]*['\\"]\\*['\\"]" "$FILE" >/dev/null 2>&1; then
    report_hit HIGH_SEC SEC-006 "$FILE" "Overly permissive wildcard CORS policy"
  fi` : ''}
${checkEnabled('SEC-007') ? `
  if grep -nE "createHash\\(['\\"](md5|sha1)['\\"]\\)|hashlib\\.(md5|sha1)\\(" "$FILE" >/dev/null 2>&1; then
    report_hit HIGH_SEC SEC-007 "$FILE" "Weak cryptographic hash (MD5/SHA-1)"
  fi` : ''}
${checkEnabled('SEC-008') ? `
  case "$FILE" in
    *.tf|*.yaml|*.yml|*.json|*.conf)
      if grep -nE "0\\.0\\.0\\.0/0|::/0" "$FILE" | grep -viE "egress|outbound|route_table|default_route|gateway" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-008 "$FILE" "Unrestricted network ingress (0.0.0.0/0)"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-009') ? `
  case "$FILE" in
    *Dockerfile*|*.yaml|*.yml|*.sh)
      if grep -nE "^[[:space:]]*USER[[:space:]]+root\\b|privileged:[[:space:]]*true" "$FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-009 "$FILE" "Workload configured as root/privileged"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-001') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "\\b(fetch|axios\\.(get|post|put|delete|request))\\(" "$FILE" >/dev/null 2>&1; then
        if ! grep -qiE "signal|timeout|AbortController|AbortSignal" "$FILE"; then
          report_hit HIGH_REL REL-001 "$FILE" "Outbound HTTP call without explicit timeout"
        fi
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-002') ? `
  case "$FILE" in
    *vite.config.*|*webpack.config.*|*rollup.config.*|*scripts/*) ;;
    *.ts|*.js|*.mjs|*.cjs)
      if grep -nE "\\b(readFileSync|writeFileSync|appendFileSync|readdirSync|execSync|spawnSync)\\(" "$FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-002 "$FILE" "Blocking synchronous I/O in runtime path"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-003') ? `
  case "$FILE" in
    *.yaml|*.yml)
      if grep -qE "kind:[[:space:]]*Deployment\\b" "$FILE" && grep -qE "^[[:space:]]*replicas:[[:space:]]*1\\b" "$FILE"; then
        report_hit CRITICAL REL-003 "$FILE" "Single-replica Deployment creates a SPOF"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-004') ? `
  if grep -niE "\\b(DROP[[:space:]]+TABLE|TRUNCATE[[:space:]]+TABLE|ALTER[[:space:]]+TABLE[[:space:]]+[^[:space:]]+[[:space:]]+DROP[[:space:]]+COLUMN)\\b" "$FILE" >/dev/null 2>&1; then
    report_hit ROLLBACK REL-004 "$FILE" "Destructive schema migration detected"
  fi` : ''}
${checkEnabled('REL-008') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.py|*.go)
      if grep -nE "while[[:space:]]*\\([[:space:]]*(true|1)[[:space:]]*\\)" "$FILE" >/dev/null 2>&1; then
        if ! grep -qiE "maxRetries|maxAttempts|backoff|circuit" "$FILE"; then
          report_hit HIGH_REL REL-008 "$FILE" "Unbounded while(true) loop without backoff cap"
        fi
      fi
      ;;
  esac` : ''}
done < <(git diff --cached --name-only -z --diff-filter=ACM || true)

if [ "$SCANNED_COUNT" -eq 0 ]; then
  echo "[Comply OS] No staged files to inspect."
  exit 0
fi

HIGH_TOTAL=$((HIGH_SEC_ISSUES + HIGH_REL_ISSUES))
BLOCKED=0

if [ "$POLICY_REQUIRE_ROLLBACK_GUARD" = "true" ] && [ "$ROLLBACK_ISSUES" -gt 0 ]; then
  echo "[Comply OS] BLOCKED: Rollback guard rejected $ROLLBACK_ISSUES destructive migration(s)."
  BLOCKED=1
fi
if [ "$POLICY_BLOCK_NEW_CRITICAL" = "true" ] && [ "$CRIT_ISSUES" -gt 0 ]; then
  echo "[Comply OS] BLOCKED: $CRIT_ISSUES critical finding(s) detected."
  BLOCKED=1
fi
if [ "$CRIT_ISSUES" -gt "$POLICY_MAX_CRITICAL" ]; then
  echo "[Comply OS] BLOCKED: Critical findings ($CRIT_ISSUES) exceed policy ceiling ($POLICY_MAX_CRITICAL)."
  BLOCKED=1
fi
if [ "$POLICY_BLOCK_HIGH_SEC" = "true" ] && [ "$HIGH_SEC_ISSUES" -gt 0 ]; then
  echo "[Comply OS] BLOCKED: $HIGH_SEC_ISSUES high-severity security risk(s) detected."
  BLOCKED=1
fi
if [ "$POLICY_BLOCK_HIGH_REL" = "true" ] && [ "$HIGH_REL_ISSUES" -gt 0 ]; then
  echo "[Comply OS] BLOCKED: $HIGH_REL_ISSUES high-severity disruption hazard(s) detected."
  BLOCKED=1
fi

if [ "$BLOCKED" -eq 1 ]; then
  echo "[Comply OS] Review findings locally in the Comply OS console before pushing."
  exit 1
fi

if [ "$HIGH_TOTAL" -gt "$POLICY_MAX_HIGH" ]; then
  echo "[Comply OS] WARNING: High findings ($HIGH_TOTAL) exceed advisory target ($POLICY_MAX_HIGH)."
fi

echo "[Comply OS] Local pre-push checks passed ($SCANNED_COUNT staged file(s), disabled: \${DISABLED_RULES:-none})."
`;
}
