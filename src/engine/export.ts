import { isSuppressionExpired } from './analyzer';
import type {
  AuditPolicy,
  AuditReport,
  CustomRuleDefinition,
  FindingCategory,
  FindingSeverity,
  RolloutDiffResult,
  SuppressionEntry,
} from './types';

export function redactSecrets(input: string): string {
  if (!input) return input;
  return input
    .replace(
      /((?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|client[_-]?secret|auth[_-]?token|db[_-]?password|private[_-]?key|stripe_api_key)\s*[:=]\s*['"`])([^'"`]{8,})(['"`])/gi,
      '$1<REDACTED>$3'
    )
    .replace(/\b((?:AKIA|ASIA)[0-9A-Z]{4})[0-9A-Z]{12}\b/g, '$1<REDACTED>')
    .replace(/\b(gh[pousr]_|github_pat_|(?:sk|rk)_live_|pay_sandbox_|npm_|xox[baprs]-|AIza)[A-Za-z0-9_\-.]{8,}\b/gi, '$1<REDACTED>')
    .replace(/\bSG\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, 'SG.<REDACTED>')
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, '<REDACTED PRIVATE KEY>');
}

function buildPolicySnapshot(policy?: AuditPolicy) {
  if (!policy) return undefined;
  return {
    rulePackVersion: '2026.12',
    disabledRuleIds: policy.disabledRuleIds,
    customRuleCount: policy.customRules?.length ?? 0,
    blockOnNewCritical: policy.blockOnNewCritical,
    blockOnNewHighSecurity: policy.blockOnNewHighSecurity,
    blockOnNewHighDisruption: policy.blockOnNewHighDisruption,
    maxTotalCritical: policy.maxTotalCritical,
    maxTotalHigh: policy.maxTotalHigh,
    requireRollbackGuard: policy.requireRollbackGuard,
  };
}

export function exportAuditJson(report: AuditReport, policy?: AuditPolicy): string {
  return JSON.stringify(
    {
      tool: 'Comply OS',
      exportedAt: new Date().toISOString(),
      projectName: report.projectName,
      sourceType: report.sourceType,
      redacted: true,
      policySnapshot: buildPolicySnapshot(policy),
      summary: report.summary,
      findings: report.findings.map(({ contextBefore: _b, contextAfter: _a, ...rest }) => ({
        ...rest,
        snippet: redactSecrets(rest.snippet),
        rawLine: rest.rawLine !== undefined ? redactSecrets(rest.rawLine) : undefined,
      })),
    },
    null,
    2
  );
}

export function exportAuditMarkdown(report: AuditReport, policy?: AuditPolicy): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const suppressed = report.findings.filter((f) => f.suppressed);
  const lines: string[] = [
    `# Comply OS Audit Report: ${report.projectName}`,
    '',
    `- **Generated Locally:** ${new Date(report.createdAt).toLocaleString()}`,
    `- **Files Scanned:** ${report.summary.totalFilesScanned}`,
    `- **Lines Analyzed:** ${report.summary.totalLinesScanned}`,
    `- **Active Findings:** ${report.summary.activeFindings} (Critical: ${report.summary.bySeverity.critical}, High: ${report.summary.bySeverity.high}, Medium: ${report.summary.bySeverity.medium}, Low: ${report.summary.bySeverity.low})`,
    `- **Suppressed Findings:** ${report.summary.suppressedFindings}`,
    `- **Secret Redaction:** Enabled (credential literals masked)`,
    `- **Network Transmission:** 0 bytes (100% local execution)`,
  ];

  if (policy) {
    lines.push(
      `- **Policy Snapshot:** maxCritical=${policy.maxTotalCritical}, maxHigh=${policy.maxTotalHigh}, rollbackGuard=${policy.requireRollbackGuard}, disabled=${policy.disabledRuleIds.length > 0 ? policy.disabledRuleIds.join(',') : 'none'}, customRules=${policy.customRules?.length ?? 0}`
    );
  }

  lines.push('', '## Active Findings', '');

  if (active.length === 0) {
    lines.push('No active security or service-disruption issues detected.');
  } else {
    for (const f of active) {
      lines.push(
        `### [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.title}`,
        `- **Category:** ${f.category === 'security' ? 'Security / Hack Risk' : 'Service Disruption'}`,
        `- **Location:** \`${f.filePath}:${f.line}\``,
        `- **Impact:** ${f.blastRadius}`,
        `- **Code:** \`${redactSecrets(f.snippet)}\``,
        `- **Remediation:** ${f.remediation}`,
        ...(f.suppressionExpired
          ? [`- **Risk Acceptance Status:** EXPIRED (${f.suppressionExpiresAt ?? 'past review date'}) — reactivated`]
          : []),
        ''
      );
    }
  }

  if (suppressed.length > 0) {
    lines.push('## Suppressed Findings (Risk Acceptances)', '');
    for (const f of suppressed) {
      const metaParts = [
        f.suppressionOwner ? `Owner: ${f.suppressionOwner}` : null,
        f.suppressionExpiresAt ? `Expires: ${f.suppressionExpiresAt}` : null,
      ].filter(Boolean);
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.ruleId}** \`${f.filePath}:${f.line}\` — ${f.title}`,
        `  - Rationale: ${f.suppressionReason ?? 'No rationale recorded'}${metaParts.length ? ` (${metaParts.join(' · ')})` : ''}`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function exportRolloutJson(diff: RolloutDiffResult, policy?: AuditPolicy): string {
  return JSON.stringify(
    {
      tool: 'Comply OS',
      exportedAt: new Date().toISOString(),
      redacted: true,
      policySnapshot: buildPolicySnapshot(policy),
      ...diff,
      introduced: diff.introduced.map((f) => ({
        ...f,
        snippet: redactSecrets(f.snippet),
        rawLine: f.rawLine !== undefined ? redactSecrets(f.rawLine) : undefined,
      })),
      resolved: diff.resolved.map((f) => ({
        ...f,
        snippet: redactSecrets(f.snippet),
        rawLine: f.rawLine !== undefined ? redactSecrets(f.rawLine) : undefined,
      })),
      carriedOver: diff.carriedOver.map((f) => ({
        ...f,
        snippet: redactSecrets(f.snippet),
        rawLine: f.rawLine !== undefined ? redactSecrets(f.rawLine) : undefined,
      })),
    },
    null,
    2
  );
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
    `- **Secret Redaction:** Enabled (credential literals masked)`,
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
        `  - Code: \`${redactSecrets(f.snippet)}\``,
        `  - Blast radius: ${f.blastRadius}`,
        `  - Fix: ${f.remediation}`
      );
    }
  }

  return lines.join('\n');
}

export function exportAuditSarif(report: AuditReport, policy?: AuditPolicy): string {
  const allFindings = report.findings;
  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Comply OS',
            informationUri: 'local://comply-os',
            version: '1.0.0',
            rules: Array.from(new Map(allFindings.map((f) => [f.ruleId, f])).values()).map(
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
        properties: {
          redacted: true,
          policySnapshot: buildPolicySnapshot(policy),
        },
        results: allFindings.map((f) => ({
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
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                  snippet: { text: redactSecrets(f.snippet) },
                },
              },
            },
          ],
          fingerprints: { complyOsFingerprint: f.fingerprint },
          ...(f.suppressed
            ? {
                suppressions: [
                  {
                    kind: 'inSource',
                    status: 'accepted',
                    justification: [
                      f.suppressionReason ?? 'Accepted locally',
                      f.suppressionOwner ? `owner=${f.suppressionOwner}` : null,
                      f.suppressionExpiresAt ? `expires=${f.suppressionExpiresAt}` : null,
                    ]
                      .filter(Boolean)
                      .join(' | '),
                  },
                ],
              }
            : {}),
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function parseAndValidateSuppressionsJson(raw: string): SuppressionEntry[] {
  const parsed = JSON.parse(raw) as unknown;
  const arr = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).suppressions)
      ? ((parsed as Record<string, unknown>).suppressions as unknown[])
      : null;
  if (!arr) {
    throw new Error('Suppressions file must be a JSON array or an object with a "suppressions" array.');
  }
  const results: SuppressionEntry[] = [];
  for (const item of arr) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    if (
      typeof obj.fingerprint !== 'string' ||
      typeof obj.ruleId !== 'string' ||
      typeof obj.filePath !== 'string' ||
      typeof obj.reason !== 'string'
    ) {
      continue;
    }
    if (!obj.fingerprint.trim() || !obj.ruleId.trim() || !obj.filePath.trim() || obj.reason.trim().length < 4) {
      continue;
    }
    results.push({
      fingerprint: obj.fingerprint.trim(),
      ruleId: obj.ruleId.trim(),
      filePath: obj.filePath.trim(),
      reason: obj.reason.trim(),
      owner: typeof obj.owner === 'string' && obj.owner.trim() ? obj.owner.trim() : undefined,
      expiresAt:
        typeof obj.expiresAt === 'string' && obj.expiresAt.trim() ? obj.expiresAt.trim() : undefined,
      createdAt:
        typeof obj.createdAt === 'string' && obj.createdAt.trim()
          ? obj.createdAt.trim()
          : new Date().toISOString(),
    });
  }
  return results;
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

function escapeBashSingleQuoted(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function generateLocalGateHookScript(
  policy: AuditPolicy,
  suppressions: SuppressionEntry[] = []
): string {
  const disabledSet = new Set(policy.disabledRuleIds);
  const suppressedPairs = Array.from(
    new Set(
      suppressions
        .filter((s) => !isSuppressionExpired(s))
        .map((s) => `${s.ruleId}:${s.filePath.replace(/\\/g, '/').replace(/^\.\//, '')}`)
    )
  );
  const checkEnabled = (ruleId: string) => !disabledSet.has(ruleId);
  const disabledBash = policy.disabledRuleIds.map(escapeBashSingleQuoted).join(' ');
  const suppressedBash = suppressedPairs.map(escapeBashSingleQuoted).join(' ');

  const customRuleBlocks = (policy.customRules ?? [])
    .filter((r) => !disabledSet.has(r.id) && r.id.trim() && r.pattern.trim())
    .map((rule) => {
      const sevTag =
        rule.severity === 'critical'
          ? 'CRITICAL'
          : rule.severity === 'high'
            ? rule.category === 'security'
              ? 'HIGH_SEC'
              : 'HIGH_REL'
            : 'ADVISORY';
      const grepFlags = rule.caseInsensitive === false ? '-nE' : '-niE';
      const patEsc = escapeBashSingleQuoted(rule.pattern);
      const idEsc = escapeBashSingleQuoted(rule.id);
      const titleEsc = escapeBashSingleQuoted(rule.title || rule.id);
      const extCase =
        rule.fileExtensions && rule.fileExtensions.length > 0
          ? rule.fileExtensions
              .map((ext) => `*${ext.startsWith('.') ? ext : `.${ext}`}`)
              .join('|')
          : '*';
      return `
  case "$FILE" in
    ${extCase})
      if grep ${grepFlags} -- ${patEsc} "$TMP_FILE" >/dev/null 2>&1; then
        report_hit ${sevTag} ${idEsc} "$FILE" ${titleEsc}
      fi
      ;;
  esac`;
    })
    .join('\n');

  return `#!/usr/bin/env bash
# Comply OS Pre-Push & Pre-Commit Local Gate Script
# Runs 100% locally on developer workstation or self-hosted runner. Zero external calls.
# Default mode: pre-push (scans committed changes being pushed).
# Pass --pre-commit to scan staged files in the git index instead.

set -euo pipefail

MODE="pre-push"
if [ "\${1:-}" = "--pre-commit" ]; then
  MODE="pre-commit"
fi

POLICY_MAX_CRITICAL=${policy.maxTotalCritical}
POLICY_MAX_HIGH=${policy.maxTotalHigh}
POLICY_BLOCK_NEW_CRITICAL=${policy.blockOnNewCritical ? 'true' : 'false'}
POLICY_BLOCK_HIGH_SEC=${policy.blockOnNewHighSecurity ? 'true' : 'false'}
POLICY_BLOCK_HIGH_REL=${policy.blockOnNewHighDisruption ? 'true' : 'false'}
POLICY_REQUIRE_ROLLBACK_GUARD=${policy.requireRollbackGuard ? 'true' : 'false'}
DISABLED_RULES=(${disabledBash})
SUPPRESSED_PAIRS=(${suppressedBash})

ZERO_SHA="0000000000000000000000000000000000000000"
TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT

is_disabled() {
  local rule_id="$1"
  local item
  if [ "\${#DISABLED_RULES[@]}" -eq 0 ]; then
    return 1
  fi
  for item in "\${DISABLED_RULES[@]}"; do
    if [ "$item" = "$rule_id" ]; then
      return 0
    fi
  done
  return 1
}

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
ADVISORY_ISSUES=0
SCANNED_COUNT=0

report_hit() {
  local severity="$1"
  local rule_id="$2"
  local file_path="$3"
  local message="$4"
  if is_disabled "$rule_id"; then
    return 0
  fi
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
    ADVISORY) ADVISORY_ISSUES=$((ADVISORY_ISSUES + 1)) ;;
  esac
}

scan_blob() {
  local FILE="$1"
  local GIT_SPEC="$2"
  git show "$GIT_SPEC" > "$TMP_FILE" 2>/dev/null || return 0
  SCANNED_COUNT=$((SCANNED_COUNT + 1))
${checkEnabled('SEC-001') ? `
  if grep -nE "(AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(sk|rk)_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-001 "$FILE" "Hardcoded credential or private key detected"
  fi` : ''}
${checkEnabled('SEC-002') ? `
  if grep -nE "(query|execute|raw)\\([[:space:]]*(\\\`[^\\\`]*(SELECT|INSERT|UPDATE|DELETE)[^\\\`]*\\\\\\$\\\\{|['\\\"][^'\\\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\\\"]*['\\\"][[:space:]]*\\\\+)" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-002 "$FILE" "Possible SQL string interpolation"
  fi` : ''}
${checkEnabled('SEC-003') ? `
  if grep -nE "rejectUnauthorized:[[:space:]]*false|NODE_TLS_REJECT_UNAUTHORIZED=['\\"]?0|verify[[:space:]]*=[[:space:]]*False|InsecureSkipVerify:[[:space:]]*true" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-003 "$FILE" "TLS certificate validation disabled"
  fi` : ''}
${checkEnabled('SEC-004') ? `
  if grep -nE "\\beval\\(|new[[:space:]]+Function\\(|subprocess\\.(run|Popen)\\(.*shell[[:space:]]*=[[:space:]]*True" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit CRITICAL SEC-004 "$FILE" "Dynamic code execution or shell=True detected"
  fi` : ''}
${checkEnabled('SEC-005') ? `
  if grep -nE "dangerouslySetInnerHTML|\\.innerHTML[[:space:]]*=|document\\.write\\(" "$TMP_FILE" >/dev/null 2>&1; then
    if ! grep -qiE "DOMPurify\\.sanitize|sanitizeHtml" "$TMP_FILE"; then
      report_hit HIGH_SEC SEC-005 "$FILE" "Unsanitized HTML sink (XSS risk)"
    fi
  fi` : ''}
${checkEnabled('SEC-006') ? `
  if grep -nE "Access-Control-Allow-Origin['\\"]?[[:space:]]*[:=,][[:space:]]*['\\"]\\*['\\"]" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit HIGH_SEC SEC-006 "$FILE" "Overly permissive wildcard CORS policy"
  fi` : ''}
${checkEnabled('SEC-007') ? `
  if grep -nE "createHash\\(['\\"](md5|sha1)['\\"]\\)|hashlib\\.(md5|sha1)\\(" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit HIGH_SEC SEC-007 "$FILE" "Weak cryptographic hash (MD5/SHA-1)"
  fi` : ''}
${checkEnabled('SEC-008') ? `
  case "$FILE" in
    *.tf|*.yaml|*.yml|*.json|*.conf)
      if grep -nE "0\\.0\\.0\\.0/0|::/0" "$TMP_FILE" | grep -viE "egress|outbound|route_table|default_route|gateway" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-008 "$FILE" "Unrestricted network ingress (0.0.0.0/0)"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-009') ? `
  case "$FILE" in
    *Dockerfile*|*.yaml|*.yml|*.sh)
      if grep -nE "^[[:space:]]*USER[[:space:]]+root\\b|privileged:[[:space:]]*true" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-009 "$FILE" "Workload configured as root/privileged"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-010') ? `
  case "$FILE" in
    *package.json|*Dockerfile*|*.yaml|*.yml)
      if grep -niE "\\\"[^\\\"]+\\\"[[:space:]]*:[[:space:]]*\\\"(\\*|latest)\\\"|^[[:space:]]*FROM[[:space:]]+[^[:space:]]+:latest\\b|image:[[:space:]]*[^[:space:]]+:latest\\b" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit ADVISORY SEC-010 "$FILE" "Unpinned dependency or floating :latest tag"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-011') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "\\b(fetch|axios\\.(get|post|put|delete|request))\\([[:space:]]*(req|request|params|ctx)\\." "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-011 "$FILE" "Potential SSRF via unvalidated request URL"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-012') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "\\b(readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync)\\([^)]*(req|request)\\." "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-012 "$FILE" "Potential path traversal using request input"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-013') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "res\\.cookie\\(" "$TMP_FILE" >/dev/null 2>&1 && grep -niE "(httpOnly|secure)[[:space:]]*:[[:space:]]*false" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit ADVISORY SEC-013 "$FILE" "Insecure cookie configuration (httpOnly/secure false)"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-001') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "\\b(fetch|axios\\.(get|post|put|delete|request))\\(" "$TMP_FILE" >/dev/null 2>&1; then
        if ! grep -qiE "signal|timeout|AbortController|AbortSignal" "$TMP_FILE"; then
          report_hit HIGH_REL REL-001 "$FILE" "Outbound HTTP call without explicit timeout"
        fi
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-002') ? `
  case "$FILE" in
    *vite.config.*|*webpack.config.*|*rollup.config.*|*scripts/*) ;;
    *.ts|*.js|*.mjs|*.cjs)
      if grep -nE "\\b(readFileSync|writeFileSync|appendFileSync|readdirSync|execSync|spawnSync)\\(" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-002 "$FILE" "Blocking synchronous I/O in runtime path"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-003') ? `
  case "$FILE" in
    *.yaml|*.yml)
      if grep -qE "kind:[[:space:]]*Deployment\\b" "$TMP_FILE" && grep -qE "^[[:space:]]*replicas:[[:space:]]*1\\b" "$TMP_FILE"; then
        report_hit CRITICAL REL-003 "$FILE" "Single-replica Deployment creates a SPOF"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-004') ? `
  if grep -niE "\\b(DROP[[:space:]]+TABLE|TRUNCATE[[:space:]]+TABLE|ALTER[[:space:]]+TABLE[[:space:]]+[^[:space:]]+[[:space:]]+DROP[[:space:]]+COLUMN)\\b" "$TMP_FILE" >/dev/null 2>&1; then
    report_hit ROLLBACK REL-004 "$FILE" "Destructive schema migration detected"
  fi` : ''}
${checkEnabled('REL-005') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.sql|*.py)
      if grep -niE "\\bSELECT[[:space:]]+\\*[[:space:]]+FROM\\b" "$TMP_FILE" >/dev/null 2>&1 && ! grep -qiE "\\bLIMIT\\b" "$TMP_FILE"; then
        report_hit ADVISORY REL-005 "$FILE" "Unbounded SELECT * query without LIMIT"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-006') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx)
      if grep -nE "catch[[:space:]]*(\\([^)]*\\))?[[:space:]]*\\{[[:space:]]*\\}" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit ADVISORY REL-006 "$FILE" "Swallowed exception in empty catch block"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-007') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.json|*.yaml|*.yml|*.env|*.conf)
      if grep -niE "https?://[a-z0-9.-]*\\.(us-east-1|eu-west-1|eastus|westus2)\\.(amazonaws\\.com|azurewebsites\\.net|database\\.windows\\.net)" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit ADVISORY REL-007 "$FILE" "Hardcoded single-region cloud endpoint"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-008') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.py|*.go)
      if grep -nE "while[[:space:]]*\\([[:space:]]*(true|1)[[:space:]]*\\)" "$TMP_FILE" >/dev/null 2>&1; then
        if ! grep -qiE "maxRetries|maxAttempts|backoff|circuit" "$TMP_FILE"; then
          report_hit HIGH_REL REL-008 "$FILE" "Unbounded while(true) loop without backoff cap"
        fi
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-009') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "Promise\\.all\\([[:space:]]*[A-Za-z0-9_.]+\\.map\\(" "$TMP_FILE" >/dev/null 2>&1 && grep -qiE "(fetch|axios|query|execute|sendMail|publish)" "$TMP_FILE" && ! grep -qiE "(pLimit|limit\\(|chunk|batch|slice\\()" "$TMP_FILE"; then
        report_hit HIGH_REL REL-009 "$FILE" "Unbounded Promise.all fan-out"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-010') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.py|*.go|*.rb)
      if grep -niE "\\b(flushall|flushdb)\\([[:space:]]*\\)" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-010 "$FILE" "Destructive global cache flush command"
      fi
      ;;
  esac` : ''}
${customRuleBlocks}
}

echo "[Comply OS] Running local $MODE gate against 23 built-in + ${(policy.customRules ?? []).length} custom rule(s)..."

if [ "$MODE" = "pre-commit" ]; then
  while IFS= read -r -d '' FILE; do
    scan_blob "$FILE" ":$FILE"
  done < <(git diff --cached --name-only -z --diff-filter=ACM || true)
else
  PUSH_RANGE=""
  if [ ! -t 0 ]; then
    while read -r _local_ref local_sha _remote_ref remote_sha; do
      [ "$local_sha" = "$ZERO_SHA" ] && continue
      if [ "$remote_sha" = "$ZERO_SHA" ]; then
        PUSH_RANGE="origin/main...$local_sha"
      else
        PUSH_RANGE="$remote_sha..$local_sha"
      fi
      TARGET_COMMIT="$local_sha"
      while IFS= read -r -d '' FILE; do
        scan_blob "$FILE" "$TARGET_COMMIT:$FILE"
      done < <(git diff --name-only -z --diff-filter=ACM "$PUSH_RANGE" || true)
    done
  fi
  if [ -z "$PUSH_RANGE" ]; then
    if git rev-parse --verify @{u} >/dev/null 2>&1; then
      PUSH_RANGE="@{u}...HEAD"
    elif git rev-parse --verify origin/main >/dev/null 2>&1; then
      PUSH_RANGE="origin/main...HEAD"
    elif git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
      PUSH_RANGE="HEAD~1..HEAD"
    fi
    if [ -n "$PUSH_RANGE" ]; then
      while IFS= read -r -d '' FILE; do
        scan_blob "$FILE" "HEAD:$FILE"
      done < <(git diff --name-only -z --diff-filter=ACM "$PUSH_RANGE" || true)
    fi
  fi
fi

if [ "$SCANNED_COUNT" -eq 0 ]; then
  echo "[Comply OS] No changed files detected for $MODE scan."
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

if [ "$HIGH_TOTAL" -gt "$POLICY_MAX_HIGH" ] || [ "$ADVISORY_ISSUES" -gt 0 ]; then
  echo "[Comply OS] ADVISORY: $HIGH_TOTAL high, $ADVISORY_ISSUES medium/low findings observed."
fi

echo "[Comply OS] Local $MODE checks passed ($SCANNED_COUNT committed/staged file(s) scanned)."
`;
}
