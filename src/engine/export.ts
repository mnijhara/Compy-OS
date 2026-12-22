import { isSuppressionExpired } from './analyzer';
import { BUILTIN_RULES, RULE_PACK_VERSION } from './rules';
import type {
  AuditPolicy,
  AuditReport,
  CustomRuleDefinition,
  FindingCategory,
  FindingSeverity,
  HistoryRecord,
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
    rulePackVersion: RULE_PACK_VERSION,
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
${checkEnabled('SEC-014') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -niE "process\\.env\\.[A-Z0-9_]*(SECRET|JWT|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|SIGNING_KEY)[A-Z0-9_]*[[:space:]]*(\\|\\||\\?\\?)[[:space:]]*['\\\"][^'\\\"]{4,}['\\\"]" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit CRITICAL SEC-014 "$FILE" "Hardcoded fallback secret when env var is unset"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-015') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -niE "(console|logger)\\.(log|info|warn|error|debug)\\([^;]*\\b(password|passwd|apiKey|api_key|jwtSecret|privateKey|clientSecret|authToken|authorization)\\b" "$TMP_FILE" | grep -viE "redacted|masked|length|missing|required|invalid|must be|not set" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-015 "$FILE" "Potential credential or secret logged"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-016') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -niE "res\\.redirect\\([[:space:]]*([0-9]{3}[[:space:]]*,[[:space:]]*)?(req|request)\\.(query|body|params)" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-016 "$FILE" "Potential open redirect from request input"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-011') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs|*.py|*.go|*.rb)
      if grep -niE "(redis|cache|client)\\.keys\\([[:space:]]*['\\\"][^'\\\"]*\\*[^'\\\"]*['\\\"]" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-011 "$FILE" "Blocking Redis KEYS * command in runtime path"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-012') ? `
  case "$FILE" in
    *.sql)
      if grep -niE "\\bCREATE[[:space:]]+(UNIQUE[[:space:]]+)?INDEX\\b" "$TMP_FILE" | grep -viE "CONCURRENTLY" >/dev/null 2>&1; then
        report_hit ADVISORY REL-012 "$FILE" "CREATE INDEX without CONCURRENTLY locks writes"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-017') ? `
  case "$FILE" in
    *.py|*.java|*.kt|*.rb|*.php)
      if grep -niE "\\b(pickle\\.loads?|cPickle\\.loads?|yaml\\.load\\(|ObjectInputStream\\(|Marshal\\.load\\(|unserialize\\()" "$TMP_FILE" | grep -viE "safe_load|SafeLoader|CSafeLoader" >/dev/null 2>&1; then
        report_hit CRITICAL SEC-017 "$FILE" "Unsafe deserialization of untrusted payload"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-018') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs|*.py|*.go|*.java|*.yaml|*.yml|*.env|*.conf)
      if grep -niE "http://[^[:space:]'\\\"]*(auth|login|oauth|token|secret|password|billing|payment|checkout|admin)" "$TMP_FILE" | grep -viE "localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|example\\.com|schema\\.org|w3\\.org|xmlns|test\\.local" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-018 "$FILE" "Plaintext HTTP URL used with credentials or sensitive endpoint"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-019') ? `
  case "$FILE" in
    *.sh|*.ts|*.js|*.py|*.go|*.tf|*.yaml|*.yml|*Dockerfile*)
      if grep -niE "\\bchmod[[:space:]]+(-[A-Za-z]+[[:space:]]+)*0?777\\b|(chmod|chmodSync|os\\.chmod)\\([^,]+,[[:space:]]*(0o?|['\\\"])?0?777\\b" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-019 "$FILE" "World-writable chmod 777 permission detected"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-013') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -niE "\\bnew[[:space:]]+RegExp\\([[:space:]]*(req|request|params|ctx)\\." "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-013 "$FILE" "Dynamic RegExp from request input (ReDoS risk)"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-020') ? `
  case "$FILE" in
    *.tf|*.yaml|*.yml|*.json)
      if grep -niE "\\bacl[[:space:]]*[:=][[:space:]]*['\\\"](public-read|public-read-write)['\\\"]|['\\\"](allUsers|allAuthenticatedUsers)['\\\"]" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-020 "$FILE" "Public cloud storage bucket ACL or allUsers IAM binding"
      fi
      ;;
  esac` : ''}
${checkEnabled('SEC-021') ? `
  case "$FILE" in
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -niE "Object\\.assign\\([^,]+,[[:space:]]*(req|request)\\.(body|query)\\b|__proto__|constructor\\.prototype" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_SEC SEC-021 "$FILE" "Potential prototype pollution from unsafe object merge"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-014') ? `
  case "$FILE" in
    *scripts/*|*cli/*|*bin/*|*vite.config.*|*webpack.config.*) ;;
    *.ts|*.tsx|*.js|*.jsx|*.mjs|*.cjs)
      if grep -nE "\\bprocess\\.exit\\(" "$TMP_FILE" | grep -viE "exitCode" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-014 "$FILE" "Abrupt process.exit() inside runtime code"
      fi
      ;;
  esac` : ''}
${checkEnabled('REL-015') ? `
  case "$FILE" in
    *.sql|*.ts|*.tsx|*.js|*.jsx|*.py|*.go|*.rb|*.php)
      if grep -niE "\\bORDER[[:space:]]+BY[[:space:]]+(RAND|RANDOM)\\([[:space:]]*\\)" "$TMP_FILE" >/dev/null 2>&1; then
        report_hit HIGH_REL REL-015 "$FILE" "Full-table random sort via ORDER BY RAND()/RANDOM()"
      fi
      ;;
  esac` : ''}
${customRuleBlocks}
}

echo "[Comply OS] Running local $MODE gate against ${BUILTIN_RULES.length} built-in + ${(policy.customRules ?? []).length} custom rule(s)..."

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

export function generateNodeCiRunnerScript(
  policy: AuditPolicy,
  suppressions: SuppressionEntry[] = []
): string {
  const embeddedPolicy = JSON.stringify(policy, null, 2);
  const embeddedSuppressions = JSON.stringify(
    suppressions.filter((s) => !isSuppressionExpired(s)),
    null,
    2
  );

  return `#!/usr/bin/env node
/**
 * Comply OS Zero-Dependency Local CI / CLI Scanner (comply-os-scan.mjs)
 * Rulepack: ${RULE_PACK_VERSION} (${BUILTIN_RULES.length} built-in rules + policy.customRules)
 * Works cross-platform on Linux, macOS, and Windows (Node.js 18+). Zero network calls.
 *
 * Usage:
 *   node comply-os-scan.mjs --dir .
 *   node comply-os-scan.mjs --dir ./src --format sarif --output comply-os.sarif
 *   node comply-os-scan.mjs --policy comply-os.policy.json --suppressions comply-os-suppressions.json
 */
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_POLICY = ${embeddedPolicy};

const DEFAULT_SUPPRESSIONS = ${embeddedSuppressions};

const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);
const IGNORED_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);
const BINARY_EXTS = ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.tar', '.woff', '.woff2', '.ttf', '.mp4', '.webm', '.mp3', '.exe', '.dll', '.so'];
const HASH_COMMENT_EXTS = ['.py', '.sh', '.yaml', '.yml', '.tf', '.conf', '.env'];

function parseArgs(argv) {
  const args = { dir: '.', policy: null, suppressions: null, format: 'text', output: null, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dir' && argv[i + 1]) args.dir = argv[++i];
    else if (a === '--policy' && argv[i + 1]) args.policy = argv[++i];
    else if (a === '--suppressions' && argv[i + 1]) args.suppressions = argv[++i];
    else if (a === '--format' && argv[i + 1]) args.format = argv[++i].toLowerCase();
    else if (a === '--output' && argv[i + 1]) args.output = argv[++i];
    else if (a === '--help' || a === '-h') args.help = true;
  }
  return args;
}

function shouldSkipPath(relPath) {
  const norm = relPath.replace(/\\\\/g, '/').toLowerCase();
  const segs = norm.split('/').filter(Boolean);
  if (segs.length === 0) return false;
  const dirs = norm.endsWith('/') ? segs : segs.slice(0, -1);
  if (dirs.some((d) => IGNORED_DIRS.has(d))) return true;
  if (!norm.endsWith('/')) {
    const base = segs[segs.length - 1];
    if (IGNORED_FILES.has(base)) return true;
    if (BINARY_EXTS.some((ext) => base.endsWith(ext))) return true;
  }
  return false;
}

function getExt(filePath) {
  const base = filePath.split('/').pop() ?? filePath;
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot).toLowerCase() : '';
}

function isHashCommentFile(filePath) {
  const lower = filePath.toLowerCase();
  return HASH_COMMENT_EXTS.some((ext) => lower.endsWith(ext));
}

function redactSecrets(input) {
  if (!input) return input;
  return input
    .replace(/((?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|client[_-]?secret|auth[_-]?token|db[_-]?password|private[_-]?key|stripe_api_key)\\s*[:=]\\s*['"\`])([^'"\`]{8,})(['"\`])/gi, '$1<REDACTED>$3')
    .replace(/\\b((?:AKIA|ASIA)[0-9A-Z]{4})[0-9A-Z]{12}\\b/g, '$1<REDACTED>')
    .replace(/\\b(gh[pousr]_|github_pat_|(?:sk|rk)_live_|pay_sandbox_|npm_|xox[baprs]-|AIza)[A-Za-z0-9_\\-.]{8,}\\b/gi, '$1<REDACTED>')
    .replace(/\\bSG\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b/g, 'SG.<REDACTED>')
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, '<REDACTED PRIVATE KEY>');
}

function computeFingerprint(ruleId, filePath, snippet, detail) {
  const normPath = filePath.replace(/\\\\/g, '/').replace(/^\\.\\//, '');
  const normSnip = snippet.replace(/\\s+/g, ' ').trim().slice(0, 120);
  const normDet = detail ? detail.replace(/\\s+/g, ' ').trim().slice(0, 80) : '';
  const input = \`\${ruleId}::\${normPath}::\${normSnip}::\${normDet}\`;
  let hash = 2166136261;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return \`fp_\${(hash >>> 0).toString(16).padStart(8, '0')}\`;
}

function isSuppressionExpired(entry, nowMs = Date.now()) {
  if (!entry?.expiresAt) return false;
  const dateStr = /^\\d{4}-\\d{2}-\\d{2}$/.test(entry.expiresAt) ? \`\${entry.expiresAt}T23:59:59.999Z\` : entry.expiresAt;
  const parsed = Date.parse(dateStr);
  return !Number.isNaN(parsed) && parsed < nowMs;
}

function regexLineMatcher(pattern, opts = {}) {
  return (file, lines) => {
    if (opts.excludeFilePath && opts.excludeFilePath.test(file.path)) return [];
    if (opts.excludeFile && opts.excludeFile.test(file.content)) return [];
    if (opts.requireFileContent && !opts.requireFileContent.test(file.content)) return [];
    const results = [];
    const hashComments = isHashCommentFile(file.path);
    let inBlock = false;
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!hashComments) {
        if (inBlock) {
          if (trimmed.includes('*/')) inBlock = false;
          continue;
        }
        if (trimmed.startsWith('/*')) {
          if (!trimmed.includes('*/')) inBlock = true;
          continue;
        }
        if (trimmed.startsWith('//') || trimmed.startsWith('* ')) continue;
      } else if (trimmed.startsWith('#')) {
        continue;
      }
      if (opts.excludeLine && opts.excludeLine.test(rawLine)) continue;
      const flags = pattern.flags.includes('g') ? pattern.flags : \`\${pattern.flags}g\`;
      const m = new RegExp(pattern.source, flags).exec(rawLine);
      if (m) results.push({ line: i + 1, column: (m.index ?? 0) + 1, snippet: trimmed.slice(0, 180) });
    }
    return results;
  };
}

const BUILTIN_RULES = [
  { id: 'SEC-001', title: 'Hardcoded secret or credential literal', category: 'security', severity: 'critical',
    match: regexLineMatcher(/(?:(?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|client[_-]?secret|auth[_-]?token|db[_-]?password|private[_-]?key)\\s*[:=]\\s*['"\`][A-Za-z0-9_\\-/.+=]{12,}['"\`]|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/i, { excludeLine: /(?:MY_|YOUR_|EXAMPLE|PLACEHOLDER|CHANGEME|process\\.env|import\\.meta\\.env|\\$\\{)/i }) },
  { id: 'SEC-002', title: 'SQL query built with string interpolation', category: 'security', severity: 'critical',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb', '.php'],
    match: regexLineMatcher(/(?:query|execute|raw)\\s*\\(\\s*(?:\`[^\`]*\\b(?:SELECT|INSERT|UPDATE|DELETE)\\b[^\`]*\\$\\{|['"][^'"]*\\b(?:SELECT|INSERT|UPDATE|DELETE)\\b[^'"]*['"]\\s*\\+)/i) },
  { id: 'SEC-003', title: 'TLS certificate validation disabled', category: 'security', severity: 'critical',
    match: regexLineMatcher(/(?:rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_UNAUTHORIZED\\s*=\\s*['"]?0['"]?|verify\\s*=\\s*False|InsecureSkipVerify\\s*:\\s*true)/) },
  { id: 'SEC-004', title: 'Dynamic code execution or shell command injection', category: 'security', severity: 'critical',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
    match: regexLineMatcher(/(?:\\beval\\s*\\(|new\\s+Function\\s*\\(|(?:exec|execSync)\\s*\\(\\s*(?:\`[^\`]*\\$\\{|['"][^'"]*['"]\\s*\\+)|subprocess\\.(?:run|Popen)\\([^)]*shell\\s*=\\s*True)/) },
  { id: 'SEC-005', title: 'Unsafe HTML injection sink (XSS risk)', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.html', '.vue', '.svelte'],
    match: (_f, lines) => {
      const out = [];
      const re = /(?:dangerouslySetInnerHTML\\s*=\\s*\\{\\{\\s*__html\\s*:|\\.innerHTML\\s*=|\\bdocument\\.write\\s*\\()/;
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*')) continue;
        const m = re.exec(lines[i]);
        if (m && !/DOMPurify\\.sanitize|sanitizeHtml/i.test(lines.slice(Math.max(0, i - 6), i + 1).join('\\n'))) {
          out.push({ line: i + 1, column: (m.index ?? 0) + 1, snippet: t.slice(0, 180) });
        }
      }
      return out;
    } },
  { id: 'SEC-006', title: 'Overly permissive CORS policy', category: 'security', severity: 'high',
    match: regexLineMatcher(/(?:Access-Control-Allow-Origin['"]?\\s*[:=,]\\s*['"]\\*['"]|origin\\s*:\\s*(?:true|['"]\\*['"]))/, { excludeLine: /ALLOWED_ORIGINS/i, requireFileContent: /(?:Access-Control-Allow-Origin|\\bcors\\b|credentials\\s*:)/i }) },
  { id: 'SEC-007', title: 'Weak cryptographic hash or non-cryptographic token generator', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go'],
    match: regexLineMatcher(/(?:createHash\\s*\\(\\s*['"](?:md5|sha1)['"]\\s*\\)|hashlib\\.(?:md5|sha1)\\s*\\(|(?:token|secret|session|nonce|otp|resetCode)\\s*[:=].*Math\\.random\\s*\\()/i) },
  { id: 'SEC-008', title: 'Unrestricted network exposure (0.0.0.0/0)', category: 'security', severity: 'high',
    exts: ['.tf', '.yaml', '.yml', '.json', '.conf'],
    match: regexLineMatcher(/(?:0\\.0\\.0\\.0\\/0|::\\/0)/, { excludeLine: /(?:egress|outbound|route_table|default_route|gateway)/i }) },
  { id: 'SEC-009', title: 'Container running as privileged root user or remote pipe-to-shell', category: 'security', severity: 'high',
    namePatterns: [/Dockerfile/i, /\\.ya?ml$/i, /\\.sh$/i],
    match: (file, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        if (l.trim().startsWith('#')) continue;
        if (/curl\\s+[^|\\n]*\\|\\s*(?:ba)?sh\\b|wget\\s+[^|\\n]*\\|\\s*(?:ba)?sh\\b/i.test(l)) {
          out.push({ line: i + 1, column: 1, snippet: l.trim().slice(0, 180), detail: 'Unverified remote script piped directly into shell.' });
        }
        if (/^\\s*USER\\s+root\\b/i.test(l) || /privileged\\s*:\\s*true/i.test(l)) {
          out.push({ line: i + 1, column: 1, snippet: l.trim().slice(0, 180), detail: 'Workload explicitly requests root or privileged execution.' });
        }
      }
      if (/Dockerfile/i.test(file.path) && !/^\\s*USER\\s+(?!root\\b)\\S+/im.test(file.content)) {
        const idx = lines.findIndex((l) => /^\\s*FROM\\s+/i.test(l));
        out.push({ line: idx >= 0 ? idx + 1 : 1, column: 1, snippet: (lines[idx >= 0 ? idx : 0] ?? 'Dockerfile').trim(), detail: 'Dockerfile does not switch to a non-root USER before runtime.' });
      }
      return out;
    } },
  { id: 'SEC-010', title: 'Unpinned dependency version or floating container tag', category: 'security', severity: 'medium',
    namePatterns: [/package\\.json$/i, /Dockerfile/i, /\\.ya?ml$/i],
    match: regexLineMatcher(/(?:"[^"]+"\\s*:\\s*"(?:\\*|latest)"|^\\s*FROM\\s+\\S+:latest\\b|image:\\s*\\S+:latest\\b)/i) },
  { id: 'SEC-011', title: 'Potential SSRF via unvalidated request URL', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\b(?:fetch|axios\\.(?:get|post|put|delete|request))\\s*\\(\\s*(?:req\\.(?:query|body|params)|request\\.(?:query|body|params)|params\\.|ctx\\.(?:query|request\\.body))/i) },
  { id: 'SEC-012', title: 'Potential path traversal with user-controlled input', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync)\\s*\\([^)\\n]*(?:req\\.(?:query|body|params)|request\\.(?:query|body|params))/i) },
  { id: 'SEC-013', title: 'Cookie set with insecure client-side or plaintext options', category: 'security', severity: 'medium',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (_f, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*')) continue;
        if (/\\bres\\.cookie\\s*\\(/.test(lines[i]) && /httpOnly\\s*:\\s*false|secure\\s*:\\s*false/i.test(lines.slice(i, Math.min(lines.length, i + 7)).join('\\n'))) {
          out.push({ line: i + 1, column: Math.max(1, lines[i].indexOf('res.cookie') + 1), snippet: t.slice(0, 180), detail: 'Cookie explicitly disables httpOnly or secure protection.' });
        }
      }
      return out;
    } },
  { id: 'REL-001', title: 'Outbound HTTP call without explicit timeout', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (_f, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*')) continue;
        if (/\\b(?:fetch|axios\\.(?:get|post|put|delete|request))\\s*\\(/.test(lines[i]) && !/(?:signal|timeout|AbortController|AbortSignal)/i.test(lines.slice(i, Math.min(lines.length, i + 7)).join('\\n'))) {
          out.push({ line: i + 1, column: Math.max(1, lines[i].search(/\\b(?:fetch|axios)/) + 1), snippet: t.slice(0, 180), detail: 'No timeout or AbortSignal found within call options.' });
        }
      }
      return out;
    } },
  { id: 'REL-002', title: 'Blocking synchronous I/O inside runtime service path', category: 'disruption', severity: 'high',
    exts: ['.ts', '.js', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\b(?:readFileSync|writeFileSync|appendFileSync|readdirSync|execSync|spawnSync)\\s*\\(/, { excludeFilePath: /(?:^|\\/)(?:vite\\.config\\.|webpack\\.config\\.|rollup\\.config\\.|scripts\\/)/i }) },
  { id: 'REL-003', title: 'Single-replica deployment or missing health/readiness probes', category: 'disruption', severity: 'critical',
    exts: ['.yaml', '.yml'],
    match: (file, lines) => {
      const out = [];
      const isDep = /kind:\\s*Deployment\\b/i.test(file.content);
      for (let i = 0; i < lines.length; i++) {
        if (/^\\s*replicas:\\s*1\\b/.test(lines[i])) out.push({ line: i + 1, column: 1, snippet: lines[i].trim(), detail: 'Single replica creates a single point of failure during rollouts or host failures.' });
      }
      if (isDep) {
        const idx = lines.findIndex((l) => /containers:/i.test(l));
        const snip = (lines[idx >= 0 ? idx : 0] ?? 'containers:').trim();
        if (!/readinessProbe:/i.test(file.content)) out.push({ line: idx >= 0 ? idx + 1 : 1, column: 1, snippet: snip, detail: 'Deployment lacks a readinessProbe; traffic can route to unready pods during rollout.' });
        if (!/limits:/i.test(file.content)) out.push({ line: idx >= 0 ? idx + 1 : 1, column: 1, snippet: snip, detail: 'Container omits memory/CPU resource limits, risking noisy-neighbor node OOM crashes.' });
      }
      return out;
    } },
  { id: 'REL-004', title: 'Destructive database migration without safe expand-contract guard', category: 'disruption', severity: 'critical',
    exts: ['.sql', '.ts', '.js', '.py'],
    match: regexLineMatcher(/\\b(?:DROP\\s+TABLE|TRUNCATE\\s+TABLE|ALTER\\s+TABLE\\s+\\S+\\s+DROP\\s+COLUMN)\\b/i) },
  { id: 'REL-005', title: 'Unbounded database query or missing pagination limit', category: 'disruption', severity: 'medium',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.sql', '.py'],
    match: (_f, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*') || t.startsWith('#') || t.startsWith('--')) continue;
        if (/\\bSELECT\\s+\\*\\s+FROM\\b/i.test(lines[i])) {
          if (!/\\bLIMIT\\b/i.test(lines.slice(i, Math.min(lines.length, i + 4)).join(' '))) out.push({ line: i + 1, column: 1, snippet: t.slice(0, 180), detail: 'SELECT * query has no LIMIT clause.' });
        } else if (/\\.findMany\\s*\\(\\s*(?:\\{\\s*\\}|\\s*)\\)/.test(lines[i])) {
          out.push({ line: i + 1, column: 1, snippet: t.slice(0, 180), detail: 'Unbounded findMany() without pagination take limit.' });
        }
      }
      return out;
    } },
  { id: 'REL-006', title: 'Swallowed exception in empty catch block', category: 'disruption', severity: 'medium',
    exts: ['.ts', '.tsx', '.js', '.jsx'],
    match: regexLineMatcher(/catch\\s*(?:\\([^)]*\\))?\\s*\\{\\s*\\}/) },
  { id: 'REL-007', title: 'Hardcoded single-region cloud endpoint or raw IP address', category: 'disruption', severity: 'medium',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.json', '.yaml', '.yml', '.env', '.conf'],
    match: regexLineMatcher(/(?:https?:\\/\\/(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?|https?:\\/\\/[a-z0-9.-]*\\.(?:us-east-1|eu-west-1|eastus|westus2)\\.(?:amazonaws\\.com|azurewebsites\\.net|database\\.windows\\.net))/i, { excludeLine: /(?:127\\.0\\.0\\.1|0\\.0\\.0\\.0|localhost|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.)/i }) },
  { id: 'REL-008', title: 'Infinite retry loop without backoff or circuit breaker cap', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go'],
    match: (_f, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*') || t.startsWith('#')) continue;
        if (/while\\s*\\(\\s*(?:true|1)\\s*\\)/.test(lines[i])) {
          const w = lines.slice(i, Math.min(lines.length, i + 10)).join('\\n');
          if (/(?:fetch|axios|retry|request|connect|query)/i.test(w) && !/(?:maxRetries|maxAttempts|backoff|circuit)/i.test(w)) {
            out.push({ line: i + 1, column: 1, snippet: t.slice(0, 180), detail: 'Unbounded while(true) retry loop without retry cap or exponential backoff.' });
          }
        }
      }
      return out;
    } },
  { id: 'REL-009', title: 'Unbounded Promise.all fan-out over dynamic array', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (_f, lines) => {
      const out = [];
      for (let i = 0; i < lines.length; i++) {
        const t = lines[i].trim();
        if (t.startsWith('//') || t.startsWith('*')) continue;
        if (/Promise\\.all\\s*\\(\\s*[\\w.]+\\.map\\s*\\(/.test(lines[i])) {
          const w = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 6)).join('\\n');
          if (/(?:fetch|axios|query|execute|sendMail|publish)/i.test(w) && !/(?:pLimit|limit\\(|chunk|batch|slice\\()/i.test(w)) {
            out.push({ line: i + 1, column: Math.max(1, lines[i].indexOf('Promise.all') + 1), snippet: t.slice(0, 180), detail: 'Unbounded parallel fan-out of network or database calls without concurrency cap.' });
          }
        }
      }
      return out;
    } },
  { id: 'REL-010', title: 'Destructive global cache flush command in runtime code', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go', '.rb'],
    match: regexLineMatcher(/\\b(?:flushall|flushdb)\\s*\\(\\s*\\)/i) },
  { id: 'SEC-014', title: 'Hardcoded fallback secret when environment variable is unset', category: 'security', severity: 'critical',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/process\\.env\\.[A-Z0-9_]*(?:SECRET|JWT|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|SIGNING_KEY)[A-Z0-9_]*\\s*(?:\\|\\||\\?\\?)\\s*['"\`][^'"\`]{4,}['"\`]/i) },
  { id: 'SEC-015', title: 'Potential credential or secret logged to stdout/telemetry', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\b(?:console\\.(?:log|info|warn|error|debug)|logger\\.(?:log|info|warn|error|debug))\\s*\\([^;\\n]*\\b(?:password|passwd|apiKey|api_key|jwtSecret|privateKey|clientSecret|authToken|authorization)\\b/i, { excludeLine: /(?:redacted|masked|\\[REDACTED\\]|length|missing|required|invalid|must be|not set)/i }) },
  { id: 'SEC-016', title: 'Potential open redirect from unvalidated request input', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\bres\\.redirect\\s*\\(\\s*(?:\\d{3}\\s*,\\s*)?(?:req\\.(?:query|body|params)|request\\.(?:query|body|params))/i) },
  { id: 'REL-011', title: 'Blocking Redis KEYS * command in runtime path', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb'],
    match: regexLineMatcher(/\\b(?:redis|cache|client)\\s*\\.\\s*keys\\s*\\(\\s*['"\`][^'"\`]*\\*[^'"\`]*['"\`]/i) },
  { id: 'REL-012', title: 'Blocking CREATE INDEX without CONCURRENTLY in SQL migration', category: 'disruption', severity: 'medium',
    exts: ['.sql'],
    match: regexLineMatcher(/\\bCREATE\\s+(?:UNIQUE\\s+)?INDEX\\s+(?!CONCURRENTLY\\b)/i, { excludeLine: /CONCURRENTLY/i }) },
  { id: 'SEC-017', title: 'Unsafe deserialization of untrusted payloads', category: 'security', severity: 'critical',
    exts: ['.py', '.java', '.kt', '.rb', '.php'],
    match: regexLineMatcher(/\\b(?:pickle\\.loads?|cPickle\\.loads?|yaml\\.load\\s*\\([^)\\n]*(?!SafeLoader)|ObjectInputStream\\s*\\(|Marshal\\.load\\s*\\(|unserialize\\s*\\()/i, { excludeLine: /(?:safe_load|SafeLoader|CSafeLoader)/i }) },
  { id: 'SEC-018', title: 'Plaintext HTTP URL used with credentials or sensitive endpoint', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.yaml', '.yml', '.env', '.conf'],
    match: regexLineMatcher(/http:\\/\\/(?!localhost\\b|127\\.0\\.0\\.1\\b|0\\.0\\.0\\.0\\b|\\[::1\\])[^\\s'"\`]*\\b(?:auth|login|oauth|token|secret|password|billing|payment|checkout|admin)\\b/i, { excludeLine: /(?:example\\.com|schema\\.org|w3\\.org|xmlns|test\\.local)/i }) },
  { id: 'SEC-019', title: 'World-writable or world-executable permissions (chmod 777)', category: 'security', severity: 'high',
    exts: ['.sh', '.ts', '.js', '.py', '.go', '.tf', '.yaml', '.yml'],
    namePatterns: [/Dockerfile/i],
    match: regexLineMatcher(/(?:\\bchmod\\s+(?:-[A-Za-z]+\\s+)*0?777\\b|\\b(?:chmod|chmodSync|os\\.chmod)\\s*\\([^,\\n]+,\\s*(?:0o?|['"])?0?777\\b)/i) },
  { id: 'REL-013', title: 'Dynamic RegExp constructed from request input (ReDoS risk)', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\bnew\\s+RegExp\\s*\\(\\s*(?:req\\.(?:query|body|params)|request\\.(?:query|body|params)|params\\.|ctx\\.(?:query|request\\.body))/i) },
  { id: 'SEC-020', title: 'Public cloud storage bucket ACL or allUsers IAM binding', category: 'security', severity: 'high',
    exts: ['.tf', '.yaml', '.yml', '.json'],
    match: regexLineMatcher(/(?:\\bacl\\s*[:=]\\s*['"](?:public-read|public-read-write)['"]|['"](?:allUsers|allAuthenticatedUsers)['"])/i) },
  { id: 'SEC-021', title: 'Potential prototype pollution from unsafe request object merge', category: 'security', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/(?:Object\\.assign\\s*\\([^,\\n]+,\\s*(?:req\\.(?:body|query)|request\\.(?:body|query))\\b|__proto__|constructor\\.prototype)/i) },
  { id: 'REL-014', title: 'Abrupt process.exit() inside runtime application code', category: 'disruption', severity: 'high',
    exts: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\\bprocess\\.exit\\s*\\(/, { excludeFilePath: /(?:^|\\/)(?:scripts\\/|cli\\/|bin\\/|vite\\.config\\.|webpack\\.config\\.)/i, excludeLine: /exitCode/i }) },
  { id: 'REL-015', title: 'Full-table random sort via ORDER BY RAND() / RANDOM()', category: 'disruption', severity: 'high',
    exts: ['.sql', '.ts', '.tsx', '.js', '.jsx', '.py', '.go', '.rb', '.php'],
    match: regexLineMatcher(/\\bORDER\\s+BY\\s+(?:RAND|RANDOM)\\s*\\(\\s*\\)/i) },
];

function walkFiles(rootDir, currentDir = rootDir, out = []) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    const abs = path.join(currentDir, entry.name);
    const rel = path.relative(rootDir, abs).replace(/\\\\/g, '/');
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name.toLowerCase())) walkFiles(rootDir, abs, out);
    } else if (entry.isFile() && !shouldSkipPath(rel)) {
      const stat = fs.statSync(abs);
      if (stat.size > 1_000_000) continue;
      const content = fs.readFileSync(abs, 'utf8');
      if (content.includes('\\0')) continue;
      out.push({ path: rel, content });
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  console.log('Usage: node comply-os-scan.mjs [--dir .] [--policy policy.json] [--suppressions suppressions.json] [--format text|json|sarif|markdown] [--output file]');
  process.exit(0);
}

const policy = args.policy ? { ...DEFAULT_POLICY, ...JSON.parse(fs.readFileSync(args.policy, 'utf8')) } : DEFAULT_POLICY;
const rawSup = args.suppressions ? JSON.parse(fs.readFileSync(args.suppressions, 'utf8')) : DEFAULT_SUPPRESSIONS;
const suppList = Array.isArray(rawSup) ? rawSup : (Array.isArray(rawSup?.suppressions) ? rawSup.suppressions : []);
const suppByFp = new Map(suppList.map((s) => [s.fingerprint, s]));

const customCompiled = (policy.customRules ?? []).flatMap((def) => {
  if (!def?.id || !def?.pattern || def.pattern.length > 240) return [];
  try {
    const re = new RegExp(def.pattern, def.caseInsensitive === false ? 'g' : 'gi');
    const exts = Array.isArray(def.fileExtensions) && def.fileExtensions.length > 0
      ? def.fileExtensions.map((e) => (e.startsWith('.') ? e.toLowerCase() : \`.\${e.toLowerCase()}\`))
      : undefined;
    return [{ id: def.id, title: def.title || def.id, category: def.category || 'security', severity: def.severity || 'medium', exts, match: regexLineMatcher(re) }];
  } catch { return []; }
});

const disabled = new Set(policy.disabledRuleIds ?? []);
const rules = [...BUILTIN_RULES, ...customCompiled].filter((r) => !disabled.has(r.id));
const files = walkFiles(path.resolve(args.dir));

const findings = [];
for (const file of files) {
  const lines = file.content.split(/\\r?\\n/);
  const ext = getExt(file.path);
  for (const rule of rules) {
    if (rule.exts || rule.namePatterns) {
      const okExt = rule.exts ? rule.exts.includes(ext) : false;
      const okName = rule.namePatterns ? rule.namePatterns.some((re) => re.test(file.path)) : false;
      if (!okExt && !okName) continue;
    }
    for (const hit of rule.match(file, lines)) {
      const fp = computeFingerprint(rule.id, file.path, hit.snippet, hit.detail);
      const sup = suppByFp.get(fp);
      const expired = sup ? isSuppressionExpired(sup) : false;
      const suppressed = Boolean(sup && !expired);
      findings.push({
        ruleId: rule.id, title: rule.title, category: rule.category, severity: rule.severity,
        filePath: file.path, line: hit.line, column: hit.column, snippet: redactSecrets(hit.snippet),
        detail: hit.detail, fingerprint: fp, suppressed,
        suppressionReason: suppressed ? sup.reason : undefined,
        suppressionOwner: sup?.owner, suppressionExpiresAt: sup?.expiresAt, suppressionExpired: expired,
      });
    }
  }
}

const active = findings.filter((f) => !f.suppressed);
const crit = active.filter((f) => f.severity === 'critical').length;
const highSec = active.filter((f) => f.severity === 'high' && f.category === 'security').length;
const highRel = active.filter((f) => f.severity === 'high' && f.category === 'disruption').length;
const highTotal = highSec + highRel;
const rollbackHits = active.filter((f) => f.ruleId === 'REL-004').length;

const reasons = [];
if (policy.requireRollbackGuard && rollbackHits > 0) reasons.push(\`Rollback guard rejected \${rollbackHits} destructive migration(s) (REL-004).\`);
if (policy.blockOnNewCritical && crit > 0) reasons.push(\`\${crit} critical finding(s) detected.\`);
if (crit > policy.maxTotalCritical) reasons.push(\`Critical findings (\${crit}) exceed policy ceiling (\${policy.maxTotalCritical}).\`);
if (policy.blockOnNewHighSecurity && highSec > 0) reasons.push(\`\${highSec} high-severity security risk(s) detected.\`);
if (policy.blockOnNewHighDisruption && highRel > 0) reasons.push(\`\${highRel} high-severity disruption hazard(s) detected.\`);
const blocked = reasons.length > 0;

let rendered = '';
if (args.format === 'json') {
  rendered = JSON.stringify({ tool: 'Comply OS', rulePackVersion: '${RULE_PACK_VERSION}', redacted: true, filesScanned: files.length, blocked, reasons, summary: { active: active.length, suppressed: findings.length - active.length, critical: crit, high: highTotal }, findings }, null, 2);
} else if (args.format === 'sarif') {
  rendered = JSON.stringify({
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'Comply OS', version: '1.0.0', rules: Array.from(new Map(findings.map((f) => [f.ruleId, f])).values()).map((f) => ({ id: f.ruleId, shortDescription: { text: f.title } })) } },
      properties: { redacted: true, rulePackVersion: '${RULE_PACK_VERSION}' },
      results: findings.map((f) => ({
        ruleId: f.ruleId,
        level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
        message: { text: \`\${f.title}\${f.detail ? \`: \${f.detail}\` : ''}\` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.filePath }, region: { startLine: f.line, startColumn: f.column, snippet: { text: f.snippet } } } }],
        fingerprints: { complyOsFingerprint: f.fingerprint },
        ...(f.suppressed ? { suppressions: [{ kind: 'inSource', status: 'accepted', justification: f.suppressionReason }] } : {}),
      })),
    }],
  }, null, 2);
} else if (args.format === 'markdown') {
  rendered = [
    \`# Comply OS CI Scan Report\`,
    \`- **Files Scanned:** \${files.length}\`,
    \`- **Active Findings:** \${active.length} (Critical: \${crit}, High: \${highTotal})\`,
    \`- **Verdict:** \${blocked ? 'BLOCK' : highTotal > policy.maxTotalHigh ? 'WARN' : 'PASS'}\`,
    '',
    ...active.map((f) => \`- **[\${f.severity.toUpperCase()}] \${f.ruleId}** \\\`\${f.filePath}:\${f.line}\\\` — \${f.title}\`),
  ].join('\\n');
} else {
  const lines = [\`[Comply OS] Scanned \${files.length} file(s) with \${rules.length} active rule(s).\`];
  for (const f of findings) {
    if (f.suppressed) lines.push(\`SKIP [\${f.ruleId}] \${f.filePath}:\${f.line} (suppressed: \${f.suppressionReason})\`);
    else lines.push(\`[\${f.severity.toUpperCase()}] [\${f.ruleId}] \${f.filePath}:\${f.line} — \${f.title}\${f.suppressionExpired ? ' [EXPIRED WAIVER]' : ''}\`);
  }
  if (blocked) {
    for (const r of reasons) lines.push(\`[Comply OS] BLOCKED: \${r}\`);
  } else if (highTotal > policy.maxTotalHigh) {
    lines.push(\`[Comply OS] ADVISORY: High findings (\${highTotal}) exceed advisory threshold (\${policy.maxTotalHigh}).\`);
  } else {
    lines.push(\`[Comply OS] PASS: \${active.length} active finding(s), \${findings.length - active.length} suppressed.\`);
  }
  rendered = lines.join('\\n');
}

if (args.output) {
  fs.writeFileSync(args.output, rendered + '\\n', 'utf8');
  console.log(\`[Comply OS] Wrote \${args.format} report to \${args.output}\`);
} else {
  console.log(rendered);
}
process.exit(blocked ? 1 : 0);
`;
}

export function generateGitHubActionsYaml(): string {
  return `name: Comply OS Local Security & Outage Gate

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  comply-os:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v7

      - name: Setup Node.js
        uses: actions/setup-node@v7
        with:
          node-version: 22

      - name: Run zero-dependency Comply OS scan
        run: |
          node scripts/comply-os-scan.mjs \\
            --dir . \\
            --policy comply-os.policy.json \\
            --format sarif \\
            --output comply-os.sarif

      - name: Upload redacted SARIF report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: comply-os-sarif
          path: comply-os.sarif
          if-no-files-found: ignore
`;
}

export function generateGitLabCiYaml(): string {
  return `comply_os_gate:
  image: node:22-alpine
  stage: test
  script:
    - node scripts/comply-os-scan.mjs --dir . --policy comply-os.policy.json --format sarif --output comply-os.sarif
  artifacts:
    when: always
    paths:
      - comply-os.sarif
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`;
}

function escapeCsvCell(value: string | number | undefined): string {
  const raw = String(value ?? '');
  // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function exportHistoryCsv(history: HistoryRecord[]): string {
  const header = [
    'id',
    'kind',
    'title',
    'subtitle',
    'verdict',
    'critical',
    'high',
    'medium',
    'low',
    'files_scanned',
    'introduced',
    'resolved',
    'created_at',
  ].join(',');

  const rows = history.map((r) =>
    [
      r.id,
      r.kind,
      r.title,
      r.subtitle,
      r.verdict,
      r.criticalCount,
      r.highCount,
      r.mediumCount,
      r.lowCount,
      r.filesScanned,
      r.introducedCount ?? '',
      r.resolvedCount ?? '',
      r.createdAt,
    ]
      .map(escapeCsvCell)
      .join(',')
  );

  return [header, ...rows].join('\n');
}

export function exportFindingsCsv(findings: AuditReport['findings']): string {
  const header = [
    'rule_id',
    'severity',
    'category',
    'title',
    'file_path',
    'line',
    'column',
    'cwe_or_pattern',
    'suppressed',
    'suppression_owner',
    'suppression_expires_at',
    'suppression_expired',
    'snippet_redacted',
    'remediation',
  ].join(',');

  const rows = findings.map((f) =>
    [
      f.ruleId,
      f.severity,
      f.category,
      f.title,
      f.filePath,
      f.line,
      f.column,
      f.cweOrPattern,
      f.suppressed ? 'true' : 'false',
      f.suppressionOwner ?? '',
      f.suppressionExpiresAt ?? '',
      f.suppressionExpired ? 'true' : 'false',
      redactSecrets(f.snippet),
      f.remediation,
    ]
      .map(escapeCsvCell)
      .join(',')
  );

  return [header, ...rows].join('\n');
}


