import { redactSecrets } from './export';
import { mapRuleCodeToFrameworks } from './frameworks';
import type { ExternalFinding } from './liveAudit';

/**
 * Generates a standalone zero-dependency Node.js script that inspects local
 * git commit history (including previously removed credentials) without
 * uploading any commits or source code off the user's machine.
 */
export function generateGitHistorySecretScript(): string {
  return `#!/usr/bin/env node
/**
 * Comply OS — Local Git History Secret Scanner
 * Scans past commits (including deleted/reverted files) strictly on this machine.
 * Requires Node.js 18+ and git. Zero network requests. Zero secret values printed.
 *
 * Usage:
 *   node comply-os-git-history.mjs > git-history-secrets.json
 */
import { execFileSync } from 'node:child_process';

const MAX_COMMITS = Number(process.env.COMPLY_MAX_COMMITS || 500);

const PATTERNS = [
  { id: 'HIST-AWS-KEY', label: 'AWS Access Key ID', re: /\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b/g },
  { id: 'HIST-GH-TOKEN', label: 'GitHub Token', re: /\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\\b|\\bgithub_pat_[A-Za-z0-9_]{22,}\\b/g },
  { id: 'HIST-STRIPE-KEY', label: 'Stripe Live Secret Key', re: /\\bsk_live_[A-Za-z0-9]{20,}\\b/g },
  { id: 'HIST-PRIVATE-KEY', label: 'PEM Private Key Header', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { id: 'HIST-GOOGLE-KEY', label: 'Google API Key', re: /\\bAIza[0-9A-Za-z_-]{35}\\b/g },
  { id: 'HIST-SLACK-TOKEN', label: 'Slack Token', re: /\\bxox[baprs]-[A-Za-z0-9-]{16,}\\b/g },
];

function redact(s) {
  return s
    .replace(/\\b((?:AKIA|ASIA)[0-9A-Z]{4})[0-9A-Z]{12}\\b/g, '$1[REDACTED]')
    .replace(/\\b((?:ghp|gho|ghu|ghs|ghr|sk_live)_[A-Za-z0-9]{4})[A-Za-z0-9_]+\\b/g, '$1[REDACTED]')
    .replace(/\\b(AIza[0-9A-Za-z_-]{4})[0-9A-Za-z_-]+\\b/g, '$1[REDACTED]')
    .replace(/\\b(xox[baprs]-[A-Za-z0-9]{4})[A-Za-z0-9-]+\\b/g, '$1[REDACTED]');
}

let rawLog = '';
try {
  rawLog = execFileSync(
    'git',
    ['log', '--all', '-n', String(MAX_COMMITS), '-p', '--no-color', '--format=@@@COMMIT@@@%H|%ad|%an|%s', '--date=short'],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
  );
} catch (err) {
  console.error('Failed to read git history. Run inside a git repository:', err.message);
  process.exit(1);
}

const findings = [];
let currentCommit = '';
let currentDate = '';
let currentFile = '';

for (const line of rawLog.split(/\\r?\\n/)) {
  if (line.startsWith('@@@COMMIT@@@')) {
    const parts = line.slice(12).split('|');
    currentCommit = (parts[0] || '').slice(0, 10);
    currentDate = parts[1] || '';
    continue;
  }
  if (line.startsWith('+++ b/')) {
    currentFile = line.slice(6);
    continue;
  }
  if (!line.startsWith('+') || line.startsWith('+++')) continue;
  const added = line.slice(1);
  for (const rule of PATTERNS) {
    rule.re.lastIndex = 0;
    if (rule.re.test(added)) {
      findings.push({
        ruleCode: rule.id,
        label: rule.label,
        commit: currentCommit,
        date: currentDate,
        file: currentFile,
        redactedMatch: redact(added.trim().slice(0, 120)),
        remediation: 'Rotate this credential immediately — deleting it in a later commit does NOT remove it from git history. Rewrite history only after rotation.',
      });
    }
  }
}

console.log(JSON.stringify({
  tool: 'Comply OS Git History Secret Scanner',
  scannedCommitsLimit: MAX_COMMITS,
  scannedAt: new Date().toISOString(),
  findingsCount: findings.length,
  findings,
}, null, 2));
`;
}

export function generateVendorAuditRequestMessage(targetSystem = 'your delivered application'): string {
  return `Subject: Security Assurance Request — Local Comply OS Audit (${targetSystem})

Hi Team,

As part of our vendor security & DPDP Rules (Rule 6) assurance process, please run a local Comply OS check on ${targetSystem} and share back the exported JSON evidence file.

Why this is safe for your IP:
- You do NOT need to upload your source code to us or to Comply OS.
- Run it entirely inside your environment using https://complyos.online/ (Local CLI & Privacy -> Vendor Mode).
- All secrets are automatically redacted before export, and the report includes a SHA-256 integrity hash.

Please reply with:
1. The exported JSON dossier (with SHA-256 checksum)
2. Remediation dates for any Critical or High findings
3. Written owner + reason + expiry date for any accepted risks

Thank you.`;
}

/**
 * Build a pre-filled GitHub issue URL ONLY for a repo the customer
 * explicitly chose. Returns null otherwise — never fall back to a
 * default/public repo, or a customer could post their own domain and
 * weakness in public by clicking a finding link.
 */
export function buildGitHubIssueUrl(
  repoSlug: string,
  finding: ExternalFinding,
  targetLabel: string
): string | null {
  const cleanRepo = repoSlug.replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '');
  const codeTag = finding.code ? `[${finding.code}] ` : '';
  const fw = mapRuleCodeToFrameworks(finding.code);
  const title = `${finding.severity.toUpperCase()}: ${codeTag}${finding.title}`;
  const body = [
    `**Target:** ${targetLabel}`,
    `**Severity:** ${finding.severity.toUpperCase()}`,
    `**Source:** ${finding.source}`,
    `**DPDP Rules:** ${fw.dpdpRule6}`,
    `**CERT-In:** ${fw.certIn}`,
    '',
    `**Observed:**`,
    `\`${redactSecrets(finding.observed)}\``,
    '',
    `**Why it matters:** ${finding.impact}`,
    '',
    `**Fix:** ${finding.remediation}`,
    ...(finding.fixCommand ? ['', '```', redactSecrets(finding.fixCommand), '```'] : []),
  ].join('\n');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleanRepo) || cleanRepo === 'owner/repo') {
    return null;
  }
  const base = `https://github.com/${cleanRepo}/issues/new`;
  return `${base}?title=${encodeURIComponent(title)}&body=${encodeURIComponent(body)}`;
}

export function buildJiraTicketText(finding: ExternalFinding, targetLabel: string): string {
  const codeTag = finding.code ? `[${finding.code}] ` : '';
  const fw = mapRuleCodeToFrameworks(finding.code);
  return [
    `h3. ${finding.severity.toUpperCase()} — ${codeTag}${finding.title}`,
    `*Target:* ${targetLabel}`,
    `*Source:* ${finding.source}`,
    `*DPDP Rules:* ${fw.dpdpRule6}`,
    `*CERT-In:* ${fw.certIn}`,
    `*Observed:* {{${redactSecrets(finding.observed)}}}`,
    `*Impact:* ${finding.impact}`,
    `*Remediation:* ${finding.remediation}`,
    ...(finding.fixCommand ? ['{code}', redactSecrets(finding.fixCommand), '{code}'] : []),
  ].join('\n');
}

export async function sha256Hex(text: string): Promise<string> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const data = new TextEncoder().encode(text);
    const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-unavailable';
}
