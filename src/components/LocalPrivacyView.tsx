import React, { useMemo, useRef, useState } from 'react';
import { Check, Copy, Download, HardDrive, Lock, ShieldCheck, Terminal, Trash2, Upload } from 'lucide-react';
import { BUILTIN_RULES, RULE_PACK_VERSION } from '../engine/rules';
import {
  generateGitHistorySecretScript,
  generateVendorAuditRequestMessage,
  sha256Hex,
} from '../engine/enterprise';
import type { AuditPolicy, SuppressionEntry } from '../engine/types';
import {
  generateGitHubActionsYaml,
  generateGitLabCiYaml,
  generateLocalGateHookScript,
  generateNodeCiRunnerScript,
  parseAndValidatePolicyJson,
} from '../engine/export';
import { triggerLocalDownload } from '../utils/localFileReader';
import {
  clearAllLocalData,
  estimateLocalStorageBytes,
  exportAllLocalDataJson,
  importAllLocalDataJson,
  type RestoredLocalBundle,
} from '../utils/storage';

interface LocalPrivacyViewProps {
  policy: AuditPolicy;
  suppressions: SuppressionEntry[];
  totalScansThisSession: number;
  onImportPolicy: (next: AuditPolicy) => void;
  onWipeAllData?: () => void;
  onRestoreBackup?: (bundle: RestoredLocalBundle) => void;
}

type RunnerMode = 'bash' | 'node' | 'github' | 'gitlab';

export function LocalPrivacyView({
  policy,
  suppressions,
  totalScansThisSession,
  onImportPolicy,
  onWipeAllData,
  onRestoreBackup,
}: LocalPrivacyViewProps) {
  const [scriptMode, setScriptMode] = useState<RunnerMode>('bash');
  const [copiedScript, setCopiedScript] = useState(false);
  const [copiedPolicy, setCopiedPolicy] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [backupStatus, setBackupStatus] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);
  const [importStatus, setImportStatus] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);
  const policyFileInputRef = useRef<HTMLInputElement>(null);
  const backupFileInputRef = useRef<HTMLInputElement>(null);

  const hookScript = useMemo(
    () => generateLocalGateHookScript(policy, suppressions),
    [policy, suppressions]
  );
  const nodeRunnerScript = useMemo(
    () => generateNodeCiRunnerScript(policy, suppressions),
    [policy, suppressions]
  );
  const githubYaml = useMemo(() => generateGitHubActionsYaml(), []);
  const gitlabYaml = useMemo(() => generateGitLabCiYaml(), []);

  const activeScript =
    scriptMode === 'node'
      ? nodeRunnerScript
      : scriptMode === 'github'
        ? githubYaml
        : scriptMode === 'gitlab'
          ? gitlabYaml
          : hookScript;
  const activeScriptFilename =
    scriptMode === 'node'
      ? 'comply-os-scan.mjs'
      : scriptMode === 'github'
        ? 'comply-os.yml'
        : scriptMode === 'gitlab'
          ? '.gitlab-ci.comply-os.yml'
          : 'comply-os-pre-push.sh';
  const activeMime =
    scriptMode === 'node'
      ? 'text/javascript'
      : scriptMode === 'bash'
        ? 'text/x-shellscript'
        : 'text/yaml';
  const activeDownloadLabel =
    scriptMode === 'node'
      ? 'Download .mjs'
      : scriptMode === 'bash'
        ? 'Download .sh'
        : 'Download .yml';
  const policyJson = useMemo(() => JSON.stringify(policy, null, 2), [policy]);
  const storageKb = (estimateLocalStorageBytes() / 1024).toFixed(1);

  function copyText(text: string, which: 'script' | 'policy') {
    navigator.clipboard?.writeText(text).catch(() => {});
    if (which === 'script') {
      setCopiedScript(true);
      setTimeout(() => setCopiedScript(false), 1800);
    } else {
      setCopiedPolicy(true);
      setTimeout(() => setCopiedPolicy(false), 1800);
    }
  }

  async function handlePolicyFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const raw = await file.text();
      const validated = parseAndValidatePolicyJson(raw);
      onImportPolicy(validated);
      setImportStatus({
        kind: 'success',
        message: `Imported ${file.name} locally (${validated.disabledRuleIds.length} rule(s) disabled).`,
      });
    } catch (err) {
      setImportStatus({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Invalid policy JSON file.',
      });
    }
  }

  async function handleBackupFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const raw = await file.text();
      const bundle = importAllLocalDataJson(raw);
      onRestoreBackup?.(bundle);
      setBackupStatus({
        kind: 'success',
        message: `Restored ${bundle.restoredKeyCount} local data section(s) from ${file.name}.`,
      });
    } catch (err) {
      setBackupStatus({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Invalid backup JSON file.',
      });
    }
  }

  return (
    <div className="space-y-6">
      {/* Zero-Exfiltration Local Architecture Proof */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-5 border-b border-slate-200">
          <h1 className="text-xl font-semibold text-slate-900">
            Local Execution &amp; Pre-Push Gate CLI
          </h1>
          <p className="mt-1 text-xs text-slate-600 max-w-2xl">
            Designed for air-gapped teams and security-sensitive engineering organizations. All file reading, rule evaluation, diff comparison, and history storage remain strictly inside your local browser runtime.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200">
          <div className="p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <Lock className="h-4 w-4 text-[#16A34A]" aria-hidden="true" />
              Zero Code Uploads
            </div>
            <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              0 bytes
            </p>
            <p className="mt-1 text-xs text-slate-600">
              Source files are read via the browser File System API and discarded on tab close. No remote API or LLM endpoint receives your repository.
            </p>
          </div>

          <div className="p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <HardDrive className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
              Local Storage Footprint
            </div>
            <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {storageKb} KB
            </p>
            <p className="mt-1 text-xs text-slate-600">
              Policy thresholds, finding suppressions, and audit history live strictly inside local browser storage on this device.
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload(
                    'comply-os-local-backup.json',
                    exportAllLocalDataJson(),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <Download className="h-3 w-3 text-[#1D4ED8]" aria-hidden="true" />
                Backup Data
              </button>
              <button
                type="button"
                onClick={() => backupFileInputRef.current?.click()}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <Upload className="h-3 w-3 text-[#0F766E]" aria-hidden="true" />
                Restore Backup
              </button>
              <input
                ref={backupFileInputRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => void handleBackupFileChange(e)}
              />
              {confirmWipe ? (
                <div className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      clearAllLocalData();
                      setConfirmWipe(false);
                      setBackupStatus({ kind: 'success', message: 'All local Comply OS device data wiped.' });
                      onWipeAllData?.();
                    }}
                    className="px-2.5 py-1 text-[11px] font-medium text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-md whitespace-nowrap"
                  >
                    Confirm Wipe
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmWipe(false)}
                    className="px-2 py-1 text-[11px] font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmWipe(true)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-[#DC2626] bg-red-50 hover:bg-red-100 border border-red-200 rounded-md whitespace-nowrap"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                  Wipe Device Data
                </button>
              )}
            </div>
            {backupStatus && (
              <p
                role="status"
                className={`mt-2 text-[11px] font-medium ${
                  backupStatus.kind === 'success' ? 'text-[#047857]' : 'text-[#DC2626]'
                }`}
              >
                {backupStatus.message}
              </p>
            )}
          </div>

          <div className="p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <ShieldCheck className="h-4 w-4 text-[#0F766E]" aria-hidden="true" />
              Local Session Scans
            </div>
            <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
              {totalScansThisSession}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              Deterministic static analysis runs offline in milliseconds, making it safe for proprietary web applications and internal tooling.
            </p>
          </div>
        </div>
      </section>

      {/* Pre-Push / Local CI Gate Hook Generator */}
      <section className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.35fr)_minmax(300px,0.85fr)] gap-6 items-start">
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden min-w-0">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-4 border-b border-slate-200">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-slate-600" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-slate-900">
                  Local CLI &amp; CI Gate Script
                </h2>
              </div>
              <div
                className="inline-flex flex-wrap items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md"
                role="tablist"
                aria-label="CLI runner format"
              >
                {(
                  [
                    ['bash', 'Git Hook (.sh)'],
                    ['node', 'Node.js CI (.mjs)'],
                    ['github', 'GitHub Actions'],
                    ['gitlab', 'GitLab CI'],
                  ] as const
                ).map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    role="tab"
                    aria-selected={scriptMode === mode}
                    onClick={() => {
                      setScriptMode(mode);
                      setCopiedScript(false);
                    }}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                      scriptMode === mode
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => copyText(activeScript, 'script')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                {copiedScript ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    Copy Script
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload(activeScriptFilename, activeScript, activeMime)
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {activeDownloadLabel}
              </button>
            </div>
          </div>

          <div className="p-5">
            {scriptMode === 'bash' ? (
              <p className="text-xs text-slate-600 mb-3">
                Drop this script into <code className="text-slate-800">.git/hooks/pre-push</code> (scans committed changes being pushed) or run with <code className="text-slate-800">--pre-commit</code> for staged files. Enforces all {BUILTIN_RULES.length} built-in rules, {policy.customRules?.length ?? 0} custom rule{(policy.customRules?.length ?? 0) === 1 ? '' : 's'}, disabled rules, and {suppressions.length} local suppression{suppressions.length === 1 ? '' : 's'}.
              </p>
            ) : scriptMode === 'node' ? (
              <p className="text-xs text-slate-600 mb-3">
                Zero-dependency cross-platform runner for Node.js 18+ (Linux, macOS, Windows, GitHub Actions, GitLab CI, Jenkins). Run{' '}
                <code className="text-slate-800">node comply-os-scan.mjs --dir . --format sarif --output comply-os.sarif</code>
                . Honors exact fingerprints, suppression expiry, secret redaction, all {BUILTIN_RULES.length} built-in rules, and {policy.customRules?.length ?? 0} custom rule{(policy.customRules?.length ?? 0) === 1 ? '' : 's'}.
              </p>
            ) : scriptMode === 'github' ? (
              <p className="text-xs text-slate-600 mb-3">
                Save to <code className="text-slate-800">.github/workflows/comply-os.yml</code> alongside <code className="text-slate-800">scripts/comply-os-scan.mjs</code> and <code className="text-slate-800">comply-os.policy.json</code>. Runs entirely on your runner with zero third-party SaaS uploads.
              </p>
            ) : (
              <p className="text-xs text-slate-600 mb-3">
                Include in <code className="text-slate-800">.gitlab-ci.yml</code> alongside <code className="text-slate-800">scripts/comply-os-scan.mjs</code> and <code className="text-slate-800">comply-os.policy.json</code> to block risky merge requests and store redacted SARIF artifacts.
              </p>
            )}
            <pre className="p-4 bg-slate-50 border border-slate-200 text-slate-800 rounded-md overflow-x-auto max-h-[540px] font-mono text-[11px] leading-relaxed">
              <code>{activeScript}</code>
            </pre>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">
              comply-os.policy.json
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => policyFileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                Import JSON
              </button>
              <button
                type="button"
                onClick={() => copyText(policyJson, 'policy')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                {copiedPolicy ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    Copy JSON
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload('comply-os.policy.json', policyJson, 'application/json')
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download
              </button>
              <input
                ref={policyFileInputRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => void handlePolicyFileChange(e)}
              />
            </div>
          </div>

          <div className="p-5 space-y-3">
            {importStatus && (
              <div
                role="status"
                className={`px-3 py-2 text-xs rounded-md border ${
                  importStatus.kind === 'success'
                    ? 'bg-emerald-50 border-emerald-200 text-[#047857]'
                    : 'bg-red-50 border-red-200 text-[#DC2626]'
                }`}
              >
                {importStatus.message}
              </div>
            )}
            <p className="text-xs text-slate-600">
              Commit this policy file alongside your codebase or import a team policy file to apply identical blocking rules locally.
            </p>
            <pre className="p-3.5 bg-slate-50 border border-slate-200 rounded-md overflow-x-auto font-mono text-[11px] text-slate-800 leading-relaxed">
              <code>{policyJson}</code>
            </pre>
          </div>
        </div>
      </section>

      {/* Vendor Mode, Git History Secret Scanner & Air-Gapped Rulepack Updates */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3 flex flex-col justify-between">
          <div className="space-y-1.5">
            <h2 className="text-sm font-semibold text-slate-900">Vendor Mode (No Code Shared)</h2>
            <p className="text-xs text-slate-600 leading-relaxed">
              Ask your software vendor to run Comply OS inside their own network and send back the SHA-256 checksummed JSON report — zero source code leaves the vendor.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => copyText(generateVendorAuditRequestMessage(), 'script')}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              Copy Vendor Request
            </button>
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  'comply-os-vendor-request.txt',
                  generateVendorAuditRequestMessage(),
                  'text/plain'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download .txt
            </button>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3 flex flex-col justify-between">
          <div className="space-y-1.5">
            <h2 className="text-sm font-semibold text-slate-900">Secrets in Git History</h2>
            <p className="text-xs text-slate-600 leading-relaxed">
              Find API keys, tokens, and private keys committed earlier and later deleted using our zero-dependency local scanner (<code className="font-mono">git log --all -p</code>).
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() =>
                triggerLocalDownload(
                  'comply-os-git-history.mjs',
                  generateGitHistorySecretScript(),
                  'text/javascript'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download .mjs
            </button>
            <button
              type="button"
              onClick={() => copyText('node comply-os-git-history.mjs > git-history-secrets.json', 'script')}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              Copy Run Command
            </button>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3 flex flex-col justify-between">
          <div className="space-y-1.5">
            <h2 className="text-sm font-semibold text-slate-900">Offline Rulepack Bundle</h2>
            <p className="text-xs text-slate-600 leading-relaxed">
              Export Rulepack <code className="font-mono">{RULE_PACK_VERSION}</code> ({BUILTIN_RULES.length} rules) + your policy with a SHA-256 integrity hash for air-gapped servers via approved USB/artifact transfer.
            </p>
          </div>
          <button
            type="button"
            onClick={async () => {
              const core = JSON.stringify(
                {
                  schemaVersion: '1.13.0',
                  rulepackVersion: RULE_PACK_VERSION,
                  exportedAt: new Date().toISOString(),
                  totalRules: BUILTIN_RULES.length,
                  rules: BUILTIN_RULES.map((r) => ({
                    id: r.id,
                    title: r.title,
                    category: r.category,
                    severity: r.severity,
                    cweOrPattern: r.cweOrPattern,
                  })),
                  policy,
                },
                null,
                2
              );
              const digest = await sha256Hex(core);
              triggerLocalDownload(
                `comply-os-rulepack-${RULE_PACK_VERSION}.json`,
                JSON.stringify({ sha256: digest, payload: JSON.parse(core) }, null, 2),
                'application/json'
              );
            }}
            className="self-start inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-[#0F766E] bg-[#F0FDFA] border border-[#99F6E4] hover:bg-[#CCFBF1] rounded-md whitespace-nowrap"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Export Rulepack (SHA-256)
          </button>
        </div>
      </section>
    </div>
  );
}
