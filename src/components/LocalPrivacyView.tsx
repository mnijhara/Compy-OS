import React, { useMemo, useRef, useState } from 'react';
import { Check, Copy, Download, HardDrive, Lock, ShieldCheck, Terminal, Upload } from 'lucide-react';
import type { AuditPolicy, SuppressionEntry } from '../engine/types';
import {
  generateLocalGateHookScript,
  generateNodeCiRunnerScript,
  parseAndValidatePolicyJson,
} from '../engine/export';
import { triggerLocalDownload } from '../utils/localFileReader';
import { estimateLocalStorageBytes } from '../utils/storage';

interface LocalPrivacyViewProps {
  policy: AuditPolicy;
  suppressions: SuppressionEntry[];
  totalScansThisSession: number;
  onImportPolicy: (next: AuditPolicy) => void;
}

export function LocalPrivacyView({
  policy,
  suppressions,
  totalScansThisSession,
  onImportPolicy,
}: LocalPrivacyViewProps) {
  const [scriptMode, setScriptMode] = useState<'bash' | 'node'>('bash');
  const [copiedScript, setCopiedScript] = useState(false);
  const [copiedPolicy, setCopiedPolicy] = useState(false);
  const [importStatus, setImportStatus] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);
  const policyFileInputRef = useRef<HTMLInputElement>(null);

  const hookScript = useMemo(
    () => generateLocalGateHookScript(policy, suppressions),
    [policy, suppressions]
  );
  const nodeRunnerScript = useMemo(
    () => generateNodeCiRunnerScript(policy, suppressions),
    [policy, suppressions]
  );
  const activeScript = scriptMode === 'node' ? nodeRunnerScript : hookScript;
  const activeScriptFilename =
    scriptMode === 'node' ? 'comply-os-scan.mjs' : 'comply-os-pre-push.sh';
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
                className="inline-flex items-center p-0.5 bg-slate-100 border border-slate-200 rounded-md"
                role="tablist"
                aria-label="CLI runner format"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={scriptMode === 'bash'}
                  onClick={() => {
                    setScriptMode('bash');
                    setCopiedScript(false);
                  }}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                    scriptMode === 'bash'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Git Hook (.sh)
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={scriptMode === 'node'}
                  onClick={() => {
                    setScriptMode('node');
                    setCopiedScript(false);
                  }}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                    scriptMode === 'node'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Node.js CI (.mjs)
                </button>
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
                  triggerLocalDownload(
                    activeScriptFilename,
                    activeScript,
                    scriptMode === 'node' ? 'text/javascript' : 'text/x-shellscript'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {scriptMode === 'node' ? 'Download .mjs' : 'Download .sh'}
              </button>
            </div>
          </div>

          <div className="p-5">
            {scriptMode === 'bash' ? (
              <p className="text-xs text-slate-600 mb-3">
                Drop this script into <code className="text-slate-800">.git/hooks/pre-push</code> (scans committed changes being pushed) or run with <code className="text-slate-800">--pre-commit</code> for staged files. Enforces all 23 built-in rules, {policy.customRules?.length ?? 0} custom rule{(policy.customRules?.length ?? 0) === 1 ? '' : 's'}, disabled rules, and {suppressions.length} local suppression{suppressions.length === 1 ? '' : 's'}.
              </p>
            ) : (
              <p className="text-xs text-slate-600 mb-3">
                Zero-dependency cross-platform runner for Node.js 18+ (Linux, macOS, Windows, GitHub Actions, GitLab CI, Jenkins). Run{' '}
                <code className="text-slate-800">node comply-os-scan.mjs --dir . --format sarif --output comply-os.sarif</code>
                . Honors exact fingerprints, suppression expiry, secret redaction, all 23 built-in rules, and {policy.customRules?.length ?? 0} custom rule{(policy.customRules?.length ?? 0) === 1 ? '' : 's'}.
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
    </div>
  );
}
