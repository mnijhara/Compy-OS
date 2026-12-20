import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, HardDrive, Lock, ShieldCheck, Terminal } from 'lucide-react';
import type { AuditPolicy } from '../engine/types';
import { generateLocalGateHookScript } from '../engine/export';
import { triggerLocalDownload } from '../utils/localFileReader';
import { estimateLocalStorageBytes } from '../utils/storage';

interface LocalPrivacyViewProps {
  policy: AuditPolicy;
  totalScansThisSession: number;
}

export function LocalPrivacyView({
  policy,
  totalScansThisSession,
}: LocalPrivacyViewProps) {
  const [copiedScript, setCopiedScript] = useState(false);
  const [copiedPolicy, setCopiedPolicy] = useState(false);

  const hookScript = useMemo(() => generateLocalGateHookScript(policy), [policy]);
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
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-4 border-b border-slate-200">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900">
                Local Git Pre-Push / CI Gate Script
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => copyText(hookScript, 'script')}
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
                  triggerLocalDownload('comply-os-pre-push.sh', hookScript, 'text/x-shellscript')
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download .sh
              </button>
            </div>
          </div>

          <div className="p-5">
            <p className="text-xs text-slate-600 mb-3">
              Drop this script into <code className="text-slate-800">.git/hooks/pre-push</code> or your self-hosted build runner to enforce your current Comply OS thresholds on every feature rollout.
            </p>
            <pre className="p-4 bg-slate-50 border border-slate-200 text-slate-800 rounded-md overflow-x-auto font-mono text-[11px] leading-relaxed">
              <code>{hookScript}</code>
            </pre>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between gap-2 px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">
              comply-os.policy.json
            </h2>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => copyText(policyJson, 'policy')}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
              >
                {copiedPolicy ? 'Copied' : 'Copy JSON'}
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerLocalDownload('comply-os.policy.json', policyJson, 'application/json')
                }
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 whitespace-nowrap"
              >
                Download
              </button>
            </div>
          </div>

          <div className="p-5">
            <p className="text-xs text-slate-600 mb-3">
              Commit this policy file alongside your codebase so every developer enforces the same rollout blocking rules locally.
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
