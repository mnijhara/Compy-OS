import React, { useState } from 'react';
import { validateAuditUrl } from '../engine/liveAudit';
import { BUILTIN_RULES } from '../engine/rules';
import type { NavSection } from '../App';
import type { ExternalAuditMode } from './ExternalAuditView';

interface LandingPageProps {
  onLaunchConsole: (initialTab?: NavSection, externalMode?: ExternalAuditMode) => void;
  onScanFolder: () => void;
  onAuditWebsite: (url: string) => void;
}

export function LandingPage({
  onLaunchConsole,
  onScanFolder,
  onAuditWebsite,
}: LandingPageProps) {
  const [quickUrl, setQuickUrl] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!authorized) {
      setError('Tick the box below to confirm you own this website or are authorised to check it.');
      return;
    }
    const check = validateAuditUrl(quickUrl);
    if (!check.valid) {
      setError(check.error);
      return;
    }
    setError(null);
    onAuditWebsite(check.url);
  }

  return (
    <div className="pt-6 sm:pt-10 pb-10">
      {/* Hero matching ComplyOS UI Redesign Mockup v1 */}
      <section className="text-center">
        <h1 className="text-[30px] sm:text-[42px] font-bold leading-[1.12] tracking-[-0.025em] text-[#0f172a] mb-3.5">
          Is your website
          <br />
          safely set up?
        </h1>
        <p className="text-[16px] sm:text-[17px] text-[#334155] max-w-[640px] mx-auto mb-7">
          Get a grade from A to F in a few seconds, with the exact fixes.{' '}
          <span className="whitespace-nowrap">No signup.</span>
        </p>

        <form onSubmit={handleSubmit} className="max-w-[560px] mx-auto">
          <div className="flex flex-col sm:flex-row gap-2 p-2 bg-white border border-[#e5e7eb] rounded-xl shadow-[0_1px_2px_rgba(15,23,42,0.04)] focus-within:border-[#1d4ed8]/60 focus-within:ring-2 focus-within:ring-[#1d4ed8]/10 transition">
            <input
              type="text"
              inputMode="url"
              autoComplete="url"
              value={quickUrl}
              onChange={(e) => {
                setQuickUrl(e.target.value);
                if (error) setError(null);
              }}
              placeholder="yourcompany.com"
              aria-label="Website URL to scan"
              className="flex-1 min-w-0 border-0 outline-none bg-transparent text-[16px] text-[#0f172a] placeholder:text-[#94a3b8] px-2.5 py-2"
            />
            <button
              type="submit"
              className="px-4 py-2.5 rounded-lg bg-[#1d4ed8] hover:bg-[#1e40af] text-white text-[15px] font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Scan website
            </button>
          </div>

          <label className="mt-3.5 inline-flex items-center justify-center gap-2 text-[13px] text-[#475569] leading-none cursor-pointer select-none">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => {
                setAuthorized(e.target.checked);
                if (e.target.checked && error?.startsWith('Tick')) setError(null);
              }}
              className="h-4 w-4 rounded border-slate-300 accent-[#1d4ed8] cursor-pointer shrink-0"
            />
            <span>I own this website or am authorised to check it</span>
          </label>

          {error && (
            <p role="alert" className="mt-2.5 text-[13px] font-medium text-[#b91c1c]">
              {error}
            </p>
          )}
        </form>

        <div className="mt-9 flex flex-wrap items-center justify-center gap-x-7 gap-y-2 text-[13.5px] text-[#64748b]">
          <span>
            <strong className="font-semibold text-[#0f172a]">Read-only.</strong> Public headers, TLS and email DNS
          </span>
          <span>
            <strong className="font-semibold text-[#0f172a]">Nothing stored.</strong> Results stay in your browser
          </span>
        </div>
      </section>

      {/* 3 clean capability cards matching mockup */}
      <section className="mt-14 grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          type="button"
          onClick={() => onLaunchConsole('external', 'website')}
          className="text-left bg-white border border-[#e5e7eb] hover:border-[#bfdbfe] shadow-[0_1px_2px_rgba(15,23,42,0.03)] rounded-xl p-5 transition-colors cursor-pointer group"
        >
          <span className="inline-block text-[12px] font-semibold px-2 py-0.5 rounded-full bg-[#eff4ff] text-[#1d4ed8] mb-2.5">
            Free quick scan
          </span>
          <b className="block text-[16px] font-semibold text-[#0f172a] mb-1 group-hover:text-[#1d4ed8] transition-colors">
            Website scan
          </b>
          <span className="text-[14.5px] text-[#64748b] leading-snug block">
            Security headers, certificate expiry and email spoofing protection for one site.
          </span>
        </button>

        <button
          type="button"
          onClick={() => onLaunchConsole('external', 'org')}
          className="text-left bg-white border border-[#e5e7eb] hover:border-[#bfdbfe] shadow-[0_1px_2px_rgba(15,23,42,0.03)] rounded-xl p-5 transition-colors cursor-pointer group"
        >
          <span className="inline-block text-[12px] font-semibold px-2 py-0.5 rounded-full bg-[#f1f5f9] text-[#475569] mb-2.5">
            Multi-site
          </span>
          <b className="block text-[16px] font-semibold text-[#0f172a] mb-1 group-hover:text-[#1d4ed8] transition-colors">
            Organisation scan
          </b>
          <span className="text-[14.5px] text-[#64748b] leading-snug block">
            Up to 10 sites of one group in a single table, worst first.
          </span>
        </button>

        <button
          type="button"
          onClick={() => onLaunchConsole('workspace')}
          className="text-left bg-white border border-[#e5e7eb] hover:border-[#cbd5e1] shadow-[0_1px_2px_rgba(15,23,42,0.03)] rounded-xl p-5 transition-colors cursor-pointer group"
        >
          <span className="inline-block text-[12px] font-semibold px-2 py-0.5 rounded-full bg-[#f1f5f9] text-[#475569] mb-2.5">
            On your machine
          </span>
          <b className="block text-[16px] font-semibold text-[#0f172a] mb-1 group-hover:text-[#1d4ed8] transition-colors">
            Code and release checks
          </b>
          <span className="text-[14.5px] text-[#64748b] leading-snug block">
            {BUILTIN_RULES.length} rules for breach and outage risks. Your code is never uploaded.
          </span>
        </button>
      </section>

      <div className="mt-8 text-center">
        <button
          type="button"
          onClick={onScanFolder}
          className="text-[13.5px] font-medium text-[#475569] hover:text-[#1d4ed8] underline-offset-4 hover:underline transition-colors cursor-pointer"
        >
          Or scan a local project folder directly in browser memory →
        </button>
      </div>
    </div>
  );
}
