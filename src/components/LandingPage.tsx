import React, { useState } from 'react';
import { ArrowRight, BellRing, Building2, CheckCircle2, FileSearch, Globe2, Lock, ShieldCheck, Wrench } from 'lucide-react';
import { validateAuditUrl } from '../engine/liveAudit';
import { BUILTIN_RULES } from '../engine/rules';
import type { NavSection } from '../App';
import type { ExternalAuditMode } from './ExternalAuditView';
import { PricingSection } from './PricingSection';

interface LandingPageProps {
  onLaunchConsole: (initialTab?: NavSection, externalMode?: ExternalAuditMode) => void;
  onScanFolder: () => void;
  onAuditWebsite: (url: string) => void;
}
const TRUST_POINTS = ['Code never leaves your browser','80 breach + outage rules','Release gate: pass / warn / block','DPDP & CERT-In evidence export'];

export function LandingPage({ onLaunchConsole, onScanFolder, onAuditWebsite }: LandingPageProps) {
  const [quickUrl, setQuickUrl] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!authorized) { setError('Tick the box below to confirm you own this website or are authorised to check it.'); return; }
    const check = validateAuditUrl(quickUrl);
    if (!check.valid) { setError(check.error); return; }
    setError(null); onAuditWebsite(check.url);
  }
  return (
    <div className="pb-4">
      <section className="grid items-center gap-10 pt-4 sm:pt-8 lg:grid-cols-[1.05fr_0.95fr] lg:gap-14 lg:pt-12">
        <div>
          <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-[#dbe5ff] bg-[#eff4ff] px-3 py-1 text-[12.5px] font-semibold text-[#1d4ed8]"><ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />Cybersecurity, outage defense & compliance — without uploading your code</p>
          <h1 className="text-[34px] font-bold leading-[1.08] tracking-[-0.03em] text-[#0f172a] sm:text-[48px] lg:text-[54px]">Trust starts with a 5-second public check. Depth stays on your own machine.</h1>
          <p className="mt-4 max-w-[560px] text-[16.5px] leading-relaxed text-[#475569] sm:text-[18px]">Free quick scan grades your website and email setup in seconds. Then audit code, cloud, dependencies and releases locally with 80 rules — nothing is uploaded — and export DPDP Rule 6 / CERT-In evidence.</p>
          <div className="mt-7 flex flex-wrap gap-3">
            <button type="button" onClick={onScanFolder} className="inline-flex min-h-[52px] cursor-pointer items-center gap-2 rounded-xl bg-[#1d4ed8] px-6 text-[15.5px] font-semibold text-white shadow-[0_10px_25px_rgba(29,78,216,0.25)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/30">Audit code locally<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
            <button type="button" onClick={() => onLaunchConsole('workspace')} className="inline-flex min-h-[52px] cursor-pointer items-center rounded-xl border border-[#e5e7eb] bg-white px-5 text-[15px] font-semibold text-[#0f172a] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8]">Release gate & CI audit</button>
          </div>
          <p className="mt-6 text-[12.5px] font-semibold uppercase tracking-[0.07em] text-[#64748b]">Free quick scan — no signup, no storage</p>
          <form onSubmit={handleSubmit} className="mt-2.5 max-w-[560px]">
            <div className="flex flex-col gap-2 rounded-2xl border border-[#e5e7eb] bg-white p-2 shadow-[0_8px_30px_rgba(15,23,42,0.06)] transition focus-within:border-[#1d4ed8]/60 focus-within:ring-4 focus-within:ring-[#1d4ed8]/10 sm:flex-row">
              <label className="sr-only" htmlFor="quick-scan-url">Website to scan</label>
              <input id="quick-scan-url" type="text" inputMode="url" autoComplete="url" autoCapitalize="none" spellCheck={false} value={quickUrl} onChange={(e)=>{setQuickUrl(e.target.value); if(error) setError(null);}} placeholder="Enter your website — e.g. your-domain.in" className="min-h-[48px] min-w-0 flex-1 border-0 bg-transparent px-3 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8]" />
              <button type="submit" className="inline-flex min-h-[48px] shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-[#1d4ed8] px-5 text-[15px] font-semibold text-white transition-colors hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/30">Scan free<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
            </div>
            <label className="mt-3.5 flex cursor-pointer select-none items-start gap-2.5 text-[13.5px] leading-snug text-[#475569]">
              <input type="checkbox" checked={authorized} onChange={(e)=>{setAuthorized(e.target.checked); if(e.target.checked && error?.startsWith('Tick')) setError(null);}} className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-slate-300 accent-[#1d4ed8]" />
              <span>I own this website or am authorised to check it</span>
            </label>
            {error && <p role="alert" className="mt-2.5 text-[13.5px] font-medium text-[#b91c1c]">{error}</p>}
          </form>
          <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2 text-[13.5px] text-[#64748b]">
            <button type="button" onClick={()=>onLaunchConsole('external','website')} className="font-semibold text-[#1d4ed8] underline-offset-4 hover:underline">See a sample report</button>
            <button type="button" onClick={() => onLaunchConsole('trust')} className="font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline">DPDP / CERT-In mapping</button>
          </div>
          <dl className="mt-8 grid max-w-[560px] grid-cols-3 gap-3 text-center">
            {[['80','local rules'],['5 sec','free quick scan'],['0','code uploaded']].map(([v,l]) => (
              <div key={l} className="rounded-xl border border-[#e5e7eb] bg-white px-2 py-3">
                <dt className="order-2 mt-0.5 block text-[11.5px] font-medium text-[#64748b]">{l}</dt>
                <dd className="text-[20px] font-bold tabular-nums text-[#0f172a]">{v}</dd>
              </div>
            ))}
          </dl>
          <ul className="mt-8 grid max-w-[560px] grid-cols-1 gap-x-6 gap-y-2.5 min-[420px]:grid-cols-2">
            {TRUST_POINTS.map((point)=>(<li key={point} className="flex items-center gap-2 text-[13.5px] font-medium text-[#334155]"><CheckCircle2 className="h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />{point}</li>))}
          </ul>
        </div>
        <div aria-label="Sample audit report preview" className="overflow-hidden rounded-2xl border border-[#e5e7eb] bg-white shadow-[0_20px_50px_rgba(15,23,42,0.08)]">
          <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5"><span className="text-[13px] font-semibold text-[#0f172a]">Sample audit report</span><span className="rounded-full bg-[#f1f5f9] px-2 py-0.5 text-[11.5px] font-semibold text-[#475569]">Demo data</span></div>
          <div className="flex items-center gap-4 px-5 pt-5">
            <div className="grid h-[68px] w-[68px] shrink-0 place-items-center rounded-2xl bg-[#fffbeb] text-[15px] font-bold text-[#b45309]">WARN</div>
            <div className="min-w-0"><p className="truncate text-[17px] font-bold text-[#0f172a]">payments-api · local audit</p><p className="text-[13.5px] leading-snug text-[#64748b]">Release verdict: WARN. Two high findings to fix before shipping.</p></div>
            <div className="ml-auto text-right"><p className="text-[24px] font-bold tabular-nums text-[#0f172a]">71<span className="text-[13px] font-medium text-[#64748b]"> / 100</span></p></div>
          </div>
          <div className="grid grid-cols-1 gap-3 px-5 pt-5 min-[420px]:grid-cols-2">
            <div className="rounded-xl border border-[#e5e7eb] px-4 py-3"><p className="text-[12px] font-medium text-[#64748b]">Security findings</p><p className="mt-0.5 text-[19px] font-bold tabular-nums text-[#0f172a]">7 <span className="text-[12px] font-medium text-[#64748b]">2 high · 5 medium</span></p></div>
            <div className="rounded-xl border border-[#e5e7eb] px-4 py-3"><p className="text-[12px] font-medium text-[#64748b]">Outage-risk findings</p><p className="mt-0.5 text-[19px] font-bold tabular-nums text-[#0f172a]">4 <span className="text-[12px] font-medium text-[#64748b]">timeouts · retries · replicas</span></p></div>
          </div>
          <div className="px-5 py-5">
            <p className="mb-2.5 text-[11.5px] font-semibold uppercase tracking-[0.07em] text-[#64748b]">Fix these first</p>
            <ul className="divide-y divide-[#eef2f7] rounded-xl border border-[#e5e7eb]">
              {[['High','Hardcoded secret in source code','Rotate it, move to env/secret manager · SEC rule'],['High','SQL query built with string interpolation','Use parameterised queries · injection risk'],['Medium','Container runs as privileged root','Drop privileges, pin image digest · cloud rule']].map(([severity,title,detail])=>(
                <li key={title} className="flex items-start gap-3 px-4 py-3"><span className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ${severity==='High'?'bg-[#fef2f2] text-[#b91c1c]':severity==='Medium'?'bg-[#fffbeb] text-[#b45309]':'bg-[#f1f5f9] text-[#475569]'}`}>{severity}</span><span className="min-w-0"><span className="block text-[14px] font-semibold leading-snug text-[#0f172a]">{title}</span><span className="block text-[12.5px] text-[#64748b]">{detail}</span></span></li>))}
            </ul>
            <p className="mt-3.5 flex items-center gap-2 text-[12.5px] text-[#64748b]"><BellRing className="h-3.5 w-3.5 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Every finding maps to DPDP Rule 6, CERT-In, RBI and SEBI controls for your evidence pack.</p>
          </div>
        </div>
      </section>

      <section aria-label="Ways to use Comply OS" className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-3 lg:mt-20">
        {[
          {icon:FileSearch,badge:'Core audit · on your machine',title:'Code & cloud audit',body:`${BUILTIN_RULES.length} rules for secrets, injection, XSS, SSRF, privileged containers, unsafe migrations, timeouts and retry storms — plus offline SBOM/CVE checks. Nothing is uploaded.`,action:()=>onLaunchConsole('workspace')},
          {icon:Building2,badge:'Release gate + CI',title:'Before you release',body:'Diff baseline vs candidate release for a pass / warn / block verdict, and audit GitHub Actions workflows and branch protection.',action:()=>onLaunchConsole('rollout')},
          {icon:Globe2,badge:'External surface',title:'Website & organisation check',body:'The outside view of the same audit: headers, TLS, email spoofing protection and exposed paths for one site or up to 10 in a group.',action:()=>onLaunchConsole('external','website')},
        ].map((card)=>(
          <button key={card.title} type="button" onClick={card.action} className="group cursor-pointer rounded-2xl border border-[#e5e7eb] bg-white p-6 text-left shadow-[0_1px_2px_rgba(15,23,42,0.03)] transition hover:-translate-y-0.5 hover:border-[#bfdbfe] hover:shadow-[0_12px_30px_rgba(15,23,42,0.07)] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/20">
            <span className="mb-4 flex items-center justify-between"><span className="grid h-10 w-10 place-items-center rounded-xl bg-[#eff4ff] text-[#1d4ed8]"><card.icon className="h-5 w-5" aria-hidden="true" /></span><span className="rounded-full bg-[#f1f5f9] px-2.5 py-1 text-[11.5px] font-semibold text-[#475569]">{card.badge}</span></span>
            <span className="block text-[17px] font-bold text-[#0f172a] group-hover:text-[#1d4ed8]">{card.title}</span>
            <span className="mt-1.5 block text-[14.5px] leading-relaxed text-[#64748b]">{card.body}</span>
            <span className="mt-4 inline-flex items-center gap-1.5 text-[13.5px] font-semibold text-[#1d4ed8]">Start <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" /></span>
          </button>))}
      </section>

      <section className="mt-14 rounded-2xl border border-[#e5e7eb] bg-white p-6 sm:p-8 lg:mt-20">
        <div className="flex items-start gap-3">
          <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-[#f0fdf4] text-[#15803d]"><Lock className="h-5 w-5" aria-hidden="true" /></span>
          <div><h2 className="text-[20px] font-bold tracking-[-0.01em] text-[#0f172a]">What leaves this device?</h2><p className="mt-1 max-w-[720px] text-[14.5px] leading-relaxed text-[#64748b]">Two different promises, kept separate — because a website scan and a code check are not the same thing.</p></div>
        </div>
        <div className="mt-6 grid gap-4 md:grid-cols-2">
          <div className="rounded-xl bg-[#f8fafc] p-5"><h3 className="text-[15px] font-bold text-[#0f172a]">Website &amp; organisation scans</h3><p className="mt-1.5 text-[14px] leading-relaxed text-[#475569]">We fetch only what is already public for the domain you enter: security headers, the TLS certificate and email DNS records. No login, no code, and results stay in your browser unless you ask us to watch the domain.</p></div>
          <div className="rounded-xl bg-[#f8fafc] p-5"><h3 className="text-[15px] font-bold text-[#0f172a]">Code &amp; release checks</h3><p className="mt-1.5 text-[14px] leading-relaxed text-[#475569]">Your files are read and checked entirely inside this browser tab. Nothing is uploaded — load the page, disconnect Wi-Fi, and the checks still run. The source is open on GitHub so you can verify that yourself.</p></div>
        </div>
      </section>

      <section className="mt-14 grid gap-10 lg:mt-20 lg:grid-cols-[1fr_380px] lg:gap-14">
        <div>
          <h2 className="text-[24px] font-bold tracking-[-0.02em] text-[#0f172a]">How it works</h2>
          <ol className="mt-6 space-y-6">
            {[['Audit locally','Pick a project folder. 80 rules run in your browser across code, cloud, containers, mobile and dependencies — nothing is uploaded.'],['Fix & gate the release','Every finding shows evidence, impact and the exact fix. Diff the next release for a pass / warn / block verdict before it ships.'],['Prove it','Export a dated evidence pack mapped to DPDP Rule 6, CERT-In, RBI and SEBI — for your board, auditor or client.']].map(([title,body],i)=>(
              <li key={title} className="flex gap-4"><span className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-[#0f172a] text-[14px] font-bold text-white">{i+1}</span><span><span className="block text-[16px] font-bold text-[#0f172a]">{title}</span><span className="mt-0.5 block max-w-[560px] text-[14.5px] leading-relaxed text-[#64748b]">{body}</span></span></li>))}
          </ol>
          <p className="mt-7 flex max-w-[560px] items-start gap-2 text-[13.5px] leading-relaxed text-[#64748b]"><Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Scoring is versioned and explained on every report, including what the scan could not check — so a grade is never just a number you have to take on faith.</p>
        </div>
        <aside className="h-fit rounded-2xl bg-[#0f172a] p-6 text-white sm:p-7">
          <BellRing className="h-6 w-6 text-[#93c5fd]" aria-hidden="true" />
          <h2 className="mt-3 text-[20px] font-bold leading-snug">An audit today is not protection tomorrow.</h2>
          <p className="mt-2 text-[14.5px] leading-relaxed text-slate-300">New code, new dependencies and expiring certificates change your risk every week. Subscriptions keep rulepacks current, track audit history and watch your external surface between audits.</p>
          <button type="button" onClick={()=>onLaunchConsole('external','website')} className="mt-5 inline-flex min-h-[44px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-[14.5px] font-semibold text-[#0f172a] transition hover:bg-[#eff4ff] focus:outline-none focus-visible:ring-4 focus-visible:ring-white/40">Audit free, then subscribe<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
          <p className="mt-3 text-center text-[12.5px] text-slate-400">Start with a free local audit. No signup, nothing uploaded.</p>
        </aside>
      </section>

      <div className="mt-16 lg:mt-24" id="pricing">
        <section className="py-14" aria-label="What Comply OS covers">
          <h2 className="text-center text-[26px] font-bold tracking-[-0.01em] text-[#0f172a]">Four pillars, one honest tool</h2>
          <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ['External risk visibility','Headers, TLS, email spoofing protection, exposed paths — one site free, up to 10 in an organisation scan, monitored for drift.'],
              ['Zero-upload internal security','80 local rules for code, cloud, containers and mobile, offline SBOM/CVEs, git-history secrets and CI audit. Code never leaves your machine.'],
              ['Board-ready reporting','Plain-English verdicts, versioned scoring, risk acceptance and evidence mapped to DPDP Rule 6, CERT-In, RBI and SEBI.'],
              ['Trust you can verify','Open-source scanner, strict CSP, SSRF-hardened backend and stated limits. Check the network tab yourself.'],
            ].map(([title,body]) => (
              <article key={title} className="rounded-2xl border border-[#e5e7eb] bg-white p-5">
                <h3 className="text-[15.5px] font-bold text-[#0f172a]">{title}</h3>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#64748b]">{body}</p>
              </article>
            ))}
          </div>
          <p className="mx-auto mt-6 max-w-[820px] text-center text-[13.5px] leading-relaxed text-[#64748b]">
            Built for the attacks happening now: leaked client certificates replayed against
            payout APIs, cloud/container compromise, forged webhooks, JWT bypass, metadata-endpoint
            credential theft and machine-speed payout flooding. Rulepack 2026.12.6 checks for each
            pattern — cert/key material in repos, payout guards, reconciliation drift-freeze,
            request signing beyond mTLS, rate limits and admin-route auth — and Vendor Mode lets
            clients ask software vendors to prove security without sharing their IP.
          </p>
        </section>
        <PricingSection compact onScanFree={() => onLaunchConsole('external', 'website')} />
      </div>
    </div>
  );
}
