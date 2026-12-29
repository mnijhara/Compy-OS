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
    <div className="relative pb-4">
      {/* Ambient hero glow — decorative only, clipped so it can never cause overflow */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 top-0 -z-10 overflow-hidden">
        <div className="mx-auto h-[420px] max-w-[1100px] bg-[radial-gradient(560px_280px_at_18%_0%,rgba(29,78,216,0.14),transparent_70%),radial-gradient(520px_260px_at_85%_10%,rgba(56,189,248,0.12),transparent_70%)]" />
      </div>

      <section className="grid items-center gap-10 pt-6 sm:pt-10 lg:grid-cols-[1.05fr_0.95fr] lg:gap-16 lg:pt-16">
        <div className="min-w-0">
          <p className="mb-5 inline-flex max-w-full items-center gap-2 rounded-full border border-[#dbe5ff] bg-white/80 px-3.5 py-1.5 text-[12.5px] font-semibold leading-snug text-[#1d4ed8] shadow-[0_1px_2px_rgba(29,78,216,0.08)]">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            Cybersecurity, outage defense &amp; compliance — without uploading your code
          </p>
          <h1 className="text-[36px] font-bold leading-[1.05] tracking-[-0.035em] text-[#0f172a] sm:text-[52px] lg:text-[58px]">
            Trust starts with a 5-second public check.{' '}
            <span className="bg-gradient-to-r from-[#1d4ed8] to-[#0284c7] bg-clip-text text-transparent">Depth stays on your own machine.</span>
          </h1>
          <p className="mt-5 max-w-[560px] text-[16.5px] leading-relaxed text-[#475569] sm:text-[18px]">
            Free quick scan grades your website and email setup in seconds. Then audit code, cloud,
            dependencies and releases locally with 80 rules — nothing is uploaded — and export
            DPDP Rule 6 / CERT-In evidence.
          </p>

          <div className="mt-8 flex flex-col gap-3 min-[480px]:flex-row min-[480px]:flex-wrap">
            <button type="button" onClick={onScanFolder} className="inline-flex min-h-[52px] cursor-pointer items-center justify-center gap-2 rounded-xl bg-gradient-to-b from-[#2563eb] to-[#1d4ed8] px-6 text-[15.5px] font-semibold text-white shadow-[0_12px_28px_rgba(29,78,216,0.32)] transition hover:from-[#1d4ed8] hover:to-[#1e40af] hover:shadow-[0_14px_32px_rgba(29,78,216,0.38)] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px">
              Audit code locally<ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
            <button type="button" onClick={() => onLaunchConsole('workspace')} className="inline-flex min-h-[52px] cursor-pointer items-center justify-center rounded-xl border border-[#dbe3ee] bg-white px-5 text-[15px] font-semibold text-[#0f172a] shadow-[0_1px_2px_rgba(15,23,42,0.05)] transition hover:border-[#bfdbfe] hover:text-[#1d4ed8] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 active:translate-y-px">
              Release gate &amp; CI audit
            </button>
          </div>

          <div className="mt-9 max-w-[560px] rounded-2xl border border-[#e2e8f0] bg-white/90 p-4 shadow-[0_16px_40px_rgba(15,23,42,0.07)] backdrop-blur sm:p-5">
            <p className="flex items-center gap-2 text-[12.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">
              <Globe2 className="h-4 w-4" aria-hidden="true" /> Free quick scan — no signup, no storage
            </p>
            <form onSubmit={handleSubmit} className="mt-3">
              <div className="flex flex-col gap-2 rounded-xl border border-[#e5e7eb] bg-white p-1.5 transition focus-within:border-[#1d4ed8]/60 focus-within:ring-4 focus-within:ring-[#1d4ed8]/12 sm:flex-row">
                <label className="sr-only" htmlFor="quick-scan-url">Website to scan</label>
                <input id="quick-scan-url" type="text" inputMode="url" autoComplete="url" autoCapitalize="none" spellCheck={false} value={quickUrl} onChange={(e)=>{setQuickUrl(e.target.value); if(error) setError(null);}} placeholder="Enter your website — e.g. your-domain.in" className="min-h-[48px] min-w-0 flex-1 border-0 bg-transparent px-3 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8]" />
                <button type="submit" className="inline-flex min-h-[48px] shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg bg-[#1d4ed8] px-5 text-[15px] font-semibold text-white transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px">Scan free<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
              </div>
              <label className="mt-3 flex min-h-[32px] cursor-pointer select-none items-start gap-2.5 text-[13.5px] leading-snug text-[#475569]">
                <input type="checkbox" checked={authorized} onChange={(e)=>{setAuthorized(e.target.checked); if(e.target.checked && error?.startsWith('Tick')) setError(null);}} className="mt-0.5 h-5 w-5 shrink-0 cursor-pointer rounded border-slate-300 accent-[#1d4ed8] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25" />
                <span>I own this website or am authorised to check it</span>
              </label>
              {error && <p role="alert" className="mt-2 rounded-lg bg-[#fef2f2] px-3 py-2 text-[13.5px] font-medium text-[#b91c1c]">{error}</p>}
            </form>
            <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 border-t border-[#eef2f7] pt-3 text-[13.5px] text-[#64748b]">
              <button type="button" onClick={()=>onLaunchConsole('external','website')} className="inline-flex min-h-[36px] cursor-pointer items-center font-semibold text-[#1d4ed8] underline-offset-4 hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">See a sample report</button>
              <button type="button" onClick={() => onLaunchConsole('trust')} className="inline-flex min-h-[36px] cursor-pointer items-center font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">DPDP / CERT-In mapping</button>
            </div>
          </div>

          <dl className="mt-8 grid max-w-[560px] grid-cols-3 gap-3">
            {[['80','local rules'],['5 sec','free quick scan'],['0','code uploaded']].map(([v,l]) => (
              <div key={l} className="rounded-xl border border-[#e5e7eb] bg-white px-2 py-3.5 text-center shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
                <dd className="text-[22px] font-bold leading-none tabular-nums tracking-tight text-[#0f172a]">{v}</dd>
                <dt className="mt-1.5 text-[11.5px] font-medium leading-tight text-[#64748b]">{l}</dt>
              </div>
            ))}
          </dl>
          <ul className="mt-6 grid max-w-[560px] grid-cols-1 gap-x-6 gap-y-2.5 min-[420px]:grid-cols-2">
            {TRUST_POINTS.map((point)=>(<li key={point} className="flex items-center gap-2 text-[13.5px] font-medium leading-snug text-[#334155]"><CheckCircle2 className="h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />{point}</li>))}
          </ul>
        </div>

        {/* Sample report — demo data only, no fixed real website */}
        <div aria-label="Sample audit report preview" className="min-w-0 overflow-hidden rounded-2xl border border-[#e2e8f0] bg-white shadow-[0_28px_60px_rgba(15,23,42,0.13)] ring-1 ring-[#0f172a]/[0.03] transition duration-300 hover:-translate-y-1 hover:shadow-[0_36px_70px_rgba(15,23,42,0.16)]">
          <div className="flex items-center gap-3 border-b border-[#eef2f7] bg-gradient-to-r from-[#f8fafc] to-white px-5 py-3.5">
            <span aria-hidden="true" className="flex gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#fca5a5]" /><span className="h-2.5 w-2.5 rounded-full bg-[#fcd34d]" /><span className="h-2.5 w-2.5 rounded-full bg-[#86efac]" />
            </span>
            <span className="min-w-0 truncate text-[13px] font-semibold text-[#0f172a]">Sample audit report</span>
            <span className="ml-auto shrink-0 rounded-full bg-[#eff4ff] px-2.5 py-0.5 text-[11.5px] font-semibold text-[#1d4ed8]">Demo data</span>
          </div>
          <div className="flex flex-wrap items-center gap-4 px-5 pt-6 sm:px-6">
            <div className="grid h-[68px] w-[68px] shrink-0 place-items-center rounded-2xl bg-gradient-to-b from-[#fffbeb] to-[#fef3c7] text-[15px] font-bold tracking-wide text-[#b45309] ring-1 ring-[#fde68a]">WARN</div>
            <div className="min-w-0 flex-1 basis-40">
              <p className="truncate text-[17px] font-bold tracking-tight text-[#0f172a]">payments-api · local audit</p>
              <p className="mt-0.5 text-[13.5px] leading-snug text-[#64748b]">Release verdict: WARN. Two high findings to fix before shipping.</p>
            </div>
            <div className="shrink-0 text-right">
              <p className="text-[26px] font-bold leading-none tabular-nums tracking-tight text-[#0f172a]">71<span className="text-[13px] font-medium text-[#64748b]"> / 100</span></p>
              <p className="mt-1 text-[11px] font-medium uppercase tracking-wide text-[#94a3b8]">Audit score</p>
            </div>
          </div>
          <div className="px-5 pt-4 sm:px-6" aria-hidden="true">
            <div className="h-2 overflow-hidden rounded-full bg-[#eef2f7]">
              <div className="h-full w-[71%] rounded-full bg-gradient-to-r from-[#f59e0b] to-[#fbbf24]" />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 px-5 pt-5 min-[420px]:grid-cols-2 sm:px-6">
            <div className="rounded-xl border border-[#eef2f7] bg-[#fcfdfe] px-4 py-3.5">
              <p className="text-[12px] font-semibold uppercase tracking-wide text-[#64748b]">Security findings</p>
              <p className="mt-1 text-[20px] font-bold tabular-nums text-[#0f172a]">7 <span className="text-[12px] font-medium text-[#b91c1c]">2 high</span> <span className="text-[12px] font-medium text-[#64748b]">· 5 medium</span></p>
            </div>
            <div className="rounded-xl border border-[#eef2f7] bg-[#fcfdfe] px-4 py-3.5">
              <p className="text-[12px] font-semibold uppercase tracking-wide text-[#64748b]">Outage-risk findings</p>
              <p className="mt-1 text-[20px] font-bold tabular-nums text-[#0f172a]">4 <span className="text-[12px] font-medium text-[#64748b]">timeouts · retries · replicas</span></p>
            </div>
          </div>
          <div className="px-5 py-6 sm:px-6">
            <p className="mb-2.5 text-[11.5px] font-bold uppercase tracking-[0.08em] text-[#64748b]">Fix these first</p>
            <ul className="divide-y divide-[#eef2f7] overflow-hidden rounded-xl border border-[#e5e7eb]">
              {[['High','Hardcoded secret in source code','Rotate it, move to env/secret manager · SEC rule'],['High','SQL query built with string interpolation','Use parameterised queries · injection risk'],['Medium','Container runs as privileged root','Drop privileges, pin image digest · cloud rule']].map(([severity,title,detail])=>(
                <li key={title} className="flex items-start gap-3 bg-white px-4 py-3.5 transition hover:bg-[#f8fafc]">
                  <span className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 text-[11px] font-bold ${severity==='High'?'bg-[#fef2f2] text-[#b91c1c] ring-1 ring-[#fecaca]':'bg-[#fffbeb] text-[#b45309] ring-1 ring-[#fde68a]'}`}>{severity}</span>
                  <span className="min-w-0"><span className="block text-[14px] font-semibold leading-snug text-[#0f172a]">{title}</span><span className="mt-0.5 block text-[12.5px] leading-snug text-[#64748b]">{detail}</span></span>
                </li>))}
            </ul>
            <p className="mt-4 flex items-start gap-2 text-[12.5px] leading-relaxed text-[#64748b]"><BellRing className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Every finding maps to DPDP Rule 6, CERT-In, RBI and SEBI controls for your evidence pack.</p>
          </div>
        </div>
      </section>

      <section aria-label="Ways to use Comply OS" className="mt-16 grid grid-cols-1 gap-4 md:grid-cols-3 lg:mt-24 lg:gap-5">
        {[
          {icon:FileSearch,badge:'Core audit · on your machine',title:'Code & cloud audit',body:`${BUILTIN_RULES.length} rules for secrets, injection, XSS, SSRF, privileged containers, unsafe migrations, timeouts and retry storms — plus offline SBOM/CVE checks. Nothing is uploaded.`,action:()=>onLaunchConsole('workspace')},
          {icon:Building2,badge:'Release gate + CI',title:'Before you release',body:'Diff baseline vs candidate release for a pass / warn / block verdict, and audit GitHub Actions workflows and branch protection.',action:()=>onLaunchConsole('rollout')},
          {icon:Globe2,badge:'External surface',title:'Website & organisation check',body:'The outside view of the same audit: headers, TLS, email spoofing protection and exposed paths for one site or up to 10 in a group.',action:()=>onLaunchConsole('external','website')},
        ].map((card)=>(
          <button key={card.title} type="button" onClick={card.action} className="group min-h-[48px] cursor-pointer rounded-2xl border border-[#e5e7eb] bg-white p-6 text-left shadow-[0_1px_2px_rgba(15,23,42,0.04)] transition duration-200 hover:-translate-y-1 hover:border-[#bfdbfe] hover:shadow-[0_18px_36px_rgba(29,78,216,0.12)] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 active:translate-y-0">
            <span className="mb-5 flex flex-wrap items-center justify-between gap-2">
              <span className="grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-b from-[#eff4ff] to-[#dbeafe] text-[#1d4ed8] ring-1 ring-[#bfdbfe]/60 transition group-hover:from-[#1d4ed8] group-hover:to-[#2563eb] group-hover:text-white"><card.icon className="h-5 w-5" aria-hidden="true" /></span>
              <span className="rounded-full bg-[#f1f5f9] px-2.5 py-1 text-[11.5px] font-semibold text-[#475569]">{card.badge}</span>
            </span>
            <span className="block text-[17px] font-bold tracking-tight text-[#0f172a] transition group-hover:text-[#1d4ed8]">{card.title}</span>
            <span className="mt-2 block text-[14.5px] leading-relaxed text-[#64748b]">{card.body}</span>
            <span className="mt-5 inline-flex items-center gap-1.5 text-[13.5px] font-bold text-[#1d4ed8]">Start <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden="true" /></span>
          </button>))}
      </section>

      <section className="mt-16 rounded-3xl border border-[#e5e7eb] bg-gradient-to-b from-white to-[#f8fafc] p-6 shadow-[0_1px_2px_rgba(15,23,42,0.04)] sm:p-9 lg:mt-24">
        <div className="flex items-start gap-3.5">
          <span className="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-gradient-to-b from-[#f0fdf4] to-[#dcfce7] text-[#15803d] ring-1 ring-[#bbf7d0]/70"><Lock className="h-5 w-5" aria-hidden="true" /></span>
          <div className="min-w-0">
            <p className="text-[11.5px] font-bold uppercase tracking-[0.08em] text-[#15803d]">Privacy boundary</p>
            <h2 className="mt-1 text-[22px] font-bold tracking-tight text-[#0f172a]">What leaves this device?</h2>
            <p className="mt-1.5 max-w-[720px] text-[14.5px] leading-relaxed text-[#64748b]">Two different promises, kept separate — because a website scan and a code check are not the same thing.</p>
          </div>
        </div>
        <div className="mt-7 grid gap-4 md:grid-cols-2">
          <div className="rounded-2xl border border-[#eef2f7] bg-white p-5 sm:p-6"><h3 className="text-[15px] font-bold text-[#0f172a]">Website &amp; organisation scans</h3><p className="mt-2 text-[14px] leading-relaxed text-[#475569]">We fetch only what is already public for the domain you enter: security headers, the TLS certificate and email DNS records. No login, no code, and results stay in your browser unless you ask us to watch the domain.</p></div>
          <div className="rounded-2xl border border-[#eef2f7] bg-white p-5 sm:p-6"><h3 className="text-[15px] font-bold text-[#0f172a]">Code &amp; release checks</h3><p className="mt-2 text-[14px] leading-relaxed text-[#475569]">Your files are read and checked entirely inside this browser tab. Nothing is uploaded — load the page, disconnect Wi-Fi, and the checks still run. The source is open on GitHub so you can verify that yourself.</p></div>
        </div>
      </section>

      <section className="mt-16 grid gap-10 lg:mt-24 lg:grid-cols-[1fr_380px] lg:gap-16">
        <div className="min-w-0">
          <p className="text-[11.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">Workflow</p>
          <h2 className="mt-1.5 text-[26px] font-bold tracking-tight text-[#0f172a]">How it works</h2>
          <ol className="mt-8 space-y-7">
            {[['Audit locally','Pick a project folder. 80 rules run in your browser across code, cloud, containers, mobile and dependencies — nothing is uploaded.'],['Fix & gate the release','Every finding shows evidence, impact and the exact fix. Diff the next release for a pass / warn / block verdict before it ships.'],['Prove it','Export a dated evidence pack mapped to DPDP Rule 6, CERT-In, RBI and SEBI — for your board, auditor or client.']].map(([title,body],i)=>(
              <li key={title} className="flex gap-4">
                <span className="grid h-10 w-10 shrink-0 place-items-center rounded-full bg-gradient-to-b from-[#1e293b] to-[#0f172a] text-[14px] font-bold text-white shadow-[0_6px_16px_rgba(15,23,42,0.25)]">{i+1}</span>
                <span className="min-w-0 pt-1"><span className="block text-[16px] font-bold tracking-tight text-[#0f172a]">{title}</span><span className="mt-1 block max-w-[560px] text-[14.5px] leading-relaxed text-[#64748b]">{body}</span></span>
              </li>))}
          </ol>
          <p className="mt-8 flex max-w-[560px] items-start gap-2.5 rounded-xl bg-[#f8fafc] px-4 py-3.5 text-[13.5px] leading-relaxed text-[#64748b]"><Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Scoring is versioned and explained on every report, including what the scan could not check — so a grade is never just a number you have to take on faith.</p>
        </div>
        <aside className="relative h-fit overflow-hidden rounded-3xl bg-[#0f172a] p-7 text-white shadow-[0_24px_50px_rgba(15,23,42,0.28)] sm:p-8">
          <div aria-hidden="true" className="pointer-events-none absolute -right-16 -top-16 h-48 w-48 rounded-full bg-[#1d4ed8]/35 blur-3xl" />
          <div className="relative">
            <span className="grid h-11 w-11 place-items-center rounded-xl bg-white/10 ring-1 ring-white/15"><BellRing className="h-5 w-5 text-[#93c5fd]" aria-hidden="true" /></span>
            <h2 className="mt-4 text-[21px] font-bold leading-snug tracking-tight">An audit today is not protection tomorrow.</h2>
            <p className="mt-2.5 text-[14.5px] leading-relaxed text-slate-300">New code, new dependencies and expiring certificates change your risk every week. Subscriptions keep rulepacks current, track audit history and watch your external surface between audits.</p>
            <button type="button" onClick={()=>onLaunchConsole('external','website')} className="mt-6 inline-flex min-h-[48px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-[14.5px] font-bold text-[#0f172a] shadow-[0_10px_24px_rgba(0,0,0,0.25)] transition hover:bg-[#eff4ff] focus:outline-none focus-visible:ring-4 focus-visible:ring-white/45 active:translate-y-px">Audit free, then subscribe<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
            <p className="mt-3.5 text-center text-[12.5px] text-slate-400">Start with a free local audit. No signup, nothing uploaded.</p>
          </div>
        </aside>
      </section>

      <div className="mt-20 lg:mt-28" id="pricing">
        <section className="py-4" aria-label="What Comply OS covers">
          <p className="text-center text-[11.5px] font-bold uppercase tracking-[0.08em] text-[#1d4ed8]">Coverage</p>
          <h2 className="mt-2 text-center text-[28px] font-bold tracking-tight text-[#0f172a]">Four pillars, one honest tool</h2>
          <div className="mt-9 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 lg:gap-5">
            {[
              ['External risk visibility','Headers, TLS, email spoofing protection, exposed paths — one site free, up to 10 in an organisation scan, monitored for drift.'],
              ['Zero-upload internal security','80 local rules for code, cloud, containers and mobile, offline SBOM/CVEs, git-history secrets and CI audit. Code never leaves your machine.'],
              ['Board-ready reporting','Plain-English verdicts, versioned scoring, risk acceptance and evidence mapped to DPDP Rule 6, CERT-In, RBI and SEBI.'],
              ['Trust you can verify','Open-source scanner, strict CSP, SSRF-hardened backend and stated limits. Check the network tab yourself.'],
            ].map(([title,body]) => (
              <article key={title} className="rounded-2xl border border-[#e5e7eb] bg-white p-6 shadow-[0_1px_2px_rgba(15,23,42,0.04)] transition duration-200 hover:-translate-y-0.5 hover:border-[#bfdbfe] hover:shadow-[0_14px_30px_rgba(29,78,216,0.10)]">
                <h3 className="text-[15.5px] font-bold tracking-tight text-[#0f172a]">{title}</h3>
                <p className="mt-2 text-[13.5px] leading-relaxed text-[#64748b]">{body}</p>
              </article>
            ))}
          </div>
          <p className="mx-auto mt-8 max-w-[820px] text-center text-[13.5px] leading-relaxed text-[#64748b]">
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
