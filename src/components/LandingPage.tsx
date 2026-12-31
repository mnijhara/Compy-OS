import React, { useState } from 'react';
import { ArrowRight, BellRing, Building2, CheckCircle2, FileSearch, Globe2, Lock, ShieldCheck, Wrench } from 'lucide-react';
import { validateAuditUrl } from '../engine/liveAudit';
import { BUILTIN_RULES, RULE_PACK_VERSION } from '../engine/rules';
import type { NavSection } from '../App';
import type { ExternalAuditMode } from './ExternalAuditView';
import { PricingSection } from './PricingSection';

interface LandingPageProps {
  onLaunchConsole: (initialTab?: NavSection, externalMode?: ExternalAuditMode) => void;
  onScanFolder: () => void;
  onAuditWebsite: (url: string) => void;
}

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

      <section className="mx-auto max-w-[760px] pt-8 text-center sm:pt-14">
        <p className="inline-flex max-w-full items-center gap-2 rounded-full border border-[#dbe5ff] bg-white/80 px-3.5 py-1.5 text-[12.5px] font-semibold leading-snug text-[#1d4ed8]">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Free website security check
        </p>
        <h1 className="mt-5 text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-[#0f172a] sm:text-[40px]">
          Is your website<br />safely set up?
        </h1>
        <p className="mx-auto mt-4 max-w-[620px] text-[16.5px] leading-relaxed text-[#475569] sm:text-[18px]">
          Get a grade from A to F in seconds, with the exact fixes in plain language.
          No signup. Then audit code, cloud and releases locally with {BUILTIN_RULES.length} rules — nothing uploaded.
        </p>

        <form onSubmit={handleSubmit} className="mx-auto mt-7 max-w-[640px] text-left">
          <div className="flex flex-col gap-2 rounded-2xl border border-[#e2e8f0] bg-white p-2 shadow-[0_16px_40px_rgba(15,23,42,0.08)] transition focus-within:border-[#1d4ed8]/60 focus-within:ring-4 focus-within:ring-[#1d4ed8]/12 sm:flex-row">
            <label className="sr-only" htmlFor="quick-scan-url">Website to scan</label>
            <input id="quick-scan-url" type="text" inputMode="url" autoComplete="url" autoCapitalize="none" spellCheck={false} value={quickUrl} onChange={(e)=>{setQuickUrl(e.target.value); if(error) setError(null);}} placeholder="Enter your website" className="min-h-[52px] min-w-0 flex-1 border-0 bg-transparent px-3 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8]" />
            <button type="submit" className="inline-flex min-h-[52px] w-full shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-[#1d4ed8] px-6 text-[15.5px] font-semibold text-white transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/35 active:translate-y-px sm:w-auto">Scan website<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
          </div>
          <label className="mt-3 flex min-h-[32px] cursor-pointer select-none items-start justify-center gap-2.5 text-[13.5px] leading-snug text-[#475569]">
            <input type="checkbox" checked={authorized} onChange={(e)=>{setAuthorized(e.target.checked); if(e.target.checked && error?.startsWith('Tick')) setError(null);}} className="mt-0.5 h-5 w-5 shrink-0 cursor-pointer rounded border-slate-300 accent-[#1d4ed8] focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25" />
            <span>I own this website or am authorised to check it</span>
          </label>
          {error && <p role="alert" className="mt-2 rounded-lg bg-[#fef2f2] px-3 py-2 text-center text-[13.5px] font-medium text-[#b91c1c]">{error}</p>}
        </form>

        <ul className="mt-5 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-[13.5px] font-medium text-[#334155]">
          {['Read-only public checks','Free scan stays in your browser','Free, no signup'].map((t)=>(
            <li key={t} className="inline-flex items-center gap-1.5"><CheckCircle2 className="h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />{t}</li>
          ))}
        </ul>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-x-5 gap-y-1 text-[13.5px] text-[#64748b]">
          <button type="button" onClick={()=>onLaunchConsole('external','website')} className="inline-flex min-h-[40px] cursor-pointer items-center font-semibold text-[#1d4ed8] underline-offset-4 hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">See a sample report</button>
          <button type="button" onClick={onScanFolder} className="inline-flex min-h-[40px] cursor-pointer items-center font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">Or audit code locally — {BUILTIN_RULES.length} rules, zero upload</button>
        </div>
      </section>

      <section aria-label="Ways to use Comply OS" className="mt-12 grid grid-cols-1 gap-4 md:grid-cols-3 lg:mt-16 lg:gap-5">
        {[
          {icon:Globe2,badge:'Free · 5 seconds',title:'Website scan',body:'Grade A–F for headers, TLS, email spoofing protection and exposed paths, with exact fixes in plain language.',action:()=>onLaunchConsole('external','website')},
          {icon:Building2,badge:'Free · 3 sites',title:'Organisation scan',body:'Check up to 3 sites in your group free, worst first, with a plain-English group summary. Paid plans cover more sites, with monitoring and alerts.',action:()=>onLaunchConsole('external','org')},
          {icon:FileSearch,badge:'On your machine',title:'Code and release checks',body:`${BUILTIN_RULES.length} local rules for code, cloud, containers, dependencies and CI, plus a pass / warn / block release gate. Nothing is uploaded.`,action:()=>onLaunchConsole('workspace')},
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

      {/* Honest operator strip — verifiable facts only, no invented social proof */}
      <p className="mt-8 flex flex-wrap items-center justify-center gap-x-2 gap-y-1 text-center text-[13px] leading-relaxed text-[#64748b]">
        <span className="inline-flex min-h-[36px] items-center">Built by Comply OS</span>
        <span aria-hidden="true">·</span>
        <a href="https://github.com/mnijhara/Compy-OS" target="_blank" rel="noreferrer" className="inline-flex min-h-[36px] items-center font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">Open-source scanner on GitHub</a>
        <span aria-hidden="true">·</span>
        <a href="https://github.com/mnijhara/Compy-OS/blob/main/METHODOLOGY.md" target="_blank" rel="noreferrer" className="inline-flex min-h-[36px] items-center font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">Public methodology</a>
        <span aria-hidden="true">·</span>
        <span className="inline-flex min-h-[36px] items-center">Rulepack {RULE_PACK_VERSION} · {BUILTIN_RULES.length} local rules</span>
        <span aria-hidden="true">·</span>
        <a href="mailto:hello@complyos.online" className="inline-flex min-h-[36px] items-center font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">hello@complyos.online</a>
      </p>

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
          <h2 className="mt-1.5 text-[26px] font-bold tracking-tight text-[#0f172a]">One loop, from scan to proof</h2>
          <ol className="mt-8 space-y-7">
            {[['Scan','Enter your website and tick that you own it or are authorised to check it. We read only public headers, the TLS certificate and email DNS — no login, no signup. Code, cloud and release checks run on your own machine.'],['Get a verdict, not a dump','In seconds: a grade from A to F and one clear line on what matters most — for example, whether anyone can send email pretending to be your domain. Findings are mapped to DPDP, CERT-In, RBI and SEBI CSCRF evidence.'],['Assign the fix to your vendor','Each finding shows the exact DNS or header record to add, ready to copy. Send it to whoever runs your website or email — vendors get a fix page and never need an account.'],['Rescan confirms — only then is it closed','A fix is not closed because someone says it is done. Rescan, and the finding closes only when the check itself passes.'],['Monitor and prove it','Certificates expire and records get changed. Monitoring alerts you before a small change becomes an outage or a spoofing hole, and every report keeps its own URL as evidence you can share.']].map(([title,body],i)=>(
              <li key={title} className="flex gap-4">
                <span className="grid h-10 w-10 shrink-0 place-items-center rounded-full bg-gradient-to-b from-[#1e293b] to-[#0f172a] text-[14px] font-bold text-white shadow-[0_6px_16px_rgba(15,23,42,0.25)]">{i+1}</span>
                <span className="min-w-0 pt-1"><span className="block text-[16px] font-bold tracking-tight text-[#0f172a]">{title}</span><span className="mt-1 block max-w-[560px] text-[14.5px] leading-relaxed text-[#64748b]">{body}</span></span>
              </li>))}
          </ol>
          <p className="mt-8 flex max-w-[560px] items-start gap-2.5 rounded-xl bg-[#f8fafc] px-4 py-3.5 text-[13.5px] leading-relaxed text-[#64748b]"><Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Attackers use public tools to map what your company exposes. This scan shows what they can see publicly — and the exact fix for each item. Scoring is versioned and explained on every report, including what the scan could not check. Need more depth? The local code audit runs {BUILTIN_RULES.length} rules on your own machine — nothing is uploaded.</p>
        </div>
        <aside className="relative h-fit overflow-hidden rounded-3xl bg-[#0f172a] p-7 text-white shadow-[0_24px_50px_rgba(15,23,42,0.28)] sm:p-8">
          <div aria-hidden="true" className="pointer-events-none absolute -right-16 -top-16 h-48 w-48 rounded-full bg-[#1d4ed8]/35 blur-3xl" />
          <div className="relative">
            <span className="grid h-11 w-11 place-items-center rounded-xl bg-white/10 ring-1 ring-white/15"><BellRing className="h-5 w-5 text-[#93c5fd]" aria-hidden="true" /></span>
            <h2 className="mt-4 text-[21px] font-bold leading-snug tracking-tight">An audit today is not protection tomorrow.</h2>
            <p className="mt-2.5 text-[14.5px] leading-relaxed text-slate-300">Certificates expire, DNS records get changed, headers get dropped in a redesign. Monitoring watches your sites and alerts you before a small change becomes an outage or a spoofing hole.</p>
            <button type="button" onClick={()=>onLaunchConsole('external','website')} className="mt-6 inline-flex min-h-[48px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-[14.5px] font-bold text-[#0f172a] shadow-[0_10px_24px_rgba(0,0,0,0.25)] transition hover:bg-[#eff4ff] focus:outline-none focus-visible:ring-4 focus-visible:ring-white/45 active:translate-y-px">Scan free, then subscribe<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
            <p className="mt-3.5 text-center text-[12.5px] text-slate-400">Start with a free website scan. No signup; results stay in your browser.</p>
          </div>
        </aside>
      </section>

      <div className="mt-20 lg:mt-28" id="pricing">
        <PricingSection compact onScanFree={() => onLaunchConsole('external', 'website')} />
      </div>
    </div>
  );
}
