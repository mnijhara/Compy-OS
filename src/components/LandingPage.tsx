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
const TRUST_POINTS = ['No signup for the first scan','Read-only public checks','Code never leaves your browser','Exact fixes, not just a grade'];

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
          <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-[#dbe5ff] bg-[#eff4ff] px-3 py-1 text-[12.5px] font-semibold text-[#1d4ed8]"><ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />Free website &amp; email security check</p>
          <h1 className="text-[34px] font-bold leading-[1.08] tracking-[-0.03em] text-[#0f172a] sm:text-[48px] lg:text-[54px]">Find the security gaps attackers and auditors see first.</h1>
          <p className="mt-4 max-w-[560px] text-[16.5px] leading-relaxed text-[#475569] sm:text-[18px]">Get a grade from A to F in a few seconds, with the exact fixes in plain language. No signup, no login, nothing installed.</p>
          <form onSubmit={handleSubmit} className="mt-7 max-w-[560px]">
            <div className="flex flex-col gap-2 rounded-2xl border border-[#e5e7eb] bg-white p-2 shadow-[0_8px_30px_rgba(15,23,42,0.06)] transition focus-within:border-[#1d4ed8]/60 focus-within:ring-4 focus-within:ring-[#1d4ed8]/10 sm:flex-row">
              <label className="sr-only" htmlFor="quick-scan-url">Website to scan</label>
              <input id="quick-scan-url" type="text" inputMode="url" autoComplete="url" autoCapitalize="none" spellCheck={false} value={quickUrl} onChange={(e)=>{setQuickUrl(e.target.value); if(error) setError(null);}} placeholder="yourcompany.com" className="min-h-[48px] min-w-0 flex-1 border-0 bg-transparent px-3 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8]" />
              <button type="submit" className="inline-flex min-h-[48px] shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-xl bg-[#1d4ed8] px-5 text-[15px] font-semibold text-white transition-colors hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/30">Scan my website<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
            </div>
            <label className="mt-3.5 flex cursor-pointer select-none items-start gap-2.5 text-[13.5px] leading-snug text-[#475569]">
              <input type="checkbox" checked={authorized} onChange={(e)=>{setAuthorized(e.target.checked); if(e.target.checked && error?.startsWith('Tick')) setError(null);}} className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-slate-300 accent-[#1d4ed8]" />
              <span>I own this website or am authorised to check it</span>
            </label>
            {error && <p role="alert" className="mt-2.5 text-[13.5px] font-medium text-[#b91c1c]">{error}</p>}
          </form>
          <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2 text-[13.5px] text-[#64748b]">
            <button type="button" onClick={()=>onAuditWebsite('https://example.com')} className="font-semibold text-[#1d4ed8] underline-offset-4 hover:underline">See a sample report first</button>
            <button type="button" onClick={onScanFolder} className="font-medium underline-offset-4 hover:text-[#1d4ed8] hover:underline">Or check code on this machine</button>
          </div>
          <ul className="mt-8 grid max-w-[560px] grid-cols-1 gap-x-6 gap-y-2.5 min-[420px]:grid-cols-2">
            {TRUST_POINTS.map((point)=>(<li key={point} className="flex items-center gap-2 text-[13.5px] font-medium text-[#334155]"><CheckCircle2 className="h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />{point}</li>))}
          </ul>
        </div>
        <div aria-label="Sample scan report preview" className="overflow-hidden rounded-2xl border border-[#e5e7eb] bg-white shadow-[0_20px_50px_rgba(15,23,42,0.08)]">
          <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5"><span className="text-[13px] font-semibold text-[#0f172a]">Sample report</span><span className="rounded-full bg-[#f1f5f9] px-2 py-0.5 text-[11.5px] font-semibold text-[#475569]">Demo data</span></div>
          <div className="flex items-center gap-4 px-5 pt-5">
            <div className="grid h-[68px] w-[68px] shrink-0 place-items-center rounded-2xl bg-[#fffbeb] text-[32px] font-bold text-[#b45309]">C</div>
            <div className="min-w-0"><p className="truncate text-[17px] font-bold text-[#0f172a]">yourcompany.com</p><p className="text-[13.5px] leading-snug text-[#64748b]">Mostly sound. Two fixes would lift this to a B.</p></div>
            <div className="ml-auto text-right"><p className="text-[24px] font-bold tabular-nums text-[#0f172a]">71<span className="text-[13px] font-medium text-[#64748b]"> / 100</span></p></div>
          </div>
          <div className="grid grid-cols-1 gap-3 px-5 pt-5 min-[420px]:grid-cols-2">
            <div className="rounded-xl border border-[#e5e7eb] px-4 py-3"><p className="text-[12px] font-medium text-[#64748b]">Browser &amp; connection safety</p><p className="mt-0.5 text-[19px] font-bold tabular-nums text-[#0f172a]">82 <span className="text-[12px] font-medium text-[#64748b]">Headers &amp; TLS</span></p></div>
            <div className="rounded-xl border border-[#e5e7eb] px-4 py-3"><p className="text-[12px] font-medium text-[#64748b]">Email spoofing protection</p><p className="mt-0.5 text-[19px] font-bold tabular-nums text-[#0f172a]">54 <span className="text-[12px] font-medium text-[#64748b]">SPF · DMARC · DKIM</span></p></div>
          </div>
          <div className="px-5 py-5">
            <p className="mb-2.5 text-[11.5px] font-semibold uppercase tracking-[0.07em] text-[#64748b]">Fix these first</p>
            <ul className="divide-y divide-[#eef2f7] rounded-xl border border-[#e5e7eb]">
              {[['High','Anyone can spoof your email domain','DMARC is monitor-only · ~15 min in DNS'],['Medium','Certificate expires in 23 days','Renewal reminder before it breaks the site'],['Low','Outdated server software is visible','Hide the version banner · developer task']].map(([severity,title,detail])=>(
                <li key={title} className="flex items-start gap-3 px-4 py-3"><span className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ${severity==='High'?'bg-[#fef2f2] text-[#b91c1c]':severity==='Medium'?'bg-[#fffbeb] text-[#b45309]':'bg-[#f1f5f9] text-[#475569]'}`}>{severity}</span><span className="min-w-0"><span className="block text-[14px] font-semibold leading-snug text-[#0f172a]">{title}</span><span className="block text-[12.5px] text-[#64748b]">{detail}</span></span></li>))}
            </ul>
            <p className="mt-3.5 flex items-center gap-2 text-[12.5px] text-[#64748b]"><BellRing className="h-3.5 w-3.5 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Watch this domain and get alerted before the certificate or email setup breaks.</p>
          </div>
        </div>
      </section>

      <section aria-label="Ways to use Comply OS" className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-3 lg:mt-20">
        {[
          {icon:Globe2,badge:'Free quick scan',title:'Website scan',body:'Browser and connection safety, certificate expiry and email spoofing protection for one site.',action:()=>onLaunchConsole('external','website')},
          {icon:Building2,badge:'Multi-site',title:'Organisation scan',body:'Every site in your group in one table, worst first, with a plain-English summary for the board.',action:()=>onLaunchConsole('external','org')},
          {icon:FileSearch,badge:'On your machine',title:'Code and release checks',body:`${BUILTIN_RULES.length} rules for breach and outage risks, plus known flaws in your software libraries. Your code is never uploaded.`,action:()=>onLaunchConsole('workspace')},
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
            {[['Scan','Enter a domain. We check public headers, TLS, redirects and email DNS in a few seconds.'],['Fix','Every finding shows the evidence we saw, why it matters, and the exact fix — with who should do it and roughly how long it takes.'],['Prove it','Re-scan after fixing and download a dated report (PDF, Markdown or JSON) for your board, auditor or client.']].map(([title,body],i)=>(
              <li key={title} className="flex gap-4"><span className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-[#0f172a] text-[14px] font-bold text-white">{i+1}</span><span><span className="block text-[16px] font-bold text-[#0f172a]">{title}</span><span className="mt-0.5 block max-w-[560px] text-[14.5px] leading-relaxed text-[#64748b]">{body}</span></span></li>))}
          </ol>
          <p className="mt-7 flex max-w-[560px] items-start gap-2 text-[13.5px] leading-relaxed text-[#64748b]"><Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />Scoring is versioned and explained on every report, including what the scan could not check — so a grade is never just a number you have to take on faith.</p>
        </div>
        <aside className="h-fit rounded-2xl bg-[#0f172a] p-6 text-white sm:p-7">
          <BellRing className="h-6 w-6 text-[#93c5fd]" aria-hidden="true" />
          <h2 className="mt-3 text-[20px] font-bold leading-snug">A grade today is not protection tomorrow.</h2>
          <p className="mt-2 text-[14.5px] leading-relaxed text-slate-300">Certificates expire, DNS records get edited, headers regress in a deploy. Watch a domain and we alert you when something changes — before it becomes an outage or a spoofed email.</p>
          <button type="button" onClick={()=>onLaunchConsole('external','website')} className="mt-5 inline-flex min-h-[44px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-[14.5px] font-semibold text-[#0f172a] transition hover:bg-[#eff4ff] focus:outline-none focus-visible:ring-4 focus-visible:ring-white/40">Scan free, then watch it<ArrowRight className="h-4 w-4" aria-hidden="true" /></button>
          <p className="mt-3 text-center text-[12.5px] text-slate-400">Start with the free website scan. Monitoring plans are shown after your result.</p>
        </aside>
      </section>

      <div className="mt-16 lg:mt-24" id="pricing">
        <PricingSection compact onScanFree={() => onLaunchConsole('external', 'website')} />
      </div>
    </div>
  );
}
