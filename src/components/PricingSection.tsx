import React, { useEffect, useState } from 'react';
import { CheckCircle2, ChevronDown, Loader2, Lock, RotateCcw, ShieldCheck, X } from 'lucide-react';
import { PLANS, formatInr, planPriceInr, type BillingCycle, type Plan } from '../data/plans';
import { startCheckout } from '../engine/checkout';
import { submitDetailedAuditSubscription } from '../engine/liveAudit';

interface PricingSectionProps {
  onScanFree: () => void;
  compact?: boolean;
}

export function PricingSection({ onScanFree, compact = false }: PricingSectionProps) {
  const [cycle, setCycle] = useState<BillingCycle>('monthly');
  const [selected, setSelected] = useState<Plan | null>(null);
  const [email, setEmail] = useState('');
  const [domain, setDomain] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Payments are not live until the server says Razorpay is configured.
  // Default to honest waitlist wording upfront; remember a configured
  // response so later visits show real checkout. Never look live early.
  const [paymentsLive, setPaymentsLive] = useState<boolean>(
    () => typeof window !== 'undefined' && window.localStorage.getItem('complyos:payments-live') === '1'
  );
  useEffect(() => {
    let cancelled = false;
    fetch('/api/checkout-status.php', { headers: { Accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { if (!cancelled && d && typeof d.configured === 'boolean') setPaymentsLive(d.configured); })
      .catch(() => { /* keep waitlist wording */ });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const onComplete = () =>
      setMessage('Payment received. Your subscription activates as soon as Razorpay confirms it to our server — usually within a minute. A receipt will reach your email.');
    window.addEventListener('complyos:checkout-complete', onComplete);
    return () => window.removeEventListener('complyos:checkout-complete', onComplete);
  }, []);

  useEffect(() => {
    if (!selected) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selected]);

  async function handleSubscribe(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || selected.id === 'free' || selected.id === 'enterprise') return;
    const cleanedEmail = email.trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleanedEmail)) {
      setError('Enter a valid work email.');
      return;
    }
    const cleanedDomain = domain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleanedDomain)) {
      setError('Enter your primary domain, e.g. yourcompany.com');
      return;
    }
    setBusy(true);
    setError(null);
    setMessage(null);

    const result = await startCheckout({
      plan: selected.id,
      cycle,
      email: cleanedEmail,
      domain: cleanedDomain,
    });

    if (result.configured) {
      setPaymentsLive(true);
      try { window.localStorage.setItem('complyos:payments-live', '1'); } catch { /* private mode */ }
    }
    if (result.ok) {
      setBusy(false);
      return; // Razorpay window is open; completion arrives via event + webhook.
    }

    if (!result.configured) {
      // Payments not switched on yet: honest early-access capture instead
      // of a dead checkout button.
      const lead = await submitDetailedAuditSubscription({
        email: cleanedEmail,
        targetUrl: `https://${cleanedDomain}`,
        plan: 'monitoring',
        note: `Early access: ${selected.name} ${cycle}` ,
      }).catch(() => null);
      setBusy(false);
      if (lead && lead.ok) {
        setMessage(
          `You're on the early-access list for the ${selected.name} plan (${cycle}). Payments open shortly — we'll email ${cleanedEmail} first, with founding pricing locked in. No card taken today.`
        );
        setSelected(null);
      } else {
        setError('Could not save your early-access request. Please try again in a minute.');
      }
      return;
    }

    setBusy(false);
    setError(result.error || 'Checkout failed. Please try again.');
  }

  return (
    <section aria-label="Pricing" className={compact ? '' : 'py-4'}>
      <div className="text-center">
        <p className="text-[12px] font-bold uppercase tracking-[0.14em] text-[#1d4ed8]">Pricing</p>
        <h2 className="mt-2 text-[30px] font-bold leading-[1.12] tracking-[-0.03em] text-[#0f172a] sm:text-[40px]">
          Free quick scan. Paid platform for depth.
        </h2>
        <p className="mx-auto mt-3 max-w-[640px] text-[15.5px] leading-relaxed text-[#64748b] sm:text-[16.5px]">
          Trust starts with a 5-second public check — free, no signup, no storage. Paid tiers
          add organisation scan, drift monitoring, local code/SBOM/CI audits, Vendor Mode
          and board-ready DPDP / CERT-In evidence.
        </p>
        <div className="mt-7 inline-flex items-center rounded-full border border-[#e5e7eb] bg-white p-1 shadow-[0_6px_20px_rgba(15,23,42,0.06)]" role="group" aria-label="Billing cycle">
          {(['monthly', 'annual'] as BillingCycle[]).map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setCycle(c)}
              aria-pressed={cycle === c}
              className={`min-h-[48px] cursor-pointer rounded-full px-5 text-[14px] font-semibold transition focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/30 ${
                cycle === c ? 'bg-[#1d4ed8] text-white shadow-[0_6px_16px_rgba(29,78,216,0.28)]' : 'text-[#475569] hover:bg-[#f8fafc] hover:text-[#0f172a]'
              }`}
            >
              {c === 'monthly' ? 'Monthly' : 'Annual · 2 months free'}
            </button>
          ))}
        </div>
      </div>

      {message && (
        <p role="status" className="mx-auto mt-6 max-w-[720px] rounded-xl border border-[#a7f3d0] bg-[#ecfdf5] px-4 py-3 text-center text-[14px] font-medium text-[#065f46]">
          {message}
        </p>
      )}

      <div className="mt-10 grid grid-cols-1 items-stretch gap-5 sm:grid-cols-2 xl:grid-cols-4">
        {PLANS.map((plan) => {
          const price = planPriceInr(plan, cycle);
          return (
            <article
              key={plan.id}
              className={`relative flex flex-col rounded-3xl border bg-white p-6 transition duration-200 hover:-translate-y-0.5 sm:p-7 ${
                plan.highlighted
                  ? 'border-2 border-[#1d4ed8] shadow-[0_24px_55px_rgba(29,78,216,0.16)] ring-4 ring-[#1d4ed8]/10 xl:-my-3 xl:py-10'
                  : 'border-[#e5e7eb] shadow-[0_2px_10px_rgba(15,23,42,0.04)] hover:shadow-[0_14px_35px_rgba(15,23,42,0.08)]'
              }`}
            >
              {plan.highlighted && (
                <span className="absolute -top-3 left-6 rounded-full bg-[#1d4ed8] px-3 py-1 text-[11px] font-bold uppercase tracking-[0.08em] text-white shadow-[0_8px_18px_rgba(29,78,216,0.30)]">
                  Most popular
                </span>
              )}
              <h3 className="text-[18px] font-bold tracking-[-0.01em] text-[#0f172a]">{plan.name}</h3>
              <p className="mt-1 min-h-[40px] text-[13.5px] leading-snug text-[#64748b]">{plan.tagline}</p>
              <p className="mt-4 text-[36px] font-bold leading-none tracking-[-0.03em] tabular-nums text-[#0f172a]">
                {price === null ? 'Custom' : price === 0 ? 'Free' : formatInr(price)}
                {price !== null && price > 0 && (
                  <span className="text-[13px] font-medium text-[#64748b]">
                    {' '}/ {cycle === 'annual' ? 'year' : 'month'}
                  </span>
                )}
              </p>
              <p className="text-[12.5px] font-medium text-[#475569]">
                {plan.domains}
                {price !== null && price > 0 ? ' · + GST' : ''}
              </p>
              <ul className="mt-6 flex-1 space-y-3 border-t border-[#eef2f7] pt-5">
                {plan.features.map((feature) => (
                  <li key={feature} className="flex items-start gap-2 text-[13.5px] leading-snug text-[#334155]">
                    <span className="mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded-full bg-[#f0fdf4]"><CheckCircle2 className="h-3.5 w-3.5 text-[#15803d]" aria-hidden="true" /></span>
                    {feature}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                onClick={() => {
                  if (plan.id === 'free') onScanFree();
                  else if (plan.id === 'enterprise') {
                    setSelected(null);
                    setMessage('For Enterprise or self-hosted deployment, use the design-partner form under Trust, India & pricing — tell us your sites and compliance needs and we will reply with a quote.');
                  } else {
                    setSelected(plan);
                    setError(null);
                  }
                }}
                className={`mt-7 inline-flex min-h-[52px] w-full cursor-pointer items-center justify-center rounded-xl px-4 text-[14.5px] font-semibold transition focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 ${
                  plan.highlighted
                    ? 'bg-[#1d4ed8] text-white shadow-[0_10px_24px_rgba(29,78,216,0.25)] hover:bg-[#1e40af]'
                    : 'border border-[#e5e7eb] bg-white text-[#0f172a] hover:border-[#bfdbfe] hover:text-[#1d4ed8]'
                }`}
              >
                {paymentsLive || plan.id === 'free' || plan.id === 'enterprise' ? plan.cta : 'Join waitlist'}
              </button>
            </article>
          );
        })}
      </div>

      <div className="mx-auto mt-8 grid max-w-[920px] grid-cols-1 gap-3 text-left sm:grid-cols-3">
        {[
          paymentsLive
            ? { icon: Lock, title: 'Secure Razorpay checkout', body: 'UPI Autopay, cards and netbanking. We never see card details.' }
            : { icon: Lock, title: 'Payments opening soon', body: 'Join the waitlist today — no payment is taken until checkout goes live.' },
          { icon: RotateCcw, title: '14-day money-back', body: 'On your first payment. Cancel anytime, access to period end.' },
          { icon: ShieldCheck, title: 'GST invoice included', body: 'Every payment gets a GST invoice by email.' },
        ].map(({ icon: Icon, title, body }) => (
          <div key={title} className="flex gap-3 rounded-2xl border border-[#e5e7eb] bg-white px-4 py-3.5">
            <span className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-[#eff4ff] text-[#1d4ed8]"><Icon className="h-4 w-4" aria-hidden="true" /></span>
            <span><span className="block text-[13.5px] font-bold text-[#0f172a]">{title}</span><span className="mt-0.5 block text-[12.5px] leading-snug text-[#64748b]">{body}</span></span>
          </div>
        ))}
      </div>

      <div className="mx-auto mt-12 max-w-[820px]">
        <h3 className="text-center text-[20px] font-bold text-[#0f172a]">When will you hear from us?</h3>
        <ol className="mt-6 grid grid-cols-2 gap-3 text-center sm:grid-cols-5">
          {['30 days','14 days','7 days','3 days','1 day'].map((d) => (
            <li key={d} className="rounded-xl border border-[#e5e7eb] bg-white px-3 py-4">
              <span className="block text-[16px] font-bold text-[#1d4ed8]">{d}</span>
              <span className="mt-0.5 block text-[12px] leading-snug text-[#64748b]">before certificate or domain expiry</span>
            </li>
          ))}
        </ol>
        <p className="mt-4 text-center text-[13.5px] leading-relaxed text-[#64748b]">
          Plus an immediate alert with before/after values if SPF, DMARC or a security header
          changes — and a monthly summary even when nothing needs attention, so silence never
          means the watcher died.
        </p>
      </div>

      <div className="mx-auto mt-12 max-w-[820px] space-y-3">
        <h3 className="text-center text-[20px] font-bold text-[#0f172a]">Questions, answered plainly</h3>
        {[
          ['Do you need my website login or code?', 'No. Website and organisation scans read only public headers, TLS and DNS. Code checks run entirely in your browser and are never uploaded.'],
          ['What exactly do alerts cover?', 'Certificate and domain expiry at 30/14/7/3/1 days, SPF/DMARC/DKIM record changes with before/after values, removed security headers, grade drops, and your site becoming unreachable.'],
          ['How does UPI Autopay renewal work?', 'You approve the mandate once with your UPI PIN. Razorpay sends a pre-debit notification at least 24 hours before each renewal. Cancel anytime from your account page; you keep access to the end of the paid period.'],
          ['Can I get a GST invoice?', 'Yes. Prices exclude GST and every payment gets a GST invoice by email.'],
          ['What if it is not for me?', 'First subscription payment has a 14-day money-back guarantee. After that, cancel anytime and access runs to the period end.'],
        ].map(([q, a]) => (
          <details key={q} className="group rounded-2xl border border-[#e5e7eb] bg-white px-5 transition hover:border-[#bfdbfe] open:shadow-[0_10px_30px_rgba(15,23,42,0.06)]">
            <summary className="flex min-h-[52px] cursor-pointer list-none items-center justify-between gap-3 text-[15px] font-semibold text-[#0f172a] marker:hidden focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/20 rounded-lg"><span>{q}</span><ChevronDown className="h-5 w-5 shrink-0 text-[#64748b] transition-transform group-open:rotate-180" aria-hidden="true" /></summary>
            <p className="pb-5 pr-8 text-[14px] leading-relaxed text-[#64748b]">{a}</p>
          </details>
        ))}
      </div>

      {selected && (
        <div className="fixed inset-0 z-50 grid place-items-end bg-slate-950/55 p-0 backdrop-blur-sm sm:place-items-center sm:p-4" role="dialog" aria-modal="true" aria-label={paymentsLive ? `Subscribe to ${selected.name}` : `Join the ${selected.name} waitlist`} onClick={(e) => { if (e.target === e.currentTarget) setSelected(null); }}>
          <form onSubmit={handleSubscribe} className="max-h-[92dvh] w-full max-w-[460px] overflow-y-auto rounded-t-3xl bg-white p-6 shadow-2xl sm:rounded-3xl sm:p-7">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-[18px] font-bold text-[#0f172a]">
                  {paymentsLive ? `${selected.name} · ${cycle}` : `Join the waitlist — ${selected.name} · ${cycle}`}
                </h3>
                <p className="mt-0.5 text-[13.5px] text-[#64748b]">
                  {formatInr(planPriceInr(selected, cycle) ?? 0)} / {cycle === 'annual' ? 'year' : 'month'} + GST · {selected.domains}
                </p>
              </div>
              <button type="button" onClick={() => setSelected(null)} aria-label="Close" className="grid h-12 w-12 shrink-0 cursor-pointer place-items-center rounded-xl text-[#64748b] transition hover:bg-[#f1f5f9] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25">
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            {!paymentsLive && (
              <p className="mt-4 rounded-xl border border-[#fde68a] bg-[#fffbeb] px-3.5 py-3 text-[13.5px] leading-relaxed text-[#92400e]">
                Payments are not live yet, so there is nothing to pay today. Join the
                waitlist and we will email you first when checkout opens, with founding
                pricing locked in.
              </p>
            )}
            <label className="mt-5 block text-[13px] font-semibold text-[#334155]" htmlFor="checkout-email">Work email</label>
            <input id="checkout-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" className="mt-1.5 min-h-[48px] w-full rounded-xl border border-[#e5e7eb] px-3 text-[16px] text-[#0f172a] outline-none focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/10" />
            <label className="mt-4 block text-[13px] font-semibold text-[#334155]" htmlFor="checkout-domain">Primary domain (for external monitoring)</label>
            <input id="checkout-domain" type="text" required value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="Enter your website" autoCapitalize="none" spellCheck={false} className="mt-1.5 min-h-[48px] w-full rounded-xl border border-[#e5e7eb] px-3 text-[16px] text-[#0f172a] outline-none focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/10" />
            {error && <p role="alert" className="mt-3 text-[13px] font-medium text-[#b91c1c]">{error}</p>}
            <button type="submit" disabled={busy} className="mt-6 inline-flex min-h-[54px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-4 text-[15.5px] font-semibold text-white shadow-[0_12px_28px_rgba(29,78,216,0.28)] transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/30 disabled:cursor-not-allowed disabled:opacity-60">
              {busy
                ? <><Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> {paymentsLive ? 'Starting checkout…' : 'Joining waitlist…'}</>
                : paymentsLive ? 'Continue to secure payment' : 'Join waitlist'}
            </button>
            <p className="mt-3 text-center text-[12px] leading-relaxed text-[#64748b]">
              {paymentsLive
                ? 'UPI, cards and netbanking via Razorpay. We never see or store your card details.'
                : 'No card details asked, no payment taken. One email when payments open.'}
            </p>
          </form>
        </div>
      )}
    </section>
  );
}
