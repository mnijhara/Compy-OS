import React, { useEffect, useState } from 'react';
import { CheckCircle2, Loader2, ShieldCheck, X } from 'lucide-react';
import { PLANS, formatInr, planPriceInr, type BillingCycle, type Plan } from '../data/plans';
import { startCheckout } from '../engine/checkout';
import { submitDetailedAuditSubscription } from '../engine/liveAudit';

interface PricingSectionProps {
  onScanFree: () => void;
  compact?: boolean;
}

export function PricingSection({ onScanFree, compact = false }: PricingSectionProps) {
  const [cycle, setCycle] = useState<BillingCycle>('annual');
  const [selected, setSelected] = useState<Plan | null>(null);
  const [email, setEmail] = useState('');
  const [domain, setDomain] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onComplete = () =>
      setMessage('Payment received. Your subscription activates as soon as Razorpay confirms it to our server — usually within a minute. A receipt will reach your email.');
    window.addEventListener('complyos:checkout-complete', onComplete);
    return () => window.removeEventListener('complyos:checkout-complete', onComplete);
  }, []);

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
        <h2 className="text-[26px] font-bold tracking-[-0.02em] text-[#0f172a] sm:text-[32px]">
          Free quick scan. Paid platform for depth.
        </h2>
        <p className="mx-auto mt-2 max-w-[620px] text-[15px] leading-relaxed text-[#64748b]">
          Trust starts with a 5-second public check — free, no signup, no storage. Paid tiers
          add organisation scan, drift monitoring, local code/SBOM/CI audits, Vendor Mode
          and board-ready DPDP / CERT-In evidence.
        </p>
        <div className="mt-6 inline-flex items-center rounded-full border border-[#e5e7eb] bg-white p-1" role="group" aria-label="Billing cycle">
          {(['monthly', 'annual'] as BillingCycle[]).map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setCycle(c)}
              aria-pressed={cycle === c}
              className={`min-h-[40px] cursor-pointer rounded-full px-4 text-[13.5px] font-semibold transition ${
                cycle === c ? 'bg-[#1d4ed8] text-white' : 'text-[#475569] hover:text-[#0f172a]'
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

      <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {PLANS.map((plan) => {
          const price = planPriceInr(plan, cycle);
          return (
            <article
              key={plan.id}
              className={`flex flex-col rounded-2xl border bg-white p-6 ${
                plan.highlighted
                  ? 'border-2 border-[#1d4ed8] shadow-[0_16px_40px_rgba(29,78,216,0.12)]'
                  : 'border-[#e5e7eb]'
              }`}
            >
              {plan.highlighted && (
                <span className="mb-3 w-fit rounded-full bg-[#1d4ed8] px-2.5 py-1 text-[11px] font-bold uppercase tracking-wide text-white">
                  Most popular
                </span>
              )}
              <h3 className="text-[17px] font-bold text-[#0f172a]">{plan.name}</h3>
              <p className="mt-1 min-h-[40px] text-[13.5px] leading-snug text-[#64748b]">{plan.tagline}</p>
              <p className="mt-3 text-[30px] font-bold tabular-nums text-[#0f172a]">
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
              <ul className="mt-5 flex-1 space-y-2.5">
                {plan.features.map((feature) => (
                  <li key={feature} className="flex items-start gap-2 text-[13.5px] leading-snug text-[#334155]">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />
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
                className={`mt-6 inline-flex min-h-[46px] w-full cursor-pointer items-center justify-center rounded-xl px-4 text-[14.5px] font-semibold transition focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 ${
                  plan.highlighted
                    ? 'bg-[#1d4ed8] text-white hover:bg-[#1e40af]'
                    : 'border border-[#e5e7eb] bg-white text-[#0f172a] hover:border-[#bfdbfe] hover:text-[#1d4ed8]'
                }`}
              >
                {plan.cta}
              </button>
            </article>
          );
        })}
      </div>

      <p className="mt-5 flex items-center justify-center gap-2 text-center text-[12.5px] text-[#64748b]">
        <ShieldCheck className="h-4 w-4 shrink-0 text-[#15803d]" aria-hidden="true" />
        Payments via Razorpay (UPI Autopay, cards, netbanking) with GST invoice. 14-day money-back on your first payment. Cancel anytime; access continues to the end of the paid period.
      </p>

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
          <details key={q} className="group rounded-xl border border-[#e5e7eb] bg-white px-5 py-4">
            <summary className="cursor-pointer list-none text-[15px] font-semibold text-[#0f172a] marker:hidden">{q}</summary>
            <p className="mt-2 text-[14px] leading-relaxed text-[#64748b]">{a}</p>
          </details>
        ))}
      </div>

      {selected && (
        <div className="fixed inset-0 z-50 grid place-items-end bg-slate-950/50 p-0 sm:place-items-center sm:p-4" role="dialog" aria-modal="true" aria-label={`Subscribe to ${selected.name}`}>
          <form onSubmit={handleSubscribe} className="w-full max-w-[440px] rounded-t-2xl bg-white p-6 shadow-2xl sm:rounded-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-[18px] font-bold text-[#0f172a]">
                  {selected.name} · {cycle}
                </h3>
                <p className="mt-0.5 text-[13.5px] text-[#64748b]">
                  {formatInr(planPriceInr(selected, cycle) ?? 0)} / {cycle === 'annual' ? 'year' : 'month'} + GST · {selected.domains}
                </p>
              </div>
              <button type="button" onClick={() => setSelected(null)} aria-label="Close" className="cursor-pointer rounded-lg p-1.5 text-[#64748b] hover:bg-[#f1f5f9]">
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <label className="mt-5 block text-[13px] font-semibold text-[#334155]" htmlFor="checkout-email">Work email</label>
            <input id="checkout-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" className="mt-1.5 min-h-[48px] w-full rounded-xl border border-[#e5e7eb] px-3 text-[16px] text-[#0f172a] outline-none focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/10" />
            <label className="mt-4 block text-[13px] font-semibold text-[#334155]" htmlFor="checkout-domain">Primary domain (for external monitoring)</label>
            <input id="checkout-domain" type="text" required value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="Enter your website" autoCapitalize="none" spellCheck={false} className="mt-1.5 min-h-[48px] w-full rounded-xl border border-[#e5e7eb] px-3 text-[16px] text-[#0f172a] outline-none focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/10" />
            {error && <p role="alert" className="mt-3 text-[13px] font-medium text-[#b91c1c]">{error}</p>}
            <button type="submit" disabled={busy} className="mt-5 inline-flex min-h-[50px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-4 text-[15px] font-semibold text-white transition hover:bg-[#1e40af] disabled:opacity-60">
              {busy ? <><Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Starting checkout…</> : 'Continue to secure payment'}
            </button>
            <p className="mt-3 text-center text-[12px] leading-relaxed text-[#64748b]">
              UPI, cards and netbanking via Razorpay. We never see or store your card details.
            </p>
          </form>
        </div>
      )}
    </section>
  );
}
