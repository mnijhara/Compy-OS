import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CalendarClock,
  CheckCircle2,
  Globe2,
  Loader2,
  LogOut,
  Mail,
  ShieldCheck,
} from 'lucide-react';

const SESSION_KEY = 'comply_os_session';
const API_URL = '/api/account.php';

interface Session {
  token: string;
  email?: string;
}

interface Subscription {
  id: string;
  domain: string;
  plan: string;
  cycle: string;
  status: string;
  currentEnd?: string | null;
}

type Phase = 'loading' | 'signed-out' | 'signed-in';

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function parseSubscription(raw: unknown, index: number): Subscription {
  const item = asRecord(raw);
  return {
    id: asString(item.id) || asString(item.subscriptionId) || `sub-${index}`,
    domain: asString(item.domain) || asString(item.targetUrl) || '—',
    plan: asString(item.plan) || 'watch',
    cycle: asString(item.cycle) || 'monthly',
    status: (asString(item.status) || 'unknown').toLowerCase(),
    currentEnd:
      asString(item.currentEnd) || asString(item.current_end) || asString(item.renewsAt) || null,
  };
}

function loadStoredSession(): Session | null {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    try {
      const parsed = asRecord(JSON.parse(raw) as unknown);
      const token = asString(parsed.token) || asString(parsed.session);
      if (token) return { token, email: asString(parsed.email) || undefined };
    } catch {
      // Older/plain-string session value.
      if (raw.trim()) return { token: raw.trim() };
    }
  } catch {
    // Storage unavailable (private mode etc.) — treat as signed out.
  }
  return null;
}

function storeSession(session: Session | null) {
  try {
    if (session) localStorage.setItem(SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(SESSION_KEY);
  } catch {
    // Ignore storage failures; the in-memory session still works.
  }
}

async function accountRequest(body: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = await fetch(API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = asRecord(JSON.parse(text) as unknown);
  } catch {
    parsed = {};
  }
  if (!res.ok) {
    const message = asString(parsed.error) || `Account service returned an error (HTTP ${res.status}).`;
    throw new Error(message);
  }
  return parsed;
}

function formatDate(value?: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
}

function statusBadge(status: string): { label: string; className: string } {
  switch (status) {
    case 'active':
    case 'authenticated':
      return { label: '● Active', className: 'bg-[#f0fdf4] text-[#15803d] ring-1 ring-[#bbf7d0]' };
    case 'created':
    case 'pending':
      return { label: 'Pending payment', className: 'bg-[#fffbeb] text-[#b45309]' };
    case 'cancelled':
    case 'canceled':
      return { label: 'Cancelled', className: 'bg-[#f1f5f9] text-[#475569]' };
    case 'halted':
    case 'payment_failed':
    case 'expired':
      return { label: 'Payment issue', className: 'bg-[#fef2f2] text-[#b91c1c]' };
    case 'completed':
      return { label: 'Completed', className: 'bg-[#f1f5f9] text-[#475569]' };
    default:
      return { label: status || 'Unknown', className: 'bg-[#f1f5f9] text-[#475569]' };
  }
}

function planLabel(plan: string): string {
  if (plan === 'watch') return 'Growth';
  if (plan === 'growth') return 'Business';
  if (plan === 'enterprise') return 'Enterprise';
  return plan.charAt(0).toUpperCase() + plan.slice(1);
}

export function AccountSection() {
  const [phase, setPhase] = useState<Phase>('loading');
  const [session, setSession] = useState<Session | null>(null);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmCancelId, setConfirmCancelId] = useState<string | null>(null);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const startedRef = useRef(false);

  const loadSubscriptions = useCallback(async (activeSession: Session) => {
    const data = await accountRequest({ action: 'subscriptions', session: activeSession.token });
    const list = Array.isArray(data.subscriptions) ? data.subscriptions : [];
    setSubscriptions(list.map(parseSubscription));
    const serverEmail = asString(data.email);
    if (serverEmail && serverEmail !== activeSession.email) {
      const updated = { ...activeSession, email: serverEmail };
      setSession(updated);
      storeSession(updated);
    }
  }, []);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;

    async function init() {
      const params = new URLSearchParams(window.location.search);
      const token = params.get('account_token');

      if (token) {
        // Clean the one-time token out of the URL immediately, before any
        // network call, so it is not kept in history or shared by accident.
        params.delete('account_token');
        const cleanUrl =
          window.location.pathname +
          (params.toString() ? `?${params.toString()}` : '') +
          window.location.hash;
        window.history.replaceState(null, '', cleanUrl);

        try {
          const data = await accountRequest({ action: 'verify', token });
          const sessionToken =
            asString(data.session) || asString(data.sessionToken) || asString(data.token);
          if (!sessionToken) throw new Error('Sign-in link could not be verified.');
          const verified: Session = {
            token: sessionToken,
            email: asString(data.email) || undefined,
          };
          storeSession(verified);
          setSession(verified);
          setPhase('signed-in');
          setMessage('You are signed in. Here are your subscriptions.');
          await loadSubscriptions(verified);
          return;
        } catch (err) {
          setPhase('signed-out');
          setError(
            err instanceof Error
              ? `${err.message} Request a fresh sign-in link below.`
              : 'That sign-in link has expired or was already used. Request a fresh one below.'
          );
          return;
        }
      }

      const stored = loadStoredSession();
      if (stored) {
        setSession(stored);
        setPhase('signed-in');
        try {
          await loadSubscriptions(stored);
        } catch {
          setError(
            'We could not load your subscriptions right now. Your sign-in is saved on this device — please refresh in a minute, or sign out and request a new link.'
          );
        }
        return;
      }

      setPhase('signed-out');
    }

    void init();
  }, [loadSubscriptions]);

  async function handleRequestLink(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = email.trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleaned)) {
      setError('Enter a valid email address.');
      return;
    }
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await accountRequest({ action: 'request', email: cleaned });
      // Same message whether or not the email has a subscription, so this
      // form cannot be used to discover who our customers are.
      setMessage(
        `Check your inbox at ${cleaned}. If that email has a Comply OS subscription, a sign-in link is on its way. It expires shortly and works once.`
      );
    } catch {
      setError(
        'The account service is unavailable right now, so we could not send a sign-in link. Please try again in a few minutes, or email hello@complyos.online and we will help directly.'
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleCancel(subscription: Subscription) {
    if (!session) return;
    setCancellingId(subscription.id);
    setError(null);
    setMessage(null);
    try {
      await accountRequest({
        action: 'cancel',
        session: session.token,
        subscriptionId: subscription.id,
      });
      setConfirmCancelId(null);
      const end = formatDate(subscription.currentEnd);
      setMessage(
        `Cancelled. ${subscription.domain} stays monitored until ${end ?? 'the end of the paid period'}, and you will not be charged again.`
      );
      await loadSubscriptions(session).catch(() => {
        setSubscriptions((prev) =>
          prev.map((item) =>
            item.id === subscription.id ? { ...item, status: 'cancelled' } : item
          )
        );
      });
    } catch (err) {
      setError(
        err instanceof Error
          ? `${err.message} Your subscription has not been changed. You can also cancel by emailing hello@complyos.online.`
          : 'Cancellation could not be completed. Your subscription has not been changed. You can also cancel by emailing hello@complyos.online.'
      );
    } finally {
      setCancellingId(null);
    }
  }

  function handleSignOut() {
    storeSession(null);
    setSession(null);
    setSubscriptions([]);
    setConfirmCancelId(null);
    setMessage(null);
    setError(null);
    setPhase('signed-out');
  }

  if (phase === 'loading') {
    return (
      <section aria-label="Your account" className="mx-auto w-full max-w-[760px] px-4 py-14 sm:px-6">
        <div className="flex items-center justify-center gap-2.5 rounded-2xl border border-[#e5e7eb] bg-white px-5 py-10 text-[14.5px] font-medium text-[#64748b]">
          <Loader2 className="h-5 w-5 animate-spin text-[#1d4ed8]" aria-hidden="true" />
          Checking your sign-in…
        </div>
      </section>
    );
  }

  return (
    <section aria-label="Your account" className="mx-auto w-full max-w-[760px] px-4 py-10 sm:px-6 sm:py-14">
      <div className="flex items-start gap-4 rounded-3xl border border-[#dbeafe] bg-gradient-to-br from-[#eff6ff] via-white to-white p-5 shadow-[0_14px_40px_rgba(29,78,216,0.08)] sm:p-6">
        <span className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[#1d4ed8] text-white shadow-[0_10px_24px_rgba(29,78,216,0.28)]">
          <ShieldCheck className="h-5 w-5" aria-hidden="true" />
        </span>
        <div>
          <h1 className="text-[28px] font-bold leading-tight tracking-[-0.03em] text-[#0f172a] sm:text-[34px]">
            Your account
          </h1>
          <p className="mt-1 text-[14px] leading-relaxed text-[#64748b]">
            {phase === 'signed-in'
              ? `Signed in${session?.email ? ` as ${session.email}` : ''}. Manage monitoring and cancellation here.`
              : 'No password. We email you a one-time sign-in link.'}
          </p>
        </div>
      </div>

      {message && (
        <p role="status" className="mt-6 flex items-start gap-2.5 rounded-xl border border-[#a7f3d0] bg-[#ecfdf5] px-4 py-3 text-[14px] font-medium leading-relaxed text-[#065f46]">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{message}</span>
        </p>
      )}
      {error && (
        <p role="alert" className="mt-6 flex items-start gap-2.5 rounded-xl border border-[#fecaca] bg-[#fef2f2] px-4 py-3 text-[14px] font-medium leading-relaxed text-[#991b1b]">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </p>
      )}

      {phase === 'signed-out' ? (
        <form
          onSubmit={handleRequestLink}
          className="mt-6 rounded-3xl border border-[#e5e7eb] bg-white p-5 shadow-[0_16px_45px_rgba(15,23,42,0.07)] sm:p-7"
        >
          <label htmlFor="account-email" className="block text-[13.5px] font-semibold text-[#334155]">
            Email used for your subscription
          </label>
          <div className="mt-2 flex flex-col gap-2 sm:flex-row">
            <div className="relative min-w-0 flex-1">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94a3b8]" aria-hidden="true" />
              <input
                id="account-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setError(null);
                }}
                placeholder="you@company.com"
                className="min-h-[52px] w-full rounded-xl border border-[#e5e7eb] bg-white pl-10 shadow-inner pr-3 text-[16px] text-[#0f172a] outline-none placeholder:text-[#94a3b8] focus:border-[#1d4ed8] focus:ring-4 focus:ring-[#1d4ed8]/10"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex min-h-[52px] shrink-0 cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#1d4ed8] px-6 shadow-[0_10px_24px_rgba(29,78,216,0.25)] text-[14.5px] font-semibold text-white transition hover:bg-[#1e40af] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/25 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {busy ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  Sending…
                </>
              ) : (
                'Email me a sign-in link'
              )}
            </button>
          </div>
          <p className="mt-3.5 text-[12.5px] leading-relaxed text-[#64748b]">
            The link works once and expires shortly. We will never ask for a password or
            payment details by email.
          </p>
        </form>
      ) : (
        <div className="mt-6">
          {subscriptions.length === 0 ? (
            <div className="rounded-3xl border border-dashed border-[#cbd5e1] bg-white px-5 py-10 text-center">
              <p className="text-[15px] font-semibold text-[#0f172a]">No subscriptions found</p>
              <p className="mx-auto mt-1.5 max-w-[440px] text-[13.5px] leading-relaxed text-[#64748b]">
                This email does not have an active Comply OS subscription yet. Run a free
                scan first, then choose Growth or Business on the Pricing page.
              </p>
            </div>
          ) : (
            <ul className="space-y-3" aria-label="Your subscriptions">
              {subscriptions.map((subscription) => {
                const badge = statusBadge(subscription.status);
                const end = formatDate(subscription.currentEnd);
                const isActive = ['active', 'authenticated', 'created', 'pending'].includes(
                  subscription.status
                );
                const confirming = confirmCancelId === subscription.id;
                const cancelling = cancellingId === subscription.id;
                return (
                  <li
                    key={subscription.id}
                    className="rounded-3xl border border-[#e5e7eb] bg-white p-5 shadow-[0_4px_18px_rgba(15,23,42,0.05)] transition hover:shadow-[0_16px_40px_rgba(15,23,42,0.09)] sm:p-6"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="flex items-center gap-2 text-[16px] font-bold text-[#0f172a]">
                          <Globe2 className="h-4 w-4 shrink-0 text-[#1d4ed8]" aria-hidden="true" />
                          <span className="truncate">{subscription.domain}</span>
                        </p>
                        <p className="mt-1 text-[13.5px] text-[#64748b]">
                          {planLabel(subscription.plan)} plan · {subscription.cycle}
                        </p>
                        {end && (
                          <p className="mt-1.5 flex items-center gap-1.5 text-[13px] font-medium text-[#475569]">
                            <CalendarClock className="h-3.5 w-3.5 shrink-0 text-[#94a3b8]" aria-hidden="true" />
                            {subscription.status === 'cancelled'
                              ? `Monitored until ${end}`
                              : `Renews ${end}`}
                          </p>
                        )}
                      </div>
                      <span className={`shrink-0 rounded-full px-2.5 py-1 text-[11.5px] font-bold ${badge.className}`}>
                        {badge.label}
                      </span>
                    </div>

                    {isActive && !confirming && (
                      <button
                        type="button"
                        onClick={() => setConfirmCancelId(subscription.id)}
                        aria-label={`Cancel subscription for ${subscription.domain}`}
                        className="mt-4 inline-flex min-h-[48px] cursor-pointer items-center justify-center rounded-xl border border-[#e5e7eb] bg-white px-4 text-[13.5px] font-semibold text-[#b91c1c] transition hover:border-[#fecaca] hover:bg-[#fef2f2] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#b91c1c]/15"
                      >
                        Cancel subscription
                      </button>
                    )}

                    {isActive && confirming && (
                      <div className="mt-4 rounded-xl border border-[#fecaca] bg-[#fef2f2] p-4">
                        <p className="text-[13.5px] font-medium leading-relaxed text-[#991b1b]">
                          Cancel monitoring for {subscription.domain}? You keep access until{' '}
                          {end ?? 'the end of the paid period'} and will not be charged again.
                        </p>
                        <div className="mt-3 flex flex-col gap-2 sm:flex-row">
                          <button
                            type="button"
                            disabled={cancelling}
                            onClick={() => void handleCancel(subscription)}
                            className="inline-flex min-h-[48px] cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#b91c1c] px-4 text-[13.5px] font-semibold text-white transition hover:bg-[#991b1b] disabled:cursor-not-allowed disabled:opacity-60"
                          >
                            {cancelling ? (
                              <>
                                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                                Cancelling…
                              </>
                            ) : (
                              'Yes, cancel it'
                            )}
                          </button>
                          <button
                            type="button"
                            disabled={cancelling}
                            onClick={() => setConfirmCancelId(null)}
                            className="inline-flex min-h-[48px] cursor-pointer items-center justify-center rounded-xl border border-[#e5e7eb] bg-white px-4 text-[13.5px] font-semibold text-[#0f172a] transition hover:bg-[#f8fafc] disabled:opacity-60"
                          >
                            Keep monitoring
                          </button>
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          <button
            type="button"
            onClick={handleSignOut}
            className="mt-5 inline-flex min-h-[48px] cursor-pointer items-center gap-2 rounded-xl px-2 text-[13.5px] font-semibold text-[#475569] transition hover:text-[#0f172a] focus:outline-none focus-visible:ring-4 focus-visible:ring-[#1d4ed8]/20"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
            Sign out on this device
          </button>
        </div>
      )}
    </section>
  );
}

export default AccountSection;
