/**
 * Subscription checkout.
 *
 * Flow: browser asks our server (/api/checkout.php) to create a Razorpay
 * subscription for the chosen plan, then opens Razorpay Checkout with the
 * returned subscription_id. Payment confirmation is handled server-side by
 * the Razorpay webhook (/api/razorpay-webhook.php) — the browser's word is
 * never trusted for entitlements.
 *
 * Until Razorpay keys are configured on the server, checkout.php returns
 * { configured: false } and the UI falls back to early-access signup via
 * the existing subscribe endpoint. No fake payment success, ever.
 */
import type { BillingCycle, PlanId } from '../data/plans';

export interface CheckoutResult {
  ok: boolean;
  configured: boolean;
  error?: string;
  subscriptionId?: string;
  keyId?: string;
}

declare global {
  interface Window {
    Razorpay?: new (options: Record<string, unknown>) => { open: () => void };
  }
}

let razorpayScript: Promise<boolean> | null = null;

function loadRazorpay(): Promise<boolean> {
  if (window.Razorpay) return Promise.resolve(true);
  if (!razorpayScript) {
    razorpayScript = new Promise((resolve) => {
      const script = document.createElement('script');
      script.src = 'https://checkout.razorpay.com/v1/checkout.js';
      script.async = true;
      script.onload = () => resolve(true);
      script.onerror = () => resolve(false);
      document.head.appendChild(script);
    });
  }
  return razorpayScript;
}

export async function startCheckout(input: {
  plan: Exclude<PlanId, 'free' | 'enterprise'>;
  cycle: BillingCycle;
  email: string;
  domain: string;
}): Promise<CheckoutResult> {
  let res: Response;
  try {
    res = await fetch('/api/checkout.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
  } catch {
    return { ok: false, configured: false, error: 'Checkout is unreachable right now.' };
  }

  const data = (await res.json().catch(() => ({}))) as {
    configured?: boolean;
    subscriptionId?: string;
    keyId?: string;
    error?: string;
  };

  if (!data.configured) {
    return { ok: false, configured: false, error: data.error };
  }
  if (!res.ok || !data.subscriptionId || !data.keyId) {
    return {
      ok: false,
      configured: true,
      error: data.error || 'Could not start checkout. Please try again.',
    };
  }

  const loaded = await loadRazorpay();
  if (!loaded || !window.Razorpay) {
    return { ok: false, configured: true, error: 'Payment window failed to load. Check your connection and retry.' };
  }

  const rzp = new window.Razorpay({
    key: data.keyId,
    subscription_id: data.subscriptionId,
    name: 'Comply OS',
    description: `${input.plan === 'watch' ? 'Pro Audit' : 'Team Audit'} plan (${input.cycle})`,
    prefill: { email: input.email },
    notes: { domain: input.domain, plan: input.plan, cycle: input.cycle },
    theme: { color: '#1d4ed8' },
    handler: () => {
      // Entitlement is granted by the server webhook, not here. Reload
      // state from the server on next visit; just confirm to the user.
      window.dispatchEvent(new CustomEvent('complyos:checkout-complete'));
    },
  });
  rzp.open();
  return { ok: true, configured: true, subscriptionId: data.subscriptionId, keyId: data.keyId };
}
