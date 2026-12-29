/**
 * Comply OS subscription plans — single source of truth for pricing UI.
 *
 * Prices are in INR, exclusive of GST. Annual = 10 x monthly
 * (two months free). Razorpay plan IDs are configured server-side
 * (see MONETIZATION.md); the browser never sees secret keys.
 *
 * Positioning: the free scan is the wedge. People pay for the
 * second scan — change alerts, history and proof for auditors.
 */
export type PlanId = 'free' | 'watch' | 'growth' | 'enterprise';
export type BillingCycle = 'monthly' | 'annual';

export interface Plan {
  id: PlanId;
  name: string;
  tagline: string;
  monthlyInr: number | null; // null = custom / free handled by 0
  domains: string;
  features: string[];
  cta: string;
  highlighted?: boolean;
}

export const PLANS: Plan[] = [
  {
    id: 'free',
    name: 'Quick Scan',
    tagline: 'See where you stand today',
    monthlyInr: 0,
    domains: '1 website, on demand',
    features: [
      'Website grade A–F with exact fixes',
      'Browser & connection safety (Headers & TLS)',
      'Email spoofing protection (SPF · DMARC · DKIM)',
      'Certificate expiry date',
      'Local code checks — nothing uploaded',
      'No signup',
    ],
    cta: 'Scan free',
  },
  {
    id: 'watch',
    name: 'Watch',
    tagline: 'Never be surprised by an expiry or a bad deploy',
    monthlyInr: 499,
    domains: 'Up to 3 domains',
    features: [
      'Everything in Quick Scan',
      'Daily checks of certificate, domain expiry and email DNS',
      'Alerts at 30/14/7/3/1 days before certificate or domain expiry',
      'Before/after alert when SPF, DMARC or a security header changes',
      'Monthly summary email — even when nothing needs attention',
      'Scan history and before/after proof',
      'Dated PDF report for your board or client',
      'Email support',
    ],
    cta: 'Start watching',
    highlighted: true,
  },
  {
    id: 'growth',
    name: 'Growth',
    tagline: 'For groups, agencies and multi-site organisations',
    monthlyInr: 1999,
    domains: 'Up to 10 domains',
    features: [
      'Everything in Watch',
      'Organisation scan — worst site first, group summary',
      'Same-day change alerts across all 10 domains',
      'DPDP Rule 6 / CERT-In mapped evidence pack',
      'Team seats and shared history',
      'Priority support (1 business day)',
    ],
    cta: 'Start Growth',
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    tagline: 'Regulated, air-gapped or self-hosted',
    monthlyInr: null,
    domains: 'Unlimited / on-prem',
    features: [
      'Self-hosted or air-gapped deployment',
      'Offline rulepack updates with SHA-256 proof',
      'SSO (SAML/OIDC) and role-based access',
      'API and webhook export for GRC tools',
      'Custom checks and compliance mapping',
      'SLA-backed support',
    ],
    cta: 'Talk to us',
  },
];

export function planPriceInr(plan: Plan, cycle: BillingCycle): number | null {
  if (plan.monthlyInr === null) return null;
  if (plan.monthlyInr === 0) return 0;
  return cycle === 'annual' ? plan.monthlyInr * 10 : plan.monthlyInr;
}

export function formatInr(amount: number): string {
  return '₹' + amount.toLocaleString('en-IN');
}
