/**
 * Comply OS subscription plans — single source of truth for pricing UI.
 *
 * Prices are in INR, exclusive of GST. Annual = 10 x monthly
 * (two months free). Razorpay plan IDs are configured server-side
 * (see MONETIZATION.md); the browser never sees secret keys.
 *
 * Positioning: Comply OS is a cybersecurity AUDIT tool. The free local
 * audit is the wedge; subscriptions pay for current rulepacks, release
 * gates, team history, evidence packs and external-surface monitoring
 * between audits. Website scan is one external check, not the product.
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
    name: 'Free Audit',
    tagline: 'Audit a codebase locally, right now',
    monthlyInr: 0,
    domains: 'Local projects, on demand',
    features: [
      '50 local rules: code, cloud, containers, mobile',
      'Secrets, injection, XSS, SSRF and outage-risk checks',
      'Offline SBOM / known-vulnerability check',
      'Release diff with pass / warn / block verdict',
      'External website check included',
      'Nothing uploaded · no signup',
    ],
    cta: 'Audit free',
  },
  {
    id: 'watch',
    name: 'Pro Audit',
    tagline: 'For developers and small teams shipping weekly',
    monthlyInr: 499,
    domains: 'Up to 3 projects + 3 domains watched',
    features: [
      'Everything in Free Audit',
      'Always-current rulepack as new CVEs and rules land',
      'Audit history, suppressions and risk acceptance',
      'GitHub Actions CI and branch-protection audit',
      'DPDP Rule 6 / CERT-In evidence export (PDF/MD/JSON)',
      'External-surface monitoring between audits',
      'Alerts at 30/14/7/3/1 days before certificate or domain expiry',
      'Before/after alert when SPF, DMARC or a security header changes',
      'Monthly summary email — even when nothing needs attention',
      'Scan history and before/after proof',
      'Dated PDF report for your board or client',
      'Email support',
    ],
    cta: 'Start Pro Audit',
    highlighted: true,
  },
  {
    id: 'growth',
    name: 'Team Audit',
    tagline: 'For product teams, agencies and multi-site organisations',
    monthlyInr: 1999,
    domains: 'Up to 10 projects + 10 domains watched',
    features: [
      'Everything in Pro Audit',
      'Team seats, shared audit history and policy thresholds',
      'Organisation external-surface rollup, worst site first',
      'RBI / SEBI mapping alongside DPDP and CERT-In',
      'Vendor and client evidence packs',
      'Priority support (1 business day)',
    ],
    cta: 'Start Team Audit',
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
