/**
 * Comply OS subscription plans — single source of truth for pricing UI.
 *
 * Prices are in INR, exclusive of GST. Annual = 10 x monthly
 * (two months free). Razorpay plan IDs are configured server-side
 * (see MONETIZATION.md); the browser never sees secret keys.
 *
 * Agenda (see AGENDA.md): trust starts with a 5-second public check,
 * depth stays on the customer's machine. Free Quick Scan is the entry
 * hook; paid tiers add organisation scan, monitoring, local code/SBOM/CI
 * audits, Vendor Mode and regulatory evidence. Comply OS is a
 * cybersecurity audit platform, not only a website scanner.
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
    name: 'Free Quick Scan',
    tagline: 'Trust starts with a 5-second public check',
    monthlyInr: 0,
    domains: '1 website + organisation scan up to 3 sites',
    features: [
      'Instant grade A–F with plain-English summary',
      'Headers, TLS, redirect and email DNS (SPF/DMARC/DKIM)',
      'Copyable fixes, certificate expiry date',
      'Organisation scan for up to 3 sites, worst first',
      'Try the local code audit in your browser',
      'No signup · free scan stays in your browser',
    ],
    cta: 'Scan free',
  },
  {
    id: 'watch',
    name: 'Growth',
    tagline: 'For SMBs, schools, clinics and small teams',
    monthlyInr: 499,
    domains: '3 sites monitored + local audits',
    features: [
      'Everything in Free Quick Scan',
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
    cta: 'Start Growth',
    highlighted: true,
  },
  {
    id: 'growth',
    name: 'Business',
    tagline: 'For groups, agencies and multi-site organisations',
    monthlyInr: 1999,
    domains: '10 sites + team audits',
    features: [
      'Everything in Growth',
      'Team seats, shared audit history and policy thresholds',
      'Organisation scan and rollup for up to 10 sites, worst first',
      'RBI / SEBI mapping alongside DPDP and CERT-In',
      'Vendor Mode: vendors prove security without sharing IP',
      'Branded executive & regulatory evidence reports',
      'Priority support (1 business day)',
    ],
    cta: 'Start Business',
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
