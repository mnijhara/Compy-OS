# Comply OS — Monetization playbook

## The model in one line

Comply OS is a **cybersecurity audit tool**, not a website scanner. The
free local audit is the wedge. **People pay to stay audit-ready** — current
rulepacks, release gates, team history, evidence packs, and external-surface
monitoring between audits. Website/organisation checks are the external
surface of the audit, not the product.

## Plans (INR, + GST, annual = 2 months free)

| Plan | Price | Who | Why they pay |
| --- | --- | --- | --- |
| Free Audit | Free | Anyone | 50-rule local audit, no signup, nothing uploaded. Acquisition, not revenue. |
| Pro Audit | ₹499/mo · ₹4,990/yr | Developer / small team (≤3 projects) | Current rulepack, audit history, CI audit, DPDP/CERT-In evidence, external monitoring between audits. |
| Team Audit | ₹1,999/mo · ₹19,990/yr | Product teams, agencies, multi-site orgs (≤10 projects) | Team seats, shared history/policy, organisation rollup, RBI/SEBI mapping, vendor evidence packs. |
| Enterprise | Custom annual | Banks, regulated, air-gapped | Self-hosted, offline rulepack, SSO/RBAC, API/webhooks, SLA. |

Pricing rationale (checked against live Indian competitors, Dec 2026):
domain/SSL watch tools charge ₹99–₹499/site/mo, agency tiers ₹1,999/mo for
25 domains, enterprise domain-security suites start ₹2,999/mo. Comply OS
Pro Audit at ₹499 undercuts enterprise suites while the audit depth
(code/cloud/SBOM/CI/release gate) stays above commodity expiry pingers;
Team Audit at ₹1,999 matches agency pricing with DPDP evidence on top. Raise prices
after the first 20 paying customers and real alert stories. Prices live in
one place: `src/data/plans.ts`.

Also sell, later: one-time deep audit (₹4,999–₹14,999 by site count),
agency white-label reports, and DPDP readiness evidence packs. Do not build
these until Watch has paying users asking for them.

## How checkout works

1. User picks a plan on the Pricing page, enters work email + domain.
2. Browser calls `POST /api/checkout.php`, which creates a Razorpay
   customer + subscription server-side and returns the subscription id.
3. Razorpay Checkout opens (UPI, cards, netbanking). We never see card data.
4. **Entitlement is granted only by `POST /api/razorpay-webhook.php`** after
   HMAC signature verification. Events are appended to a non-web-accessible
   ledger (`.comply_os_subscriptions.jsonl` above the document root).
5. Until keys are configured, checkout returns `{ configured: false }` and
   the UI captures early-access leads through the existing subscribe
   endpoint — honest waitlist, no fake payment.

## Go-live checklist (owner)

1. Create a Razorpay account (business PAN, bank account, GST if registered).
   Enable Subscriptions and UPI Autopay.
2. In Razorpay Dashboard → Subscriptions → Plans, create 4 plans:
   Pro Audit monthly ₹499, Pro Audit annual ₹4,990, Team Audit monthly
   ₹1,999, Team Audit annual ₹19,990 (internal plan ids remain watch/growth). Note each `plan_...` id.
3. Dashboard → Settings → API Keys: generate live keys.
4. Dashboard → Webhooks: add `https://complyos.online/api/razorpay-webhook.php`
   with events `subscription.activated`, `subscription.charged`,
   `subscription.cancelled`, `subscription.halted`,
   `subscription.completed`, `subscription.authenticated`,
   `subscription.pending`, `subscription.paused`, `subscription.resumed`,
   `payment.failed`. Note the webhook secret.
5. On the server, create `.comply_os_config.php` **above the document root**
   (never in the repo) returning the keys, webhook secret and plan ids —
   format is documented in `public/api/billing-config.php`.
6. Test with Razorpay test keys first: subscribe, confirm the webhook ledger
   records `active`, cancel, confirm `cancelled` is recorded.
7. Publish Terms, Refund/Cancellation and Privacy pages (Razorpay requires
   them): cancel anytime, access to period end, GST invoice by email.
8. Switch to live keys. Announce founding pricing to the early-access list.

## Built in v1.18.0

- **Monitoring worker** (`public/api/monitor-worker.php`) — run hourly from
  cron: `php public/api/monitor-worker.php --docroot=/path/to/public_html`
  (cadence enforced internally: Watch weekly, Growth daily). Cert/domain
  alerts at 30/14/7/3/1 days, before/after DNS and header change alerts,
  monthly summary. Test first with `--dry-run --force`. Run `php -l` on the
  server before the first cron run, and set up SPF/DKIM for
  `alerts@complyos.online` so alert mail is not spam-foldered.
- **Magic-link account page** — email sign-in, subscription list, cancel at
  period end. No passwords.
- **Terms, Refund/Cancellation and Privacy pages** — linked in the footer.

## What still needs building (in order)

1. **GST invoices** — Razorpay invoices or a simple PDF per charge.
2. **Shareable report links** with expiry/redaction — the viral loop.
3. **Agency mode** — white-label PDF and client rollup (Growth upsell).

## Getting the first 20 paying customers

- **Agencies & web developers**: free org scan of their client list; they
  resell Watch as care-plan protection. One agency = 10+ domains.
- **Schools, trusts, clinics, CA/law firms**: trustee-friendly one-page
  report; DPDP Rule 6 angle; sell through their IT vendor.
- **DPDP/compliance consultants**: evidence pack as their deliverable.
- **Content**: scan well-known sectors publicly (aggregate, no naming-and-
  shaming), publish "X% of Indian school websites can be email-spoofed".
- **Every free scan** ends with the specific risk + date ("certificate
  expires in 23 days") and the Watch CTA. That is the funnel.

## Metrics that matter

Free scans/week → email captures → Watch trials → paid conversion → alert
open rate → churn after first renewal. If free scans do not convert to email
captures above ~10%, fix the result page before adding features.
