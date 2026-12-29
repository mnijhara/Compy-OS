# Comply OS — Monetization playbook

## The model in one line

The free scan is the wedge. **People pay for the second scan** — change
alerts, history, and dated proof they can show a board, auditor or client.

## Plans (INR, + GST, annual = 2 months free)

| Plan | Price | Who | Why they pay |
| --- | --- | --- | --- |
| Quick Scan | Free | Anyone | Grade + exact fixes, no signup. This is acquisition, not revenue. |
| Watch | ₹999/mo · ₹9,990/yr | Founder, school/trust, clinic, small firm (≤3 domains) | Weekly re-scans; alerts before certificate expiry, DMARC/SPF change, header regression or grade drop; dated PDF. |
| Growth | ₹2,999/mo · ₹29,990/yr | Groups, agencies, multi-site orgs (≤10 domains) | Organisation scan, daily re-scans, DPDP/CERT-In evidence pack, team seats. |
| Enterprise | Custom annual | Banks, regulated, air-gapped | Self-hosted, offline rulepack, SSO/RBAC, API/webhooks, SLA. |

Pricing rationale: ₹999 is below the "needs approval" threshold for an SMB
owner and above the "is this real?" threshold. The old indicative ₹4,999/mo
pilot price asked for trust the brand has not earned yet; raise prices after
the first 20 paying customers and real alert stories. Prices live in one
place: `src/data/plans.ts`.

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
   Watch monthly ₹999, Watch annual ₹9,990, Growth monthly ₹2,999,
   Growth annual ₹29,990. Note each `plan_...` id.
3. Dashboard → Settings → API Keys: generate live keys.
4. Dashboard → Webhooks: add `https://complyos.online/api/razorpay-webhook.php`
   with events `subscription.activated`, `subscription.charged`,
   `subscription.cancelled`, `subscription.halted`,
   `subscription.completed`, `payment.failed`. Note the webhook secret.
5. On the server, create `.comply_os_config.php` **above the document root**
   (never in the repo) returning the keys, webhook secret and plan ids —
   format is documented in `public/api/billing-config.php`.
6. Test with Razorpay test keys first: subscribe, confirm the webhook ledger
   records `active`, cancel, confirm `cancelled` is recorded.
7. Publish Terms, Refund/Cancellation and Privacy pages (Razorpay requires
   them): cancel anytime, access to period end, GST invoice by email.
8. Switch to live keys. Announce founding pricing to the early-access list.

## What still needs building (in order)

1. **Monitoring worker** — cron job that re-scans active subscribers' domains
   (weekly Watch, daily Growth) and emails alerts on cert < 14 days, DMARC/SPF
   change, header regression or grade drop. Without this, do not charge.
2. **Account page** — magic-link login by email, list domains, invoices,
   cancel/pause. No passwords.
3. **GST invoices** — Razorpay invoices or a simple PDF per charge.
4. **Shareable report links** with expiry/redaction — the viral loop.
5. **Agency mode** — white-label PDF and client rollup (Growth upsell).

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
