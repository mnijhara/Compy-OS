# Scoring methodology

Comply OS grades are **versioned**. Every report names the scoring version
that produced it (website scoring `web-2026.12.3`, rulepack `2026.12.4` at
the time of writing), so a grade can be reproduced and compared over time.
When weights change, the version changes — old reports are never silently
re-scored.

## Principles

1. **Evidence before verdict.** Every finding shows what was observed
   (header, certificate or DNS record), why it matters, and the exact fix.
2. **Not applicable is not a fail.** A domain that sends no email is judged
   on its no-mail posture (null MX, `v=spf1 -all`, DMARC reject), not failed
   for missing DKIM.
3. **Not found is not absent.** DKIM selectors cannot be enumerated from
   DNS. Comply OS reports "no DKIM found for the selectors we tested" and
   lists them; a custom selector is never treated as proof DKIM is off.
4. **Scope is stated.** Each report lists what the scan could not check
   (logins, authenticated flows, application logic, APIs, databases,
   source code, custom DKIM selectors).
5. **Plain language first, technical term second.** "Email spoofing
   protection" for founders, "SPF · DMARC · DKIM" for the engineer who
   has to fix it.

## Website scan

Two sub-scores are reported separately so a strong website is not hidden
behind weak email setup, or vice versa:

- **Browser & connection safety** (Headers & TLS): security headers, TLS
  protocol/chain/expiry, HTTP→HTTPS redirect, publicly exposed paths,
  outdated server banners.
- **Email spoofing protection** (Email DNS): SPF, DMARC (policy and
  `pct=`), DKIM selectors, CAA and MX.

Severity deductions and grade bands are defined in
`src/engine/liveAudit.ts`; the rulepack for local code checks lives in
`src/engine/rules.ts`. Both are open source so any grade can be audited
line by line.
