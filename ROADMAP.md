# Comply OS — Product Roadmap (sprint plan)

Mission: practical cybersecurity, outage defense and compliance readiness
without uploading source code. Trust starts with a 5-second public check;
depth stays on the customer's machine. See AGENDA.md, THREAT-COVERAGE.md.

## Definition of done (every sprint item)

- Works end-to-end in the product, not just documented
- Build passes, tests pass, new logic has a test
- Honest states: no fake success, limits stated in plain language
- Pushed via GitHub connector with version bump; roadmap updated

## Sprint 1 — Close the known doors (done v1.23.0)

- [x] Attack-pattern rulepack 2026.12.5 (62 rules) — v1.21.0
- [x] World-threat rulepack 2026.12.6 (80 rules) + THREAT-COVERAGE.md — v1.22.0
- [x] CISA KEV prioritisation: flag actively-exploited CVEs first in SBOM
- [x] Subdomain discovery (certificate transparency) in external scan
- [x] Cookie + CSP deep review (flags, unsafe-inline/eval, wildcard sources)
- [x] Shareable report links: encoded, expiring, redacted, no server storage

## Sprint 2 — Team & workflow

- [ ] Team workspaces: shared org scans, trend charts, saved history server-side
- [ ] PR-comment CI gates (GitHub/GitLab) with exit codes
- [ ] Jira/Linear ticket sync, Slack alert routing per domain
- [ ] Executive one-page PDF briefing (board-ready)
- [ ] GST invoices per charge

## Sprint 3 — Accuracy & depth

- [ ] AST/dataflow checks for top false-positive rules (BOLA, SSRF, injection)
- [ ] Signed offline CVE/rulepack bundles with SHA-256 proof
- [ ] Benchmark suite: real-world repos + websites, precision/recall published
- [ ] EPSS scoring alongside KEV

## Sprint 4 — Enterprise & proof

- [ ] On-prem Docker packaging, SAML/OIDC SSO, RBAC
- [ ] API/webhook export for GRC platforms
- [ ] Vendor Mode submission portal
- [ ] Design partners + case studies, CERT-In empanelled-auditor handoffs
- [ ] Independent verification of zero-upload claim

## Blocked on owner (not code)

- Razorpay account, plans, webhook, server config (MONETIZATION.md checklist)
- Hourly monitor cron + SPF/DKIM for alert/sign-in mail
- Repo rename Compy-OS → Comply-OS (GitHub redirects old URL)
