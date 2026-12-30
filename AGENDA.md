# Comply OS — Agenda

## Core mission

Make practical cybersecurity, outage defense, and compliance readiness
accessible to organisations that don't have a large in-house AppSec team —
without forcing them to upload source code or sensitive data to a third party.

> Trust starts with a 5-second public check, and depth stays on the
> customer's own machine.

## Business & funnel model

- **Free Quick Scan (entry hook):** single-site public check of headers, TLS
  and email DNS — instant grade (A–F), plain-English summary, copyable fixes.
  No signup, no storage.
- **Paid platform (SMB / Growth & Enterprise):** multi-site Organisation
  Scan, scheduled drift monitoring and expiry/header alerts, local code /
  SBOM / GitHub-CI audits (88 rules, rollout release gates), Vendor Mode,
  branded executive and regulatory evidence reports (DPDP Rule 6, CERT-In,
  RBI, SEBI), on-prem / air-gapped deployment with offline rulepack updates,
  SSO/RBAC and API/GRC integrations.

## Who it serves

1. Non-technical leaders (founders, trustees, CFOs, CISOs) who need a
   one-line verdict, not raw scanner dumps.
2. Indian SMBs, education groups and mid-size enterprises with multiple
   websites and vendor-built systems, needing DPDP Rule 6, CERT-In, RBI and
   SEBI alignment.
3. Engineering and DevSecOps teams needing pre-release checks that run
   locally or in CI with zero code upload.
4. Compliance partners and auditors needing versioned, machine-readable
   findings (stable rule codes, JSON/CSV, SHA-256 checksums).

## Four pillars

- **A. Instant external risk visibility** — headers, TLS, redirect, email
  DNS (SPF/DMARC/DKIM/CAA/MX), exposed paths, EOL banners, Organisation
  Scan; next: continuous monitoring, email/Slack/WhatsApp alerts, subdomain
  discovery, cookie/CSP deep review, historical drift.
- **B. Zero-upload internal & supply-chain security** — 88-rule local
  scanner, offline CycloneDX SBOM + CVE matching, git-history secret scan,
  Rollout Gate, GitHub Actions CI audit; next: AST/dataflow accuracy,
  signed offline CVE bundles, PR-comment CI gates.
- **C. Board-ready reporting & workflow** — plain-English priorities,
  versioned scoring, risk acceptance, MD/JSON/CSV/PDF exports, SHA-256
  evidence, DPDP/CERT-In/RBI/SEBI/NIST/SOC 2/DORA mappings, GitHub/Jira
  helpers; next: team workspaces, one-page executive briefings, Jira/Linear/
  Slack sync, GRC API/webhooks, Vendor Mode portals.
- **D. Trust, proof & enterprise readiness (India-first)** — open-source
  scanner, verifiable zero-upload (DevTools + strict CSP), SSRF-hardened
  backend, explicit authorisation consent, transparent retention, stated
  limits; next: third-party verification, design partners, CERT-In
  empanelled-auditor tie-ups, on-prem packaging (Docker + SSO + RBAC).

## Immediate priorities

1. UI clarity & conversion — effortless free quick scan, honest path to paid.
2. Persistence & accounts — team workspaces, trend charts, shareable links.
3. Rule quality & false-positive reduction — benchmark real-world accuracy.
4. Pricing & packaging — crisp INR (and global) tiers.
5. Go-to-market proof — case studies, partner integrations, certified-audit
   handoffs.

## Attack-pattern coverage (one-stop check)

Rulepack 2026.12.7 (88 rules) explicitly covers the patterns behind recent
Indian fintech/banking incidents: leaked mTLS client certificates and key
material in repos/images, cloud/container compromise (privileged pods,
metadata endpoint, static cloud keys), mimicked payout APIs (idempotency,
velocity caps, maker-checker, beneficiary allowlists), forged webhooks,
JWT bypass, unauthenticated admin routes, missing rate limits, exposed
actuator/debug endpoints, and missing escrow reconciliation/drift-freeze.
External checks cover headers/TLS/email DNS; monitoring covers drift and
expiry; evidence maps to DPDP Rule 6, CERT-In, RBI and SEBI.

No tool can guarantee a hack never happens. Comply OS closes the known
doors, proves it with dated evidence, and keeps watching — and it does not
store customer source code or target HTML on Comply OS servers.
