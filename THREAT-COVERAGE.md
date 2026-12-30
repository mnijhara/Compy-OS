# Threat coverage — how Comply OS maps real hacks to checks

No tool can guarantee a hack never happens. The goal is to close every
known door behind the world's major breaches, prove it, and keep watching.

| Real-world pattern (2025–2026) | What happened | Comply OS check |
|---|---|---|
| Leaked client certificate + mimicked payout API (Pay Fin, ₹9.04cr) | Cloud compromise, mTLS cert replay, machine-speed payouts | SEC-051 cert/key material, SEC-052 payout guards, SEC-060 mTLS-only trust, SEC-062 reconciliation |
| Bank/fintech wave (Axis 11th FI hit) | Repeated FI incidents, AI-agent speed | External scan + monitoring drift, SEC-058 rate limits, evidence pack |
| Stolen OAuth tokens (Salesloft Drift) | Trusted integration tokens reused | SEC-063 token storage, Vendor Mode, token scope review |
| npm worm (Shai-Hulud) | Phished maintainer, self-replicating package worm stealing CI tokens | SEC-064 pull_request_target, SEC-065 install scripts, SBOM/CVE, pinned deps |
| Help-desk social engineering (M&S/retail ransomware) | Phone call reset access | SEC-077 phishing-resistant MFA, help-desk callback process in self-check |
| Edge/VPN zero-days (Ivanti, Cisco ASA, SharePoint, Oracle EBS) | Unpatched internet-facing devices mass-exploited | EOL banner + exposed-path checks, KEV-driven patch priority, SEC-066 exposed admin ports |
| Forgotten vendor credential (Klue) | 2022 pilot credential never revoked | Vendor Mode, SEC-057 static keys, credential inventory/rotation |
| Admin credential + legitimate tool abuse (Intune wipe) | Compromised admin sent remote wipe | SEC-059 admin-route auth, SEC-077 MFA, least privilege, audit logging |
| Public OSINT / AI pentest tooling (Maigret, Shodan, Holehe, HexStrike, Shannon pattern) | Attackers map footprint with public tools | SEC-081..088 public-footprint rules, subdomain discovery, exposed-path checks |
| Hot-wallet signing compromise (crypto heists) | Online signing service drained funds | SEC-080 hot signing keys, SEC-052 approval guards |
| BOLA/IDOR (OWASP A01/API1) | Change an id, read others' records | SEC-068 ownership check, SEC-069 mass assignment |
| Fail-open errors (OWASP A10) | Error path allows access | SEC-070 fail-open catch |
| AI-agent prompt injection | Injected instructions drive tools | SEC-079 unrestricted AI tools |

## Defence layers in the product

1. **Prevent** — 88 local rules (code/cloud/containers/mobile/CI), SBOM/CVEs,
   release gate pass/warn/block, policy thresholds.
2. **Expose** — free quick scan (headers/TLS/email DNS/exposed paths/EOL),
   organisation scan worst-first.
3. **Detect** — monitoring drift/expiry alerts (email + Slack), audit
   history, structured logging checks.
4. **Prove** — DPDP Rule 6 / CERT-In / RBI / SEBI evidence, SHA-256 bundles,
   Vendor Mode without sharing IP.
5. **Recover** — backup/encryption checks, reconciliation drift-freeze,
   incident-ready exports.

## Roadmap to stay ahead

- CISA KEV + EPSS prioritisation in SBOM results
- Subdomain discovery and cookie/CSP deep review
- AST/dataflow accuracy, signed offline CVE bundles
- PR-comment CI gates (GitHub/GitLab), Jira/Linear/Slack sync
- Team workspaces, shareable report links, trend charts
