# Comply OS

**Zero-upload cybersecurity audit for code, cloud, releases and external surface.**

Comply OS is a cybersecurity audit tool. Its core is a local audit of
codebases, cloud/container configuration, dependencies and releases that
runs entirely in the browser; website/organisation checks cover the
external surface of the same audit. Live app: https://complyos.online/

## What it does

- **Local code & release checks (50 rules)** — multi-language code,
  Docker/Terraform/cloud, mobile, offline SBOM/CVEs, release diffs
  (rollout gate), GitHub Actions CI audits, and DPDP Rule 6 / CERT-In /
  RBI / SEBI mapping.
- **Website scan** — read-only check of HTTP security headers, TLS
  protocol/chain/expiry, `http://` → `https://` redirect, and email DNS
  (SPF, DMARC including `pct=`, DKIM selectors, CAA, MX), plus publicly
  exposed paths and outdated server banners. Copyable fixes, with
  Markdown / JSON / PDF exports.
- **Organisation scan** — up to 10 sites in one worst-first table with a
  plain-English group summary, versioned scoring (`web-2026.12.3`) and
  split sub-scores for browser & connection safety (Headers & TLS) and
  email spoofing protection (Email DNS).

## What leaves your device?

Two different promises, kept separate:

| Tool | What leaves the device |
| --- | --- |
| Website & organisation scans | Only the domain you enter. We fetch what is already public: headers, TLS certificate and email DNS. No login, no code. Results stay in your browser unless you ask us to watch the domain. |
| Code & release checks | Nothing. Files are read and checked entirely in your browser tab. Load the page, disconnect Wi-Fi, and the checks still run. |

You can verify the second claim yourself: open DevTools → Network, then run a
code check and watch for uploads. There are none. The page also ships a
Content-Security-Policy with `connect-src 'self'`.

## Scoring

Grades are versioned and explained on every report, including what the scan
could not check. See [METHODOLOGY.md](METHODOLOGY.md) for weights, caps and
the "not applicable is not a fail" rules (for example, DKIM is reported as
"no DKIM found for the selectors we tested", never as proof DKIM is absent).

## Run it locally

```bash
npm install
npm run dev     # http://localhost:3000
npm test
npm run build
```

## Security

Found a vulnerability in Comply OS itself? See [SECURITY.md](SECURITY.md).
Please do not open a public issue for security reports.

Only scan websites and codebases you own or are authorised to check.

## License

[MIT](LICENSE)
