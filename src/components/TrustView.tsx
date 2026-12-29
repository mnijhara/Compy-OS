import React, { useState } from 'react';
import {
  CheckCircle2,
  ExternalLink,
  KeyRound,
  Lock,
  Scale,
  Server,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { BUILTIN_RULES, RULE_PACK_VERSION } from '../engine/rules';
import { submitDetailedAuditSubscription } from '../engine/liveAudit';

const FRAMEWORK_ROWS = [
  { family: 'SEC-* / LANG-*', desc: 'Hardcoded secrets, injection, Java/.NET/PHP/Python RCE, weak crypto', dpdp: 'Rule 6(1)(a–c)', certIn: 'Secure coding & hygiene', rbi: 'App security & secrets', sebi: 'PR.DS / Secure SDLC' },
  { family: 'HDR-* / WEB-*', desc: 'HTTPS, TLS 1.2/1.3, HSTS, CSP, cookie flags, exposed paths, EOL server', dpdp: 'Rule 6(1)(a–e)', certIn: 'Web & TLS hardening', rbi: 'Perimeter & session sec', sebi: 'PR.DS-02 / PR.PS' },
  { family: 'DNS-*', desc: 'SPF, DMARC, common DKIM selectors, CAA cert authority restriction', dpdp: 'Rule 6(1)(d)', certIn: 'Anti-phishing hygiene', rbi: 'Email authentication', sebi: 'DE.CM / Email controls' },
  { family: 'CLD-* / INF-*', desc: 'Public buckets, wildcard IAM, unencrypted disks, Docker root, 0.0.0.0/0', dpdp: 'Rule 6(1)(a–c)', certIn: 'Cloud & infra hardening', rbi: 'Network segmentation', sebi: 'PR.AC / PR.DS' },
  { family: 'DEP-* / GHA-* / GH-*', desc: 'SBOM, vulnerable libs, CI/CD permissions, branch protection', dpdp: 'Rule 6(1)(c/f)', certIn: 'Supply chain & patching', rbi: 'Third-party & SDLC gov', sebi: 'GV.SC / SBOM' },
  { family: 'MOB-*', desc: 'Android debuggable/backup/cleartext & iOS ATS bypasses', dpdp: 'Rule 6(1)(a–c)', certIn: 'Mobile app security', rbi: 'Mobile channel security', sebi: 'PR.DS-02 (Mobile)' },
  { family: 'LOG-*', desc: 'Auth/API access & security event logging presence', dpdp: 'Rule 6(1)(e)', certIn: '180-day ICT log retention', rbi: 'SIEM & audit trails', sebi: 'DE.AE / Monitoring' },
  { family: 'REL-*', desc: 'Timeouts, blocking migrations, unbounded loops, outage defenses', dpdp: 'Rule 6(1)(g)', certIn: 'Service continuity', rbi: 'Availability & resilience', sebi: 'PR.IR / Continuity' },
];

export function TrustView() {
  const [contactEmail, setContactEmail] = useState('');
  const [contactNote, setContactNote] = useState('');
  const [sending, setSending] = useState(false);
  const [sentMsg, setSentMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleContactSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSending(true);
    setErrorMsg(null);
    setSentMsg(null);
    const res = await submitDetailedAuditSubscription({
      email: contactEmail,
      targetUrl: `https://complyos.online/#trust-inquiry`,
      plan: 'one_time',
      note: contactNote,
    });
    setSending(false);
    if (res.ok) {
      setSentMsg(`Inquiry logged (ref: ${res.id}). We will reach out regarding ${contactNote || 'Comply OS Enterprise / Pilot'}.`);
      setContactEmail('');
      setContactNote('');
    } else if (res.unavailable) {
      setSentMsg('Server inquiry storage is unavailable on this host — reach out via GitHub Issues at github.com/mnijhara/Compy-OS.');
    } else {
      setErrorMsg(res.error);
    }
  }

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-2">
        <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#EFF6FF] border border-[#BFDBFE] text-[11px] font-semibold text-[#1D4ED8]">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          Trust, Proof &amp; India Readiness · Rulepack {RULE_PACK_VERSION} ({BUILTIN_RULES.length} rules)
        </div>
        <h1 className="text-xl sm:text-2xl font-bold text-slate-900">
          Who is behind Comply OS, how zero-upload is verified, and Indian enterprise readiness
        </h1>
        <p className="text-xs sm:text-sm text-slate-600 max-w-3xl leading-relaxed">
          Security buyers should be able to verify every claim directly. Below is our transparent architecture proof, free-scan data terms, Indian compliance mapping (DPDP Rules Rule 6, CERT-In, RBI, SEBI), indicative INR pilot pricing, and self-hosted enterprise options.
        </p>
      </section>

      {/* 1. Who is behind it + 2. Zero-Upload Proof */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Users className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            Who Is Behind Comply OS
          </div>
          <p className="text-xs text-slate-700 leading-relaxed">
            Built and maintained by <strong>Mitesh Nijhara</strong> (India). The scanner codebase, rule definitions, and passive PHP collector are inspectable publicly on GitHub so security teams can audit every line before running it.
          </p>
          <div className="flex flex-wrap gap-2 text-xs">
            <a
              href="https://github.com/mnijhara/Compy-OS"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] hover:bg-[#DBEAFE] rounded-md"
            >
              github.com/mnijhara/Compy-OS
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
            <a
              href="https://github.com/mnijhara/Compy-OS/issues"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
            >
              Report False Alarm / Contact
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
          <p className="text-[11px] text-slate-500">
            Legal entity details, registered office address, and named design partners are published only upon formal onboarding and written partner approval.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Lock className="h-4 w-4 text-[#0F766E]" aria-hidden="true" />
            Verify &ldquo;Zero Upload&rdquo; Yourself (3 Steps)
          </div>
          <ol className="space-y-1.5 text-xs text-slate-700 list-decimal list-inside leading-relaxed">
            <li>
              Open browser DevTools → <strong>Network</strong> tab while scanning a local folder. You will see <strong>0 outbound requests</strong>.
            </li>
            <li>
              Inspect our HTTP Content-Security-Policy (<code className="font-mono text-[11px]">connect-src &apos;self&apos;</code>) — the browser itself blocks third-party uploads.
            </li>
            <li>
              Audit the open scanner source and run our zero-dependency CLI scripts (<code className="font-mono text-[11px]">comply-os-scan.mjs</code>, <code className="font-mono text-[11px]">comply-os-git-history.mjs</code>) inside an air-gapped container.
            </li>
          </ol>
          <p className="text-[11px] text-slate-500">
            <strong>Security of Comply OS itself:</strong> SSRF-hardened PHP collector (<code className="font-mono">CURLOPT_RESOLVE</code> IP pinning, RFC1918/link-local/CGNAT blocklist), automatic secret redaction in exports, <code className="font-mono">.htaccess</code> blocking dot/data files, and SHA-256 checksums on exported bundles.
          </p>
        </div>
      </section>

      {/* 3. Free Website Scan Terms & Accuracy */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 text-sm font-semibold text-slate-900">
            Free Website Scan Terms &amp; Data Retention
          </div>
          <table className="w-full text-xs text-left border-collapse">
            <thead className="bg-slate-50/50 text-slate-500 border-b border-slate-100">
              <tr>
                <th className="py-2 px-4 font-semibold">Data Item</th>
                <th className="py-2 px-4 font-semibold">Stored on Server?</th>
                <th className="py-2 px-4 font-semibold">Retention</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              <tr>
                <td className="py-2 px-4">Target HTML / headers / TLS / DNS</td>
                <td className="py-2 px-4 font-medium text-[#047857]">No (0 bytes stored)</td>
                <td className="py-2 px-4">Discarded after reply</td>
              </tr>
              <tr>
                <td className="py-2 px-4">Source code &amp; GitHub tokens</td>
                <td className="py-2 px-4 font-medium text-[#047857]">Never sent to server</td>
                <td className="py-2 px-4">Browser memory only</td>
              </tr>
              <tr>
                <td className="py-2 px-4">Rate-limit counter (SHA-256 IP hash)</td>
                <td className="py-2 px-4">Temp file only</td>
                <td className="py-2 px-4">5 minutes</td>
              </tr>
              <tr>
                <td className="py-2 px-4">Optional Detailed Audit email</td>
                <td className="py-2 px-4">Only if you subscribe</td>
                <td className="py-2 px-4">Until deletion request</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Scale className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            Accuracy, Limits &amp; Path to Certified Testing
          </div>
          <p className="text-xs text-slate-700 leading-relaxed">
            <strong>Plain limits:</strong> Comply OS reads code, dependency manifests, headers, TLS, and public DNS. It does <em>not</em> perform active exploitation, authenticated penetration testing, or runtime fuzzing.
          </p>
          <p className="text-xs text-slate-700 leading-relaxed">
            <strong>False alarms:</strong> Our rulepack is regression-tested against synthetic benign &amp; vulnerable fixtures on every push (including non-session cookie guards and SPA canary checks). Real-world false positives can be suppressed with owner/reason/expiry or reported on GitHub Issues.
          </p>
          <div className="p-3 rounded-lg bg-[#F0FDFA] border border-[#99F6E4] text-xs text-slate-700 space-y-1">
            <p className="font-semibold text-[#0F766E]">Need a formal CERT-In empanelled audit?</p>
            <p>
              Use Comply OS to close gaps first and export your DPDP Rule 6 / evidence dossier, then engage a formally empanelled auditor from the official directory:{' '}
              <a
                href="https://www.cert-in.org.in/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-semibold text-[#1D4ED8] hover:underline"
              >
                cert-in.org.in →
              </a>
            </p>
          </div>
        </div>
      </section>

      {/* 4. Indian Compliance Framework Coverage Matrix */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm font-semibold text-slate-900">
            Compliance Mapping Matrix (India + Global)
          </span>
          <span className="text-[11px] font-mono text-slate-500">
            Also mapped to NIST CSF/SSDF · SOC 2 · EU DORA in JSON exports
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead className="bg-slate-50/60 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="py-2.5 px-4 font-semibold whitespace-nowrap">Rule Family</th>
                <th className="py-2.5 px-4 font-semibold">Checks Covered</th>
                <th className="py-2.5 px-4 font-semibold whitespace-nowrap">DPDP Rules</th>
                <th className="py-2.5 px-4 font-semibold whitespace-nowrap">CERT-In (2022)</th>
                <th className="py-2.5 px-4 font-semibold whitespace-nowrap">RBI CSF</th>
                <th className="py-2.5 px-4 font-semibold whitespace-nowrap">SEBI CSCRF</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {FRAMEWORK_ROWS.map((row) => (
                <tr key={row.family} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-4 font-mono text-[11px] font-semibold text-[#1D4ED8] whitespace-nowrap">{row.family}</td>
                  <td className="py-2.5 px-4">{row.desc}</td>
                  <td className="py-2.5 px-4 whitespace-nowrap">{row.dpdp}</td>
                  <td className="py-2.5 px-4 whitespace-nowrap">{row.certIn}</td>
                  <td className="py-2.5 px-4 whitespace-nowrap">{row.rbi}</td>
                  <td className="py-2.5 px-4 whitespace-nowrap">{row.sebi}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 5. Indicative INR Pilot Pricing & Support Targets */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-900">
            Subscription Pricing (₹ INR) &amp; Target Support SLAs
          </h2>
          <span className="text-[11px] text-slate-500">
            See the Pricing page to subscribe. Prices exclude GST; annual plans get two months free.
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Quick Scan</div>
            <div className="text-2xl font-bold text-slate-900">Free <span className="text-xs font-normal text-slate-500">/ single-site check</span></div>
            <ul className="space-y-1.5 text-xs text-slate-700">
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" />Quick public website header &amp; TLS check</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" />Email DNS snapshot (SPF, DMARC, CAA)</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" />Top priority fixes to get started</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#047857] shrink-0 mt-0.5" />No signup required</li>
            </ul>
          </div>

          <div className="bg-[#EEF4FF]/60 border-2 border-[#BFDBFE] rounded-xl p-5 space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wide text-[#1D4ED8]">Watch &amp; Growth</div>
            <div className="text-2xl font-bold text-slate-900">₹999 <span className="text-xs font-normal text-slate-600">/ mo Watch · ₹2,999 Growth</span></div>
            <ul className="space-y-1.5 text-xs text-slate-700">
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#1D4ED8] shrink-0 mt-0.5" />Org Scan (up to 10 sites) &amp; scheduled monitoring</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#1D4ED8] shrink-0 mt-0.5" />Local code, SBOM &amp; GitHub / CI audits</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#1D4ED8] shrink-0 mt-0.5" />Shared team history, Vendor Mode &amp; DPDP reports</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#1D4ED8] shrink-0 mt-0.5" />Target SLA: 1 business day (email)</li>
            </ul>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Enterprise / Air-Gapped</div>
            <div className="text-2xl font-bold text-slate-900">Custom <span className="text-xs font-normal text-slate-500">(annual INR)</span></div>
            <ul className="space-y-1.5 text-xs text-slate-700">
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" />On-prem Docker deploy + offline rulepack</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" />SAML 2.0 / OIDC SSO &amp; RBAC roles</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" />API/Webhook export for GRC tools</li>
              <li className="flex items-start gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" />Target SLA: 4-hour critical response</li>
            </ul>
          </div>
        </div>
      </section>

      {/* 6. Self-Hosted / SSO & Contact */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Server className="h-4 w-4 text-[#0F766E]" aria-hidden="true" />
            On-Premises, Offline Updates &amp; SSO / RBAC
          </div>
          <p className="text-xs text-slate-700 leading-relaxed">
            Comply OS compiles to static assets (<code className="font-mono">dist/</code>) + two standalone PHP scripts, so banks and regulated teams can host it entirely inside their own VPC with zero internet egress. Use <strong>Local CLI &amp; Privacy → Export Rulepack (SHA-256)</strong> for offline rule updates.
          </p>
          <div className="flex items-start gap-2 text-xs text-slate-600 pt-1">
            <KeyRound className="h-4 w-4 text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              <strong>SSO &amp; RBAC blueprint:</strong> Place behind your reverse proxy OIDC/SAML 2.0 gateway (Keycloak / Azure AD / Okta) mapping roles: <em>Viewer</em> (read reports), <em>Developer</em> (remediate), <em>Security Lead</em> (policy &amp; risk acceptance), <em>Auditor</em> (evidence export).
            </span>
          </div>
        </div>

        <form onSubmit={(e) => void handleContactSubmit(e)} className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="text-sm font-semibold text-slate-900">
            Become a Design Partner / Request Pilot Quote
          </div>
          <div className="space-y-2">
            <input
              type="email"
              required
              value={contactEmail}
              onChange={(e) => setContactEmail(e.target.value)}
              placeholder="you@company.in"
              className="w-full px-3 py-2 text-xs sm:text-sm text-slate-900 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
            <input
              type="text"
              value={contactNote}
              onChange={(e) => setContactNote(e.target.value)}
              placeholder="e.g. Education group (6 sites), DPDP Rule 6 mapping, on-prem pilot"
              className="w-full px-3 py-2 text-xs text-slate-900 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>
          <button
            type="submit"
            disabled={sending}
            className="px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg disabled:opacity-50"
          >
            {sending ? 'Sending...' : 'Request Contact'}
          </button>
          {sentMsg && <p role="status" className="text-xs text-[#047857]">{sentMsg}</p>}
          {errorMsg && <p role="alert" className="text-xs text-[#DC2626]">{errorMsg}</p>}
        </form>
      </section>
    </div>
  );
}
