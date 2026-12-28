import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FolderOpen,
  GitBranch,
  GitCompare,
  Globe,
  Lock,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { runLocalAudit } from '../engine/analyzer';
import { validateAuditUrl } from '../engine/liveAudit';
import { BUILTIN_RULES } from '../engine/rules';
import { SAMPLE_WORKSPACES } from '../data/samples';
import type { AuditReport, LocalFile } from '../engine/types';
import { triggerLocalDownload } from '../utils/localFileReader';
import { CategoryText, SeverityText } from './SeverityLabel';
import { BrandLogo } from './BrandLogo';
import HERO_IMG from '../assets/images/hero_local_fortress_1797312104897.jpg';
import ROLLOUT_IMG from '../assets/images/card_rollout_gate_1797312104778.jpg';
import VAULT_IMG from '../assets/images/card_local_vault_1797312105212.jpg';

interface LandingPageProps {
  onLaunchConsole: (
    initialTab?: 'workspace' | 'rollout' | 'external' | 'selfcheck' | 'policy' | 'history' | 'privacy' | 'trust'
  ) => void;
  onScanFolder: () => void;
  onAuditWebsite: (url: string) => void;
  onLoadSampleAndOpen: (payload: {
    projectName: string;
    sourceType: AuditReport['sourceType'];
    files: LocalFile[];
  }) => void;
}

const RISKY_SNIPPET = `import https from 'node:https';
const agent = new https.Agent({ rejectUnauthorized: false });

export async function syncEnterpriseBilling(orgId: string) {
  const res = await fetch('https://billing-api.us-east-1.amazonaws.com/v2/sync');
  return res.json();
}`;

const SAFE_SNIPPET = `const billingUrl = process.env.BILLING_GLOBAL_ENDPOINT ?? 'https://billing.internal/v2/sync';

export async function syncEnterpriseBilling(orgId: string) {
  const res = await fetch(billingUrl, {
    headers: { 'X-Org-Id': orgId },
    signal: AbortSignal.timeout(4000),
  });
  if (!res.ok) throw new Error(\`Upstream status \${res.status}\`);
  return res.json();
}`;

export function LandingPage({
  onLaunchConsole,
  onScanFolder,
  onAuditWebsite,
  onLoadSampleAndOpen,
}: LandingPageProps) {
  const [previewSampleIdx, setPreviewSampleIdx] = useState(0);
  const [sandboxPath, setSandboxPath] = useState('src/api/enterpriseSync.ts');
  const [sandboxCode, setSandboxCode] = useState(RISKY_SNIPPET);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [rolloutImgFailed, setRolloutImgFailed] = useState(false);
  const [vaultImgFailed, setVaultImgFailed] = useState(false);
  const [quickUrl, setQuickUrl] = useState('');
  const [quickUrlError, setQuickUrlError] = useState<string | null>(null);
  const [heroAuthorized, setHeroAuthorized] = useState(false);

  function handleQuickWebsiteAudit(e: React.FormEvent) {
    e.preventDefault();
    if (!heroAuthorized) {
      setQuickUrlError('Tick the authorization box below to confirm you own or are permitted to inspect this site.');
      return;
    }
    const check = validateAuditUrl(quickUrl);
    if (!check.valid) {
      setQuickUrlError(check.error);
      return;
    }
    setQuickUrlError(null);
    onAuditWebsite(check.url);
  }

  // Stealth Design Partner / Private CISO Briefing intake state
  const [briefingEmail, setBriefingEmail] = useState('');
  const [briefingOrgSize, setBriefingOrgSize] = useState('2,500–10,000 employees');
  const [briefingFocus, setBriefingFocus] = useState('Feature Rollout Disruption Gates');
  const [briefingError, setBriefingError] = useState<string | null>(null);
  const [briefingSubmitted, setBriefingSubmitted] = useState(false);
  const [briefingCopied, setBriefingCopied] = useState(false);

  const previewSample = SAMPLE_WORKSPACES[previewSampleIdx];

  const liveSampleReport = useMemo(
    () =>
      runLocalAudit(previewSample.files, {
        projectName: previewSample.name,
        sourceType: 'sample',
      }),
    [previewSample]
  );

  const sandboxReport = useMemo(() => {
    if (!sandboxCode.trim()) return null;
    return runLocalAudit(
      [{ path: sandboxPath.trim() || 'snippet.ts', content: sandboxCode }],
      {
        projectName: 'Live Browser Sandbox',
        sourceType: 'paste',
      }
    );
  }, [sandboxCode, sandboxPath]);

  const briefingSummaryMarkdown = useMemo(() => {
    return [
      '# Comply OS Private CISO Briefing Brief',
      '',
      `- **Contact:** ${briefingEmail.trim()}`,
      `- **Organization Scale:** ${briefingOrgSize}`,
      `- **Primary Initiative:** ${briefingFocus}`,
      `- **Prepared On:** ${new Date().toISOString()}`,
      '- **Note:** Generated locally on-device (0 bytes transmitted to external servers).',
    ].join('\n');
  }, [briefingEmail, briefingOrgSize, briefingFocus]);

  function handleBriefingSubmit(e: React.FormEvent) {
    e.preventDefault();
    const email = briefingEmail.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setBriefingError('Enter a valid corporate email address (e.g. ciso@company.com).');
      return;
    }
    try {
      const storageKey = 'comply_os_briefing_notes_v1';
      const existingRaw = localStorage.getItem(storageKey);
      const existing = existingRaw ? (JSON.parse(existingRaw) as unknown[]) : [];
      const next = [
        {
          email,
          orgSize: briefingOrgSize,
          focus: briefingFocus,
          createdAt: new Date().toISOString(),
        },
        ...(Array.isArray(existing) ? existing.slice(0, 9) : []),
      ];
      localStorage.setItem(storageKey, JSON.stringify(next));
    } catch {
      // Ignore storage quota errors gracefully
    }
    setBriefingError(null);
    setBriefingCopied(false);
    setBriefingSubmitted(true);
  }

  function handleCopyBriefing() {
    navigator.clipboard?.writeText(briefingSummaryMarkdown).catch(() => {});
    setBriefingCopied(true);
    setTimeout(() => setBriefingCopied(false), 1800);
  }

  return (
    <div className="min-h-screen bg-[#F6F8FC] text-[#0F172A]">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 bg-white/90 backdrop-blur-md border-b border-slate-200/80">
        <div className="max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-8">
          <a
            href="#top"
            className="inline-flex items-center hover:opacity-90 transition-opacity shrink-0"
            aria-label="Comply OS home"
          >
            <BrandLogo size="lg" />
          </a>

          <nav
            aria-label="Landing navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600"
          >
            <a
              href="#website-audit"
              className="text-[#1D4ED8] font-semibold hover:text-[#1E40AF] transition-colors whitespace-nowrap shrink-0"
            >
              Website Audit
            </a>
            <a
              href="#capabilities"
              className="hover:text-[#1D4ED8] transition-colors whitespace-nowrap shrink-0"
            >
              Code &amp; GitHub
            </a>
            <a
              href="#outage-matrix"
              className="hover:text-[#1D4ED8] transition-colors whitespace-nowrap shrink-0"
            >
              Outage Defense
            </a>
            <a
              href="#live-sandbox"
              className="hover:text-[#1D4ED8] transition-colors whitespace-nowrap shrink-0"
            >
              Live Sandbox
            </a>
            <a
              href="#design-partner"
              className="hover:text-[#1D4ED8] transition-colors whitespace-nowrap shrink-0"
            >
              Private Access
            </a>
          </nav>

          <button
            type="button"
            onClick={() => onLaunchConsole('workspace')}
            className="px-4 py-2 text-xs sm:text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Launch Console
          </button>
        </div>
      </header>

      <main id="top">
        {/* Hero Section: Website-Audit-First Trust Funnel */}
        <section
          id="website-audit"
          className="relative overflow-hidden bg-gradient-to-br from-[#EEF4FF] via-[#F9FBFF] to-[#ECFDF9] border-b border-slate-200/80"
        >
          <div
            aria-hidden="true"
            className="pointer-events-none absolute -top-24 -right-24 h-96 w-96 rounded-full bg-[#3B82F6]/12 blur-3xl"
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute -bottom-24 left-12 h-80 w-80 rounded-full bg-[#14B8A6]/12 blur-3xl"
          />

          <div className="relative max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-20">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
              {/* Hero Lead: Full Platform + 'Start Here' Free Website Audit Hook */}
              <div className="lg:col-span-7 flex flex-col justify-center">
                <div className="inline-flex flex-wrap items-center gap-2 self-start px-3 py-1 rounded-full bg-white border border-[#BFDBFE] shadow-[0_1px_2px_rgba(29,78,216,0.06)] text-xs font-medium">
                  <span className="inline-flex items-center gap-1.5 text-[#1D4ED8] font-semibold">
                    <span className="h-2 w-2 rounded-full bg-[#16A34A]" aria-hidden="true" />
                    Code · Website · GitHub &amp; CI/CD
                  </span>
                  <span className="text-slate-300" aria-hidden="true">·</span>
                  <span className="text-[#0F766E] font-medium">Zero-upload architecture</span>
                </div>

                <h1 className="mt-5 text-[clamp(2.25rem,4.3vw,3.7rem)] font-bold tracking-tight leading-[1.06] text-[#0F172A]">
                  Prevent breaches and P0 outages{' '}
                  <span className="text-[#1D4ED8]">across your entire stack.</span>
                </h1>

                <p className="mt-4 text-base sm:text-[17px] leading-relaxed text-slate-600 max-w-2xl">
                  One InfoSec &amp; reliability platform for your <strong>source code, release rollout gates, GitHub &amp; CI pipelines, and live websites</strong>. New here? Start with a free 5-second scan of your public site — no signup, and your private code never leaves your device.
                </p>

                {/* Primary Entry Hook Card: Start Here with Free Website Audit */}
                <form
                  onSubmit={handleQuickWebsiteAudit}
                  className="mt-7 bg-white border-2 border-[#1D4ED8]/25 hover:border-[#1D4ED8]/45 focus-within:border-[#1D4ED8] rounded-2xl p-3 sm:p-3.5 shadow-[0_12px_36px_-10px_rgba(29,78,216,0.22)] transition-colors space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 px-1">
                    <label htmlFor="hero-website-audit" className="text-[11px] font-semibold uppercase tracking-wider text-[#1E40AF]">
                      Start here · Free Website Audit
                    </label>
                    <span className="text-[11px] font-medium text-[#0F766E]">
                      Zero trust required · Instant A+–F grade
                    </span>
                  </div>
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <div className="relative flex-1 min-w-0">
                      <Globe
                        className="h-5 w-5 text-[#1D4ED8] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                        aria-hidden="true"
                      />
                      <input
                        id="hero-website-audit"
                        type="text"
                        inputMode="url"
                        value={quickUrl}
                        onChange={(e) => {
                          setQuickUrl(e.target.value);
                          setQuickUrlError(null);
                        }}
                        placeholder="https://yourcompany.com"
                        className="w-full pl-11 pr-4 py-3.5 text-sm sm:text-base font-mono text-slate-900 bg-[#F8FAFF] border border-[#DBEAFE] rounded-xl focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/25 focus:border-[#1D4ED8]"
                      />
                    </div>
                    <button
                      type="submit"
                      className="inline-flex items-center justify-center gap-2 px-6 py-3.5 text-sm sm:text-base font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-xl shadow-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Start Free Scan
                      <ArrowRight className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>

                  <label className="flex items-start gap-2 px-1 pt-0.5 text-xs text-slate-700 cursor-pointer select-none">
                    <input
                      id="hero-web-authorized"
                      type="checkbox"
                      checked={heroAuthorized}
                      onChange={(e) => {
                        setHeroAuthorized(e.target.checked);
                        if (e.target.checked && quickUrlError?.includes('authorization')) {
                          setQuickUrlError(null);
                        }
                      }}
                      className="mt-0.5 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
                    />
                    <span>
                      I own or am authorized to passively inspect this website.{' '}
                      <span className="text-slate-500">
                        (Checks public headers, TLS &amp; email DNS SPF/DMARC/CAA only — does not test logins or running app code.)
                      </span>
                    </span>
                  </label>

                  {quickUrlError && (
                    <p role="alert" className="px-1 text-xs font-medium text-[#DC2626]">
                      {quickUrlError}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 px-1 pt-1 text-[11px] text-slate-500">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium text-slate-600">Try:</span>
                      {['https://example.com', 'https://complyos.online', 'https://github.com'].map((demoUrl) => (
                        <button
                          key={demoUrl}
                          type="button"
                          onClick={() => {
                            setQuickUrl(demoUrl);
                            if (!heroAuthorized) {
                              setQuickUrlError('Tick the authorization box above to confirm you own or are permitted to inspect this site.');
                              return;
                            }
                            setQuickUrlError(null);
                            onAuditWebsite(demoUrl);
                          }}
                          className="px-2 py-0.5 font-mono text-[11px] text-[#1D4ED8] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] rounded-md transition-colors cursor-pointer"
                        >
                          {demoUrl.replace('https://', '')}
                        </button>
                      ))}
                    </div>
                    <span className="inline-flex items-center gap-1 text-[#0F766E] font-medium">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Read-only · Zero responses stored
                    </span>
                  </div>
                </form>

                {/* Direct Paths to the Rest of the Platform */}
                <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2.5 text-xs sm:text-sm text-slate-600">
                  <button
                    type="button"
                    onClick={() => onLaunchConsole('workspace')}
                    className="inline-flex items-center gap-1.5 font-semibold text-slate-800 hover:text-[#1D4ED8] transition-colors whitespace-nowrap"
                  >
                    Open Full Platform
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <span className="text-slate-300" aria-hidden="true">|</span>
                  <button
                    type="button"
                    onClick={onScanFolder}
                    className="inline-flex items-center gap-1.5 font-medium text-slate-700 hover:text-[#1D4ED8] transition-colors whitespace-nowrap"
                  >
                    <FolderOpen className="h-4 w-4 text-[#0F766E]" aria-hidden="true" />
                    Scan Local Repo (0 bytes uploaded)
                  </button>
                </div>
              </div>

              {/* Hero Right Column: Full 3-Pillar Platform Preview Card */}
              <div className="lg:col-span-5 flex">
                <div className="relative w-full rounded-2xl overflow-hidden border border-[#BFDBFE]/90 bg-white shadow-[0_16px_40px_-16px_rgba(15,23,42,0.18)] flex flex-col">
                  <div className="relative h-28 overflow-hidden border-b border-slate-200/80">
                    {!heroImgFailed ? (
                      <img
                        src={HERO_IMG}
                        alt="Architectural glass prism vault representing unified website, source code, and GitHub security assurance"
                        referrerPolicy="no-referrer"
                        onError={() => setHeroImgFailed(true)}
                        className="w-full h-full object-cover"
                      />
                    ) : (
                      <div className="w-full h-full bg-gradient-to-br from-[#DBEAFE] via-[#EEF4FF] to-[#CCFBF1]" />
                    )}
                    <div className="absolute inset-0 bg-gradient-to-t from-[#0F172A]/80 via-[#0F172A]/30 to-transparent flex items-end justify-between px-5 pb-3.5">
                      <div>
                        <p className="text-[10px] font-mono uppercase tracking-wider text-sky-200">
                          One Unified Platform
                        </p>
                        <p className="text-sm font-semibold text-white">
                          3-Pillar InfoSec &amp; Outage Suite
                        </p>
                      </div>
                      <span className="px-2.5 py-1 rounded-lg bg-[#ECFDF5] border border-[#A7F3D0] text-[#047857] font-mono font-semibold text-[11px] leading-none shadow-xs">
                        All-in-One
                      </span>
                    </div>
                  </div>

                  <div className="p-5 space-y-2.5 text-xs flex-1 flex flex-col justify-between bg-white">
                    <div className="space-y-2">
                      <button
                        type="button"
                        onClick={() => onLaunchConsole('external')}
                        className="w-full text-left flex items-center justify-between gap-2.5 p-3 rounded-xl bg-[#EFF6FF]/75 hover:bg-[#EFF6FF] border border-[#BFDBFE] transition-colors cursor-pointer"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Globe className="h-4 w-4 text-[#1D4ED8] shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <p className="font-semibold text-slate-900 truncate">01 · Live Website Audit</p>
                            <p className="text-[11px] text-slate-600 truncate">Headers, TLS expiry, redirects &amp; fixes</p>
                          </div>
                        </div>
                        <span className="px-2 py-0.5 text-[10px] font-semibold text-[#1D4ED8] bg-white border border-[#BFDBFE] rounded-md whitespace-nowrap shrink-0">
                          Start here
                        </span>
                      </button>

                      <button
                        type="button"
                        onClick={() => onLaunchConsole('workspace')}
                        className="w-full text-left flex items-center justify-between gap-2.5 p-3 rounded-xl bg-[#ECFDF5]/70 hover:bg-[#ECFDF5] border border-[#A7F3D0] transition-colors cursor-pointer"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <ShieldCheck className="h-4 w-4 text-[#047857] shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <p className="font-semibold text-slate-900 truncate">02 · Source Code &amp; Rollout Gate</p>
                            <p className="text-[11px] text-slate-600 truncate">{BUILTIN_RULES.length} rules · release diffs · 0 bytes sent</p>
                          </div>
                        </div>
                        <span className="px-2 py-0.5 text-[10px] font-semibold text-[#047857] bg-white border border-[#A7F3D0] rounded-md whitespace-nowrap shrink-0">
                          On-Device
                        </span>
                      </button>

                      <button
                        type="button"
                        onClick={() => onLaunchConsole('external')}
                        className="w-full text-left flex items-center justify-between gap-2.5 p-3 rounded-xl bg-[#F8FAFC] hover:bg-slate-100/80 border border-slate-200 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <GitBranch className="h-4 w-4 text-[#4338CA] shrink-0" aria-hidden="true" />
                          <div className="min-w-0">
                            <p className="font-semibold text-slate-900 truncate">03 · GitHub &amp; CI/CD Supply Chain</p>
                            <p className="text-[11px] text-slate-600 truncate">Branch protection, secrets &amp; Actions YAML</p>
                          </div>
                        </div>
                        <span className="px-2 py-0.5 text-[10px] font-semibold text-[#4338CA] bg-white border border-slate-200 rounded-md whitespace-nowrap shrink-0">
                          GHA 1–7
                        </span>
                      </button>

                      <div className="flex flex-wrap items-center gap-1.5 pt-1">
                        <span className="px-1.5 py-0.5 font-mono text-[10px] text-[#DC2626] bg-[#FFF5F5] border border-[#FECACA] rounded">
                          HDR-CSP
                        </span>
                        <span className="px-1.5 py-0.5 font-mono text-[10px] text-[#B45309] bg-[#FFFBEB] border border-[#FDE68A] rounded">
                          SEC-001
                        </span>
                        <span className="px-1.5 py-0.5 font-mono text-[10px] text-[#1D4ED8] bg-[#EFF6FF] border border-[#BFDBFE] rounded">
                          REL-012
                        </span>
                        <span className="px-1.5 py-0.5 font-mono text-[10px] text-[#4338CA] bg-[#EEF2FF] border border-[#C7D2FE] rounded">
                          GHA-001
                        </span>
                        <span className="text-[10px] text-slate-500 ml-auto">
                          + OWASP / SOC 2
                        </span>
                      </div>
                    </div>

                    <div className="pt-3 border-t border-slate-100 flex items-center justify-between gap-2">
                      <span className="text-[11px] text-slate-500">
                        InfoSec Dossier · PDF · CSV · Pre-push &amp; CI
                      </span>
                      <button
                        type="button"
                        onClick={() => onLaunchConsole('workspace')}
                        className="text-[11px] font-semibold text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Explore →
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Full-Width 4-Column Quantitative Proof Strip */}
            <div className="mt-12 bg-white border border-slate-200/90 rounded-xl overflow-hidden grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-slate-200/80">
              <div className="p-6 bg-gradient-to-br from-[#EFF6FF]/75 to-white">
                <p className="text-xs font-medium text-[#1E40AF]">Instant Website Scan</p>
                <p className="mt-1.5 text-3xl font-bold font-mono tabular-nums text-[#0F172A]">
                  A+ → F
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  Headers, TLS expiry, redirects &amp; fixes
                </p>
              </div>
              <div className="p-6 bg-gradient-to-br from-[#ECFDF5]/80 to-white">
                <p className="text-xs font-medium text-[#047857]">Private Code Audits</p>
                <p className="mt-1.5 text-3xl font-bold font-mono tabular-nums text-[#0F172A]">
                  0 bytes
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  Source files stay strictly on your device
                </p>
              </div>
              <div className="p-6 bg-gradient-to-br from-[#FFF7ED]/85 to-white">
                <p className="text-xs font-medium text-[#C2410C]">Code &amp; Outage Rules</p>
                <p className="mt-1.5 text-3xl font-bold font-mono tabular-nums text-[#0F172A]">
                  {BUILTIN_RULES.length} Rules
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  {BUILTIN_RULES.filter((r) => r.category === 'security').length} breach ·{' '}
                  {BUILTIN_RULES.filter((r) => r.category === 'disruption').length} outage checks
                </p>
              </div>
              <div className="p-6 bg-gradient-to-br from-[#EEF2FF]/80 to-white">
                <p className="text-xs font-medium text-[#4338CA]">Audit Deliverables</p>
                <p className="mt-1.5 text-3xl font-bold font-mono tabular-nums text-[#0F172A]">
                  3 Pillars
                </p>
                <p className="mt-1 text-xs text-slate-600">
                  Website + GitHub/CI + Source Code dossier
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Section 01: Asymmetric Colored Architectural Bento Capabilities */}
        <section id="capabilities" className="max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-20">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold text-[#1D4ED8]">
              Architecture
            </p>
            <h2 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-[#0F172A]">
              Built from enterprise incident rooms, designed to stay inside your perimeter.
            </h2>
            <p className="mt-3 text-sm sm:text-base text-slate-600 leading-relaxed">
              Most security vendors demand cloud repository access while completely ignoring service-disruption regressions. Comply OS unifies proactive hack defense and operational resilience on the developer&apos;s own machine.
            </p>
          </div>

          <div className="mt-10 grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Bento 01: Wide Cobalt-Tinted Live Baseline Scanner Card */}
            <div className="lg:col-span-7 bg-gradient-to-br from-[#EFF6FF] via-[#F7FAFF] to-white border border-[#BFDBFE] rounded-xl p-7 flex flex-col justify-between">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    01. Live Website &amp; Internal Tool Baseline Audit
                  </h3>
                  <div
                    className="inline-flex items-center p-0.5 bg-white border border-[#BFDBFE] rounded-md"
                    role="group"
                    aria-label="Preview sample repository"
                  >
                    {SAMPLE_WORKSPACES.map((sample, idx) => (
                      <button
                        key={sample.id}
                        type="button"
                        onClick={() => setPreviewSampleIdx(idx)}
                        className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                          previewSampleIdx === idx
                            ? 'bg-[#1D4ED8] text-white'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        {idx === 0 ? 'Payments Portal' : 'SSO Gateway'}
                      </button>
                    ))}
                  </div>
                </div>

                <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                  Point Comply OS at any repository directory on your workstation. It classifies active findings by breach exposure and outage blast radius with concrete remediation code.
                </p>

                {/* Live Computed Findings Preview */}
                <div className="mt-5 bg-white border border-[#DBEAFE] rounded-lg overflow-hidden">
                  <div className="px-4 py-2.5 bg-[#F8FAFF] border-b border-[#DBEAFE] flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-slate-900">{previewSample.name}</span>
                    <span className="font-mono tabular-nums text-slate-600">
                      {liveSampleReport.summary.activeFindings} active ·{' '}
                      <span className="text-[#DC2626] font-semibold">
                        {liveSampleReport.summary.bySeverity.critical} critical
                      </span>{' '}
                      · {liveSampleReport.summary.byCategory.disruption} outage risks
                    </span>
                  </div>
                  <div className="divide-y divide-slate-100">
                    {Array.from(
                      new Map(
                        liveSampleReport.findings.map((f) => [f.ruleId, f])
                      ).values()
                    )
                      .slice(0, 3)
                      .map((finding) => (
                      <div
                        key={finding.id}
                        className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 sm:gap-3 text-xs"
                      >
                        <div className="min-w-0 flex items-start sm:items-center gap-2.5">
                          <SeverityText severity={finding.severity} />
                          <span className="font-medium text-slate-800 leading-snug">
                            {finding.title}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-500 whitespace-nowrap shrink-0 pl-5 sm:pl-0">
                          {finding.filePath}:{finding.line}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="mt-6 flex items-center justify-between gap-4 pt-4 border-t border-[#DBEAFE]">
                <span className="text-xs text-slate-600">
                  Live static engine output · {previewSample.files.length} local files
                </span>
                <button
                  type="button"
                  onClick={() =>
                    onLoadSampleAndOpen({
                      projectName: previewSample.name,
                      sourceType: 'sample',
                      files: previewSample.files,
                    })
                  }
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                >
                  Inspect Full Audit
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>

            {/* Bento 02: Emerald-Teal Rollout Gate Visual Card */}
            <div className="lg:col-span-5 bg-gradient-to-br from-[#ECFDF5] via-[#F4FDF9] to-white border border-[#A7F3D0] rounded-xl overflow-hidden flex flex-col">
              <div className="h-52 w-full overflow-hidden border-b border-[#A7F3D0]/80 bg-[#E6FAF2]">
                {!rolloutImgFailed ? (
                  <img
                    src={ROLLOUT_IMG}
                    alt="Precision interlocking frosted glass release gates filtering blue and emerald light beams"
                    referrerPolicy="no-referrer"
                    onError={() => setRolloutImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex items-center justify-center">
                    <GitCompare className="h-8 w-8 text-[#0F766E]" aria-hidden="true" />
                  </div>
                )}
              </div>
              <div className="p-6 flex-1 flex flex-col justify-between">
                <div>
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    02. Feature Rollout Release Gate
                  </h3>
                  <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                    Diff your production baseline against any candidate feature branch before release approval. Catch newly introduced TLS bypasses, missing timeouts, and destructive schema drops automatically.
                  </p>
                </div>
                <div className="mt-5 pt-4 border-t border-[#D1FAE5]">
                  <button
                    type="button"
                    onClick={() => onLaunchConsole('rollout')}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#047857] hover:text-[#065F46] whitespace-nowrap"
                  >
                    Open Feature Rollout Gate
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>

            {/* Bento 03: Airy Indigo-Silver On-Device Vault Card */}
            <div className="lg:col-span-5 bg-gradient-to-br from-[#EEF2FF] via-[#F7F9FF] to-white border border-[#C7D2FE] rounded-xl overflow-hidden flex flex-col">
              <div className="h-52 w-full overflow-hidden border-b border-[#C7D2FE]/80 bg-[#E8EEFF]">
                {!vaultImgFailed ? (
                  <img
                    src={VAULT_IMG}
                    alt="Anodized silver and cobalt local compute enclosure resting on white architectural stone"
                    referrerPolicy="no-referrer"
                    onError={() => setVaultImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex items-center justify-center">
                    <Lock className="h-8 w-8 text-[#4338CA]" aria-hidden="true" />
                  </div>
                )}
              </div>
              <div className="p-6 flex-1 flex flex-col justify-between">
                <div>
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    03. Sovereign Local-Only Execution
                  </h3>
                  <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                    Built for banking, healthcare, defense, and regulated enterprises where uploading source code to external SaaS scanners is a board-level non-starter. Every file read stays in local memory.
                  </p>
                </div>
                <div className="mt-5 pt-4 border-t border-[#E0E7FF]">
                  <button
                    type="button"
                    onClick={() => onLaunchConsole('privacy')}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#4338CA] hover:text-[#3730A3] whitespace-nowrap"
                  >
                    Inspect Local CLI &amp; Privacy Guarantee
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>

            {/* Bento 04: Wide Warm Coral-Apricot Outage Prevention Matrix */}
            <div
              id="outage-matrix"
              className="lg:col-span-7 bg-gradient-to-br from-[#FFF7F2] via-[#FFFBF8] to-white border border-[#FED7AA] rounded-xl p-7 flex flex-col justify-between"
            >
              <div>
                <h3 className="text-lg font-semibold text-[#0F172A]">
                  04. Engineered Against Real-World Disruption Patterns
                </h3>
                <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                  Mapped directly to post-mortem failure modes from major cloud, identity, and financial outages—giving engineering and security leaders shared pre-release guardrails.
                </p>

                <div className="mt-5 overflow-x-auto bg-white border border-[#FFEDD5] rounded-lg">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-[#FFF9F5] border-b border-[#FFEDD5] text-slate-600 font-medium">
                        <th className="py-2.5 pl-4 pr-3">Disruption / Breach Class</th>
                        <th className="py-2.5 px-3 whitespace-nowrap">Rule</th>
                        <th className="py-2.5 pl-3 pr-4">What Comply OS Blocks Locally</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-orange-100/70">
                      <tr>
                        <td className="py-2.5 pl-4 pr-3 font-medium text-slate-900">
                          Cascading Upstream Hangs
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#0F766E] font-medium whitespace-nowrap">
                          REL-001
                        </td>
                        <td className="py-2.5 pl-3 pr-4 text-slate-600">
                          Outbound fetch/axios calls missing AbortSignal timeout
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pl-4 pr-3 font-medium text-slate-900">
                          Irreversible Rollout Breakage
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#DC2626] font-medium whitespace-nowrap">
                          REL-004
                        </td>
                        <td className="py-2.5 pl-3 pr-4 text-slate-600">
                          DROP TABLE / DROP COLUMN inside live migrations
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pl-4 pr-3 font-medium text-slate-900">
                          Self-Inflicted Retry Storms
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#C2410C] font-medium whitespace-nowrap">
                          REL-008
                        </td>
                        <td className="py-2.5 pl-3 pr-4 text-slate-600">
                          Unbounded while(true) retries without backoff caps
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pl-4 pr-3 font-medium text-slate-900">
                          Credential &amp; TLS Compromise
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#1D4ED8] font-medium whitespace-nowrap">
                          SEC-001 / 003
                        </td>
                        <td className="py-2.5 pl-3 pr-4 text-slate-600">
                          Hardcoded live secrets &amp; rejectUnauthorized: false
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="mt-6 flex items-center justify-between gap-4 pt-4 border-t border-[#FFEDD5]">
                <span className="text-xs text-slate-600">
                  Aligned to NIST SSDF PW.7 · EU DORA Art. 9 · SOC 2 CC8.1
                </span>
                <button
                  type="button"
                  onClick={() => onLaunchConsole('policy')}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#C2410C] hover:text-[#9A3412] whitespace-nowrap"
                >
                  Customize Policy &amp; Rules
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Section 02: Interactive Instant Local Audit Sandbox */}
        <section
          id="live-sandbox"
          className="bg-gradient-to-b from-white via-[#F5F8FF] to-[#F6F8FC] border-y border-slate-200/80 py-16 lg:py-20"
        >
          <div className="max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
              <div className="max-w-2xl">
                <p className="text-xs font-semibold text-[#0F766E]">
                  Interactive On-Device Verification
                </p>
                <h2 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-[#0F172A]">
                  Test the deterministic engine right now—zero network calls.
                </h2>
                <p className="mt-2 text-sm text-slate-600">
                  Edit the snippet below or switch between vulnerable and hardened code to observe live local risk evaluation before opening your own codebase.
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    setSandboxPath('src/api/enterpriseSync.ts');
                    setSandboxCode(RISKY_SNIPPET);
                  }}
                  className="px-3.5 py-2 text-xs font-medium text-[#C2410C] bg-[#FFF7ED] hover:bg-[#FFEDD5] border border-[#FED7AA] rounded-md transition-colors whitespace-nowrap"
                >
                  Load Risky Code
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSandboxPath('src/api/enterpriseSync.ts');
                    setSandboxCode(SAFE_SNIPPET);
                  }}
                  className="px-3.5 py-2 text-xs font-medium text-[#047857] bg-[#ECFDF5] hover:bg-[#D1FAE5] border border-[#A7F3D0] rounded-md transition-colors whitespace-nowrap"
                >
                  Load Hardened Fix
                </button>
              </div>
            </div>

            <div className="mt-8 grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
              {/* Editable Code Box */}
              <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
                <div className="px-4 py-3 bg-[#F8FAFF] border-b border-slate-200 flex items-center justify-between gap-3">
                  <label htmlFor="landing-sandbox-path" className="text-xs font-medium text-slate-600 whitespace-nowrap">
                    Virtual File Path
                  </label>
                  <input
                    id="landing-sandbox-path"
                    type="text"
                    value={sandboxPath}
                    onChange={(e) => setSandboxPath(e.target.value)}
                    className="flex-1 max-w-xs px-2.5 py-1 text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded focus:outline-none focus:border-[#1D4ED8]"
                  />
                </div>
                <label htmlFor="landing-sandbox-code" className="sr-only">
                  Sample code to analyze locally
                </label>
                <textarea
                  id="landing-sandbox-code"
                  rows={10}
                  value={sandboxCode}
                  onChange={(e) => setSandboxCode(e.target.value)}
                  className="flex-1 w-full p-4 text-xs font-mono leading-relaxed text-slate-800 bg-white focus:outline-none resize-none"
                />
              </div>

              {/* Instant Local Findings Readout */}
              <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col justify-between">
                <div>
                  <div className="px-5 py-3.5 bg-[#F8FAFF] border-b border-slate-200 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900">
                      Instant Local Scan Result
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500">
                      {sandboxReport ? `${sandboxReport.summary.activeFindings} findings` : '0 findings'}
                    </span>
                  </div>

                  {!sandboxReport || sandboxReport.findings.length === 0 ? (
                    <div className="p-8 text-center">
                      <CheckCircle2
                        className="h-9 w-9 mx-auto text-[#16A34A]"
                        aria-hidden="true"
                      />
                      <h3 className="mt-3 text-sm font-semibold text-slate-900">
                        All Local Checks Passed
                      </h3>
                      <p className="mt-1 text-xs text-slate-600">
                        Zero security or service-disruption hazards detected in this snippet. Cleared for production rollout.
                      </p>
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {sandboxReport.findings.map((finding) => (
                        <div key={finding.id} className="p-4 space-y-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <SeverityText severity={finding.severity} />
                              <span className="text-slate-300" aria-hidden="true">/</span>
                              <CategoryText category={finding.category} />
                            </div>
                            <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                              {finding.ruleId} · Line {finding.line}
                            </span>
                          </div>
                          <p className="text-xs font-semibold text-slate-900">
                            {finding.title}
                          </p>
                          <p className="text-xs text-slate-600 leading-relaxed">
                            {finding.remediation}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="px-5 py-4 bg-[#F8FAFF] border-t border-slate-200 flex items-center justify-between gap-3">
                  <span className="text-xs text-slate-600">
                    Need diff gates &amp; SARIF exports?
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onLoadSampleAndOpen({
                        projectName: 'Sandbox Audit',
                        sourceType: 'paste',
                        files: [
                          {
                            path: sandboxPath.trim() || 'snippet.ts',
                            content: sandboxCode,
                          },
                        ],
                      })
                    }
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                  >
                    Open in Console
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Section 03: Stealth Design Partner & Executive CISO Briefing */}
        <section id="design-partner" className="max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-16">
          <div className="bg-gradient-to-r from-[#EFF6FF] via-[#F4F7FF] to-[#ECFDF5] border border-[#BFDBFE] rounded-2xl p-6 sm:p-10 lg:p-12 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-6">
              <p className="text-xs font-semibold text-[#1D4ED8]">
                Stealth Design Partner Program
              </p>
              <h2 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-[#0F172A]">
                Deploy Comply OS across your engineering org—without opening a firewall port.
              </h2>
              <p className="mt-3 text-sm sm:text-base text-slate-600 leading-relaxed">
                We are partnering privately with a select cohort of CISOs, VPs of Platform Engineering, and regulated financial institutions to expand custom enterprise rulepacks and self-hosted CI runners.
              </p>
              <div className="mt-6 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onLaunchConsole('workspace')}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  Open Local Console Now
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={onScanFolder}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-xs sm:text-sm font-semibold text-[#0F172A] bg-white hover:bg-slate-50 border border-[#BFDBFE] rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <FolderOpen className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
                  Scan Local Folder
                </button>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="bg-white border border-[#DBEAFE] rounded-xl p-6 shadow-xs">
                {briefingSubmitted ? (
                  <div className="py-4 text-center space-y-3">
                    <CheckCircle2 className="h-9 w-9 mx-auto text-[#16A34A]" aria-hidden="true" />
                    <h3 className="text-base font-semibold text-slate-900">
                      Briefing Draft Saved Locally
                    </h3>
                    <p className="text-xs text-slate-600 max-w-sm mx-auto leading-relaxed">
                      Because Comply OS runs 100% locally with zero backend, this brief for <span className="font-mono text-slate-800">{briefingEmail}</span> ({briefingOrgSize} · {briefingFocus}) was saved to your browser&apos;s local storage—nothing was sent over the network. Copy or download it to share with your team.
                    </p>
                    <div className="pt-2 flex flex-wrap items-center justify-center gap-2">
                      <button
                        type="button"
                        onClick={handleCopyBriefing}
                        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                      >
                        {briefingCopied ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                            Copy Brief
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          triggerLocalDownload(
                            'comply-os-ciso-brief.md',
                            briefingSummaryMarkdown,
                            'text/markdown'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        Download .md
                      </button>
                      <button
                        type="button"
                        onClick={() => onLaunchConsole('workspace')}
                        className="px-4 py-2 text-xs font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md whitespace-nowrap"
                      >
                        Enter Console
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setBriefingSubmitted(false);
                        setBriefingEmail('');
                      }}
                      className="text-xs font-medium text-slate-500 hover:text-slate-900"
                    >
                      Prepare Another Draft
                    </button>
                  </div>
                ) : (
                  <form onSubmit={handleBriefingSubmit} noValidate className="space-y-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900">
                        Request a Private CISO Briefing
                      </h3>
                      <p className="mt-0.5 text-xs text-slate-600">
                        For air-gapped enterprise rulepacks, custom compliance mapping, and on-prem CI distribution.
                      </p>
                    </div>

                    <div>
                      <label
                        htmlFor="briefing-email"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Corporate Email
                      </label>
                      <input
                        id="briefing-email"
                        type="email"
                        required
                        value={briefingEmail}
                        onChange={(e) => {
                          setBriefingEmail(e.target.value);
                          setBriefingError(null);
                        }}
                        placeholder="ciso@enterprise.com"
                        className="w-full px-3 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                      />
                      {briefingError && (
                        <p role="alert" className="mt-1 text-xs text-[#DC2626]">
                          {briefingError}
                        </p>
                      )}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="briefing-org-size"
                          className="block text-xs font-medium text-slate-700 mb-1"
                        >
                          Organization Scale
                        </label>
                        <select
                          id="briefing-org-size"
                          value={briefingOrgSize}
                          onChange={(e) => setBriefingOrgSize(e.target.value)}
                          className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                        >
                          <option>Under 500 employees</option>
                          <option>500–2,500 employees</option>
                          <option>2,500–10,000 employees</option>
                          <option>10,000+ global enterprise</option>
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="briefing-focus"
                          className="block text-xs font-medium text-slate-700 mb-1"
                        >
                          Primary Initiative
                        </label>
                        <select
                          id="briefing-focus"
                          value={briefingFocus}
                          onChange={(e) => setBriefingFocus(e.target.value)}
                          className="w-full px-3 py-2 text-xs text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                        >
                          <option>Feature Rollout Disruption Gates</option>
                          <option>Air-Gapped Baseline Audits</option>
                          <option>EU DORA &amp; NIST SSDF Readiness</option>
                          <option>M&amp;A Codebase Risk Diligence</option>
                        </select>
                      </div>
                    </div>

                    <button
                      type="submit"
                      className="w-full py-2.5 px-4 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap"
                    >
                      Request Private Briefing
                    </button>
                  </form>
                )}
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="bg-white border-t border-slate-200/80">
        <div className="max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-4 text-xs text-slate-500">
          <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <BrandLogo size="sm" />
              <span aria-hidden="true">·</span>
              <span>Sovereign Security &amp; Outage Assurance</span>
            </div>
            <div className="flex flex-wrap items-center gap-5">
              <button
                type="button"
                onClick={() => onLaunchConsole('workspace')}
                className="hover:text-[#1D4ED8] transition-colors"
              >
                Audit Workspace
              </button>
              <button
                type="button"
                onClick={() => onLaunchConsole('rollout')}
                className="hover:text-[#1D4ED8] transition-colors"
              >
                Rollout Gate
              </button>
              <button
                type="button"
                onClick={() => onLaunchConsole('selfcheck')}
                className="hover:text-[#1D4ED8] transition-colors"
              >
                Ethical Testing
              </button>
              <button
                type="button"
                onClick={() => onLaunchConsole('policy')}
                className="hover:text-[#1D4ED8] transition-colors"
              >
                Policy &amp; Rules
              </button>
              <button
                type="button"
                onClick={() => onLaunchConsole('privacy')}
                className="hover:text-[#1D4ED8] transition-colors"
              >
                Local CLI &amp; Privacy
              </button>
              <button
                type="button"
                onClick={() => onLaunchConsole('trust')}
                className="hover:text-[#1D4ED8] transition-colors font-medium text-slate-700"
              >
                Trust, India &amp; Pricing
              </button>
              <a
                href="https://github.com/mnijhara/Compy-OS"
                target="_blank"
                rel="noopener noreferrer"
                className="hover:text-[#1D4ED8] transition-colors font-medium"
              >
                Verify Scanner Source (GitHub)
              </a>
            </div>
          </div>
          <p className="text-[11px] text-slate-500 text-center sm:text-left border-t border-slate-100 pt-3 leading-relaxed">
            <strong className="font-medium text-slate-700">Free Website Scan Terms &amp; Limits:</strong> Reads public HTTP headers, TLS certificate info, and public DNS (SPF, DMARC, CAA, common DKIM selectors) only — does not test logins, APIs, or running application logic. Target responses are not stored or logged on our server; rate limiting retains only a hashed IP for 5 minutes. Code &amp; GitHub audits execute locally in your browser (<code className="font-mono">connect-src &apos;self&apos;</code>).
          </p>
        </div>
      </footer>
    </div>
  );
}
