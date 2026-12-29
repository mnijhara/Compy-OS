import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Loader2,
  Sparkles,
} from 'lucide-react';
import {
  submitDetailedAuditSubscription,
  type DetailedAuditPlan,
  type SecurityGrade,
} from '../engine/liveAudit';

interface DetailedAuditCardProps {
  targetUrl: string;
  hostname: string;
  grade: SecurityGrade;
  score: number;
  findingCount: number;
  subjectLabel?: string;
}

const INCLUDED_ITEMS = [
  'Deep CSP directive & cookie security review',
  'DNS posture (SPF, DKIM, DMARC, CAA) & subdomain check',
  'Cert expiry & header drift monitoring alerts',
  'Branded PDF report + prioritized fix plan',
];

const SUB_STORAGE_KEY = 'comply_os_subscriptions_v1';

export function DetailedAuditCard({
  targetUrl,
  hostname,
  grade,
  score,
  findingCount,
  subjectLabel = 'website',
}: DetailedAuditCardProps) {
  const [plan, setPlan] = useState<DetailedAuditPlan>('one_time');
  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedReceipt, setSavedReceipt] = useState<{
    id: string;
    email: string;
    plan: DetailedAuditPlan;
    targetUrl: string;
    remoteSaved: boolean;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const briefText = [
    'Comply OS — Detailed Audit Request',
    `Target: ${targetUrl || hostname}`,
    `Quick Scan Result: ${grade} (${score}/100) · ${findingCount} finding(s)`,
    `Selected Plan: ${plan === 'monitoring' ? 'Continuous Monitoring' : 'One-Time Deep Audit'}`,
    ...(savedReceipt ? [`Email: ${savedReceipt.email}`, `Reference: ${savedReceipt.id}`] : []),
  ].join('\n');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) {
      setError('Enter a valid work email address.');
      return;
    }
    setSubmitting(true);
    setError(null);

    const res = await submitDetailedAuditSubscription({
      email: cleaned,
      targetUrl: targetUrl || `https://${hostname}`,
      plan,
      grade,
      score,
    });
    setSubmitting(false);

    if (!res.ok && !res.unavailable) {
      setError(res.error);
      return;
    }

    const receipt = {
      id: res.ok ? res.id : `local_${Date.now().toString(36)}`,
      email: cleaned,
      plan,
      targetUrl: targetUrl || `https://${hostname}`,
      remoteSaved: res.ok,
    };

    try {
      const existingRaw = localStorage.getItem(SUB_STORAGE_KEY);
      const existing = existingRaw ? (JSON.parse(existingRaw) as unknown[]) : [];
      localStorage.setItem(
        SUB_STORAGE_KEY,
        JSON.stringify([{ ...receipt, createdAt: new Date().toISOString() }, ...(Array.isArray(existing) ? existing.slice(0, 9) : [])])
      );
    } catch {
      // Ignore storage quota errors
    }

    setSavedReceipt(receipt);
  }

  function handleCopyBrief() {
    navigator.clipboard?.writeText(briefText).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <section
      id="detailed-audit-card"
      className="no-print scroll-mt-20 rounded-xl border border-[#BFDBFE] bg-gradient-to-br from-[#EEF4FF] via-white to-[#F0FDFA] overflow-hidden shadow-[0_1px_3px_rgba(29,78,216,0.06)]"
    >
      <div className="p-4 sm:p-5 space-y-3.5">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-white border border-[#BFDBFE] text-[10px] font-semibold uppercase tracking-wide text-[#1D4ED8]">
              <Sparkles className="h-3 w-3" aria-hidden="true" />
              Next Step · Pro
            </div>
            <h3 className="text-sm sm:text-base font-semibold text-slate-900">
              Want a detailed audit of{' '}
              <span className="font-mono text-[#1D4ED8]">{hostname}</span>?
            </h3>
            <p className="text-xs text-slate-600 max-w-xl">
              Your free quick scan checked public headers, TLS &amp; email DNS. Subscribe for full {subjectLabel} depth, ongoing alerts, and an executive fix plan.
            </p>
          </div>
          <span className="px-2 py-1 rounded-md bg-white border border-slate-200 font-mono text-[11px] font-semibold text-slate-700 whitespace-nowrap">
            Quick scan: {grade} ({score}/100)
          </span>
        </div>

        <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs text-slate-700">
          {INCLUDED_ITEMS.map((item) => (
            <li key={item} className="flex items-start gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-[#0F766E] shrink-0 mt-0.5" aria-hidden="true" />
              <span>{item}</span>
            </li>
          ))}
        </ul>

        {savedReceipt ? (
          <div className="p-3.5 bg-[#ECFDF5] border border-[#A7F3D0] rounded-xl space-y-2.5 text-xs">
            <div className="flex items-start gap-2 text-[#065F46]">
              <CheckCircle2 className="h-4 w-4 text-[#047857] shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-0.5">
                <p className="font-semibold">
                  {savedReceipt.remoteSaved
                    ? "You're subscribed for the Detailed Audit."
                    : 'Request saved locally on this device.'}
                </p>
                <p className="text-[11px] text-[#047857]">
                  {savedReceipt.remoteSaved
                    ? `We logged ${savedReceipt.email} for ${savedReceipt.targetUrl} (${savedReceipt.plan === 'monitoring' ? 'Continuous Monitoring' : 'One-Time Deep Audit'}). Ref: ${savedReceipt.id}`
                    : `Server waitlist storage isn't reachable on this host yet — copy your brief below or email it to our team.`}
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleCopyBrief}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-medium text-[#047857] bg-white border border-[#A7F3D0] hover:bg-[#D1FAE5]/40 rounded-md"
              >
                {copied ? <><Check className="h-3 w-3" />Copied</> : <><Copy className="h-3 w-3" />Copy Request Brief</>}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSavedReceipt(null);
                  setError(null);
                }}
                className="text-[11px] font-medium text-slate-600 hover:text-slate-900"
              >
                Update email
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-2.5 pt-1">
            <div className="inline-flex items-center p-0.5 bg-white border border-slate-200 rounded-lg text-[11px] font-medium">
              <button
                type="button"
                onClick={() => setPlan('one_time')}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                  plan === 'one_time' ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                One-Time Deep Audit
              </button>
              <button
                type="button"
                onClick={() => setPlan('monitoring')}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                  plan === 'monitoring' ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Continuous Monitoring
              </button>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <label htmlFor="detailed-audit-email" className="sr-only">
                Work email for detailed audit subscription
              </label>
              <input
                id="detailed-audit-email"
                type="email"
                required
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setError(null);
                }}
                placeholder="you@company.com"
                className="flex-1 min-w-0 px-3 py-2.5 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
              />
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg whitespace-nowrap disabled:opacity-50 transition-colors cursor-pointer"
              >
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Subscribing...
                  </>
                ) : (
                  <>
                    Subscribe for Detailed Audit
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </>
                )}
              </button>
            </div>

            {error && (
              <p role="alert" className="flex items-center gap-1.5 text-[11px] text-[#DC2626]">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}

            <p className="text-[11px] text-slate-500">
              Early access invite only — no credit card required today. Your source code never leaves your device.
            </p>
          </form>
        )}
      </div>
    </section>
  );
}
