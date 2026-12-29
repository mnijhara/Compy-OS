/**
 * Executive one-page briefing (Sprint 2).
 *
 * buildExecutiveBriefingHtml() returns a self-contained, print-ready HTML
 * document (inline CSS, A4) that a leader can save/print to PDF and share
 * with a board or auditor. No external assets, no scripts.
 *
 * Every user-supplied string is HTML-escaped — a hostile domain or finding
 * title can never inject markup into the briefing.
 */

export interface ExecutiveBriefingFinding {
  title: string;
  severity: string;
  fix?: string;
}

export interface ExecutiveBriefingInput {
  domain: string;
  grade: string;
  score: number;
  /** ISO timestamp of the scan. */
  scannedAt: string;
  findings: ExecutiveBriefingFinding[];
  certDaysRemaining?: number | null;
}

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_STYLE: Record<string, { bg: string; fg: string }> = {
  critical: { bg: '#fef2f2', fg: '#b91c1c' },
  high: { bg: '#fff7ed', fg: '#c2410c' },
  medium: { bg: '#fffbeb', fg: '#b45309' },
  low: { bg: '#f1f5f9', fg: '#475569' },
  info: { bg: '#eff4ff', fg: '#1d4ed8' },
};

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function verdictLine(grade: string, findings: ExecutiveBriefingFinding[]): string {
  const serious = findings.filter((f) => ['critical', 'high'].includes(f.severity.toLowerCase())).length;
  if (findings.length === 0) return 'No issues found in this public check. Keep monitoring so it stays that way.';
  if (serious > 0) {
    return `${serious} serious issue${serious === 1 ? '' : 's'} need${serious === 1 ? 's' : ''} fixing first — the top fixes below take this site toward a B or better.`;
  }
  return 'No critical issues. The fixes below harden this site further.';
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toUTCString().replace(' GMT', ' UTC');
}

export function buildExecutiveBriefingHtml(input: ExecutiveBriefingInput): string {
  const domain = escapeHtml(input.domain);
  const grade = escapeHtml(String(input.grade).toUpperCase().slice(0, 2));
  const score = Math.max(0, Math.min(100, Math.round(input.score)));
  const scannedAt = escapeHtml(formatDate(input.scannedAt));
  const top = [...input.findings]
    .sort((a, b) => (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 5) - (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 5))
    .slice(0, 5);

  const cert =
    input.certDaysRemaining === null || input.certDaysRemaining === undefined
      ? 'Not checked'
      : input.certDaysRemaining < 0
        ? 'Expired'
        : `${Math.round(input.certDaysRemaining)} days`;

  const rows = top.length
    ? top
        .map((f) => {
          const sev = f.severity.toLowerCase();
          const style = SEVERITY_STYLE[sev] ?? SEVERITY_STYLE.low;
          return `<li><span class="sev" style="background:${style.bg};color:${style.fg}">${escapeHtml(sev)}</span>
            <span class="ftitle">${escapeHtml(f.title)}</span>
            ${f.fix ? `<span class="ffix">${escapeHtml(f.fix)}</span>` : ''}</li>`;
        })
        .join('\n')
    : '<li class="none">No findings — nothing to fix from this check.</li>';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Comply OS executive briefing — ${domain}</title>
<style>
  @page { size: A4; margin: 16mm; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Arial,sans-serif; color:#0f172a; }
  header { display:flex; justify-content:space-between; align-items:baseline; border-bottom:2px solid #1d4ed8; padding-bottom:10px; }
  .brand { font-size:20px; font-weight:700; letter-spacing:-.02em; } .brand span { color:#1d4ed8; }
  .meta { color:#64748b; font-size:12px; text-align:right; }
  h1 { font-size:24px; margin:18px 0 4px; letter-spacing:-.02em; word-break:break-all; }
  .verdict { font-size:15px; color:#334155; margin:0 0 18px; }
  .kpis { display:flex; gap:12px; margin-bottom:20px; }
  .kpi { flex:1; border:1px solid #e5e7eb; border-radius:12px; padding:14px; text-align:center; }
  .kpi b { display:block; font-size:30px; line-height:1; } .kpi span { font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:#64748b; }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.06em; color:#64748b; margin:20px 0 8px; }
  ul { list-style:none; margin:0; padding:0; }
  li { border:1px solid #e5e7eb; border-radius:10px; padding:10px 12px; margin-bottom:8px; }
  .sev { display:inline-block; font-size:11px; font-weight:700; text-transform:uppercase; padding:2px 8px; border-radius:999px; margin-right:8px; }
  .ftitle { font-weight:600; } .ffix { display:block; color:#475569; margin-top:4px; font-size:13px; }
  .none { color:#15803d; font-weight:600; }
  .note { background:#f8fafc; border:1px solid #e5e7eb; border-radius:10px; padding:12px 14px; font-size:13px; color:#334155; }
  footer { margin-top:22px; border-top:1px solid #e5e7eb; padding-top:10px; color:#64748b; font-size:12px; display:flex; justify-content:space-between; gap:12px; }
</style></head><body>
<header><div class="brand">Comply<span> OS</span></div>
<div class="meta">Executive briefing<br>${scannedAt}</div></header>
<h1>${domain}</h1>
<p class="verdict">${escapeHtml(verdictLine(grade, input.findings))}</p>
<div class="kpis">
  <div class="kpi"><b>${grade}</b><span>Grade</span></div>
  <div class="kpi"><b>${score}<small style="font-size:14px;color:#64748b"> / 100</small></b><span>Score</span></div>
  <div class="kpi"><b>${escapeHtml(cert)}</b><span>Certificate expires in</span></div>
</div>
<h2>Fix these first</h2>
<ul>${rows}</ul>
<h2>Scope and limitations</h2>
<div class="note">This briefing covers public response headers, the TLS certificate and protocol, and public email DNS
(SPF, DMARC, CAA, common DKIM selectors). It does not test logins, authenticated flows, application logic, APIs,
databases or source code. A good grade here does not guarantee the site cannot be hacked; it means the public
setup attackers and auditors check first is in order.</div>
<h2>Compliance evidence</h2>
<div class="note">Keep this dated briefing with your audit file as evidence of reasonable security practices
(DPDP Act Rule 6), CERT-In incident-readiness, and RBI/SEBI cyber-resilience reviews. Re-scan after fixes and
file the improved grade alongside it.</div>
<footer><span>Generated by Comply OS · complyos.online</span><span>${scannedAt}</span></footer>
</body></html>`;
}
