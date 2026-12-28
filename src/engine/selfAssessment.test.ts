import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SCOPE_CHARTER,
  SAMPLE_HARDENED_HEADERS,
  SAMPLE_WEAK_HEADERS,
  SECURITY_REVIEW_CONTROLS,
  auditSecurityHeaders,
  exportSelfAssessmentJson,
  exportSelfAssessmentMarkdown,
  getRelatedCodeFindings,
  parseRawHeaders,
  summarizeChecklist,
} from './selfAssessment';
import { runLocalAudit } from './analyzer';
import { SAMPLE_WORKSPACES } from '../data/samples';

test('parseRawHeaders skips status lines, comments, and preserves multiple Set-Cookie values', () => {
  const raw = `HTTP/1.1 200 OK
# comment
Server: nginx/1.24.0
Set-Cookie: a=1; Path=/
Set-Cookie: b=2; Path=/; HttpOnly`;
  const parsed = parseRawHeaders(raw);
  assert.equal(parsed['server']?.[0], 'nginx/1.24.0');
  assert.equal(parsed['set-cookie']?.length, 2);
  assert.equal(parsed['# comment'], undefined);
});

test('auditSecurityHeaders flags missing hardening headers, weak cookies, wildcard CORS with credentials, and disclosures', () => {
  const result = auditSecurityHeaders(SAMPLE_WEAK_HEADERS);
  const ids = new Set(result.findings.map((f) => f.id));

  assert.equal(result.bySeverity.critical, 1, 'Expected critical wildcard CORS + credentials finding');
  assert.equal(ids.has('hdr-cors-critical'), true);
  assert.equal(ids.has('hdr-hsts-missing'), true);
  assert.equal(ids.has('hdr-csp-missing'), true);
  assert.equal(ids.has('hdr-xcto'), true);
  assert.equal(ids.has('hdr-framing'), true);
  assert.equal(ids.has('hdr-referrer'), true);
  assert.equal(ids.has('hdr-permissions'), true);
  assert.equal(ids.has('hdr-server-version'), true);
  assert.equal(ids.has('hdr-powered-by'), true);
  assert.equal(ids.has('hdr-cookie-0'), true);
  assert.equal(result.cookieCount, 1);
});

test('auditSecurityHeaders passes hardened header configuration with zero findings', () => {
  const result = auditSecurityHeaders(SAMPLE_HARDENED_HEADERS);
  assert.equal(result.findings.length, 0);
  assert.ok(result.passedChecks.length >= 9);
  assert.ok(result.passedChecks.some((c) => c.includes('Cross-Origin-Opener-Policy')));
  assert.ok(result.passedChecks.some((c) => c.includes('Cross-Origin-Resource-Policy')));
  assert.ok(result.passedChecks.some((c) => c.includes('Cache-Control')));
});

test('auditSecurityHeaders flags cookie-bearing responses without no-store/private Cache-Control', () => {
  const raw = `Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=()
Cache-Control: public, max-age=3600
Set-Cookie: sid=abc; HttpOnly; Secure; SameSite=Lax`;
  const result = auditSecurityHeaders(raw);
  const cacheFinding = result.findings.find((f) => f.id === 'hdr-cache-auth');
  assert.ok(cacheFinding);
  assert.equal(cacheFinding.severity, 'high');
});

test('auditSecurityHeaders does not raise authenticated Cache-Control warning for non-session cookies', () => {
  const raw = `Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=()
Cache-Control: public, max-age=300
Set-Cookie: __cf_bm=redacted; HttpOnly; Secure; SameSite=None
Set-Cookie: _ga=GA1.2.123; HttpOnly; Secure; SameSite=Lax
Set-Cookie: XSRF-TOKEN=redacted; HttpOnly; Secure; SameSite=Lax`;
  const result = auditSecurityHeaders(raw);
  assert.equal(result.findings.find((f) => f.id === 'hdr-cache-auth'), undefined);
  assert.ok(result.passedChecks.some((c) => c.includes('non-session cookie')));
});

test('auditSecurityHeaders flags HSTS missing includeSubDomains and deprecated X-XSS-Protection', () => {
  const raw = `Strict-Transport-Security: max-age=31536000
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=()`;
  const result = auditSecurityHeaders(raw);
  const ids = new Set(result.findings.map((f) => f.id));
  assert.equal(ids.has('hdr-hsts-subdomains'), true);
  assert.equal(ids.has('hdr-xxss-deprecated'), true);
});

test('auditSecurityHeaders handles empty input cleanly', () => {
  const result = auditSecurityHeaders('   \n  ');
  assert.equal(result.parsedHeaderCount, 0);
  assert.equal(result.findings.length, 0);
});

test('correlates OWASP self-assessment controls with active local static audit findings', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: SAMPLE_WORKSPACES[0].name,
    sourceType: 'sample',
  });

  const injectionControl = SECURITY_REVIEW_CONTROLS.find((c) => c.id === 'CHK-03');
  assert.ok(injectionControl);
  const related = getRelatedCodeFindings(injectionControl, report);
  assert.ok(related.some((f) => f.ruleId === 'SEC-002'), 'Expected SQL interpolation rule linked to CHK-03');
  assert.ok(related.some((f) => f.ruleId === 'SEC-005'), 'Expected XSS sink rule linked to CHK-03');
});

test('summarizeChecklist and exportSelfAssessmentMarkdown/Json produce accurate local summary', () => {
  const state = {
    'CHK-01': { status: 'verified' as const, notes: 'Tenant scoping reviewed in middleware', updatedAt: new Date().toISOString() },
    'CHK-02': { status: 'verified' as const, notes: 'Claimed verified despite open SEC-001', updatedAt: new Date().toISOString() },
    'CHK-05': { status: 'na' as const, notes: 'Managed runtime', updatedAt: new Date().toISOString() },
  };

  const stats = summarizeChecklist(state);
  assert.equal(stats.verified, 2);
  assert.equal(stats.na, 1);
  assert.equal(stats.applicable, SECURITY_REVIEW_CONTROLS.length - 1);
  assert.equal(stats.completed, 2);

  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: SAMPLE_WORKSPACES[0].name,
    sourceType: 'sample',
  });
  const headerResult = auditSecurityHeaders(SAMPLE_WEAK_HEADERS);
  const md = exportSelfAssessmentMarkdown({
    charter: { ...DEFAULT_SCOPE_CHARTER, authorizedConfirmed: true, ownerEmail: 'security@company.com' },
    headerResult,
    checklistState: state,
    activeReport: report,
  });

  assert.ok(md.includes('Comply OS Authorized Self-Assessment Report'));
  assert.ok(md.includes('0 outbound attack probes'));
  assert.ok(md.includes('Tenant scoping reviewed in middleware'));
  assert.ok(md.includes('hdr-cors-critical') === false && md.includes('Access-Control-Allow-Origin'));

  const json = JSON.parse(
    exportSelfAssessmentJson({
      charter: { ...DEFAULT_SCOPE_CHARTER, authorizedConfirmed: true, ownerEmail: 'security@company.com' },
      headerResult,
      checklistState: state,
      activeReport: report,
    })
  );
  assert.equal(json.tool, 'Comply OS');
  assert.equal(json.executionMode, 'local-only-zero-egress');
  const chk02 = json.controls.find((c: { id: string }) => c.id === 'CHK-02');
  assert.equal(chk02.auditConflict, true);
});

test('auditSecurityHeaders enforces RFC 6265bis __Host- and __Secure- cookie prefixes', () => {
  const bad = auditSecurityHeaders(`Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=()
Cache-Control: no-store
Set-Cookie: __Host-sid=abc; HttpOnly; Secure; SameSite=Lax; Domain=example.com; Path=/app
Set-Cookie: __Secure-tok=xyz; HttpOnly; SameSite=Lax; Path=/`);
  assert.ok(bad.findings.some((f) => f.id === 'hdr-cookie-prefix-0' && f.title.includes('__Host-')));
  assert.ok(bad.findings.some((f) => f.id === 'hdr-cookie-prefix-1' && f.title.includes('__Secure-')));

  const good = auditSecurityHeaders(`Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=()
Cache-Control: no-store
Set-Cookie: __Host-sid=abc; HttpOnly; Secure; SameSite=Lax; Path=/
Set-Cookie: __Secure-tok=xyz; HttpOnly; Secure; SameSite=Lax; Path=/`);
  assert.equal(good.findings.filter((f) => f.id.startsWith('hdr-cookie-prefix-')).length, 0);
});

