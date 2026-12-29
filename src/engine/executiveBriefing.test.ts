import test from 'node:test';
import assert from 'node:assert/strict';
import { buildExecutiveBriefingHtml, escapeHtml } from './executiveBriefing';

const BASE = {
  domain: 'example.in',
  grade: 'D',
  score: 44,
  scannedAt: '2026-12-29T10:00:00.000Z',
  findings: [
    { title: 'No DMARC record', severity: 'high', fix: 'Add a DMARC TXT record.' },
    { title: 'No SPF record', severity: 'high' },
  ],
  certDaysRemaining: 26,
};

test('briefing contains header, grade, score, cert and evidence note', () => {
  const html = buildExecutiveBriefingHtml(BASE);
  assert.match(html, /Comply<span> OS<\/span>/);
  assert.match(html, /example\.in/);
  assert.match(html, /<b>D<\/b>/);
  assert.match(html, /44/);
  assert.match(html, /26 days/);
  assert.match(html, /DPDP Act Rule 6/);
  assert.match(html, /Scope and limitations/);
  assert.match(html, /@page \{ size: A4/);
});

test('briefing escapes hostile strings (XSS-safe)', () => {
  const html = buildExecutiveBriefingHtml({
    ...BASE,
    domain: '<script>alert(1)</script>',
    findings: [{ title: '"><img src=x onerror=alert(2)>', severity: 'high', fix: "a & b 'quoted'" }],
  });
  assert.doesNotMatch(html, /<script>alert/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /&amp; b &#39;quoted&#39;/);
  assert.equal(escapeHtml('<a href="x">'), '&lt;a href=&quot;x&quot;&gt;');
});

test('briefing caps fixes at top 5, most severe first', () => {
  const findings = [
    ...Array.from({ length: 4 }, (_, i) => ({ title: `Low ${i}`, severity: 'low' })),
    { title: 'Critical one', severity: 'critical' },
    { title: 'High one', severity: 'high' },
    { title: 'Medium one', severity: 'medium' },
  ];
  const html = buildExecutiveBriefingHtml({ ...BASE, findings });
  assert.equal((html.match(/<li>/g) ?? []).length, 5);
  assert.ok(html.indexOf('Critical one') < html.indexOf('High one'));
  assert.ok(html.indexOf('High one') < html.indexOf('Medium one'));
});

test('briefing handles empty findings and missing cert', () => {
  const html = buildExecutiveBriefingHtml({ ...BASE, grade: 'A', score: 98, findings: [], certDaysRemaining: null });
  assert.match(html, /No issues found/);
  assert.match(html, /No findings/);
  assert.match(html, /Not checked/);
});
