import test from 'node:test';
import assert from 'node:assert/strict';
import { buildShareLink, parseShareLink, redactSummary } from './shareLink';

const NOW = Date.parse('2026-12-29T12:00:00.000Z');
const SUMMARY = {
  domain: 'Example.COM',
  grade: 'c',
  score: 71.4,
  date: '2026-12-29T10:00:00.000Z',
  topFindings: [
    { title: 'DMARC is monitor-only', severity: 'high' },
    { title: 'Certificate expires in 23 days', severity: 'medium' },
  ],
};

test('share link round-trips a redacted summary via URL fragment', () => {
  const link = buildShareLink('https://complyos.online/', SUMMARY, 30, NOW);
  assert.match(link, /^https:\/\/complyos\.online\/#report=[A-Za-z0-9_-]+$/);
  const parsed = parseShareLink(link, NOW + 1000);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.expired, false);
  assert.deepEqual(parsed.summary, {
    domain: 'example.com',
    grade: 'C',
    score: 71,
    date: '2026-12-29T10:00:00.000Z',
    topFindings: SUMMARY.topFindings,
  });
  // Hash-only input also parses.
  assert.equal(parseShareLink(link.slice(link.indexOf('#')), NOW).ok, true);
});

test('share link expires after its TTL (default 30 days)', () => {
  const link = buildShareLink('https://complyos.online/', SUMMARY, undefined, NOW);
  const day = 24 * 60 * 60 * 1000;
  assert.equal(parseShareLink(link, NOW + 29 * day).ok, true);
  const expired = parseShareLink(link, NOW + 31 * day);
  assert.equal(expired.ok, false);
  assert.equal(expired.expired, true);
  assert.equal(expired.summary?.domain, 'example.com');
});

test('tampered share link fails the integrity check', () => {
  const link = buildShareLink('https://complyos.online/', SUMMARY, 30, NOW);
  const encoded = link.split('#report=')[1];
  const payload = JSON.parse(
    Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')
  );
  payload.summary.grade = 'A';
  payload.summary.score = 100;
  const forged =
    'https://complyos.online/#report=' +
    Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const parsed = parseShareLink(forged, NOW);
  assert.equal(parsed.ok, false);
  assert.match(parsed.error ?? '', /integrity/);
  assert.equal(parseShareLink('https://complyos.online/#report=!!!', NOW).ok, false);
  assert.equal(parseShareLink('https://complyos.online/', NOW).ok, false);
});

test('redactSummary strips everything outside the allowlist', () => {
  const dirty = {
    ...SUMMARY,
    domain: 'https://example.com/admin?token=abc',
    cookies: 'session=supersecret',
    rawHeaders: { authorization: 'Bearer supersecret' },
    apiKey: 'sk_live_supersecret',
    email: 'owner@example.com',
    topFindings: [
      { title: 'Hardcoded secret token=supersecretvalue', severity: 'critical', snippet: 'const k = "supersecret"' },
      { title: 'Bad severity dropped', severity: 'urgent' },
      ...Array.from({ length: 8 }, (_, i) => ({ title: `Finding ${i}`, severity: 'low' })),
    ],
  };
  const redacted = redactSummary(dirty);
  assert.equal(redacted.domain, 'example.com');
  assert.equal(redacted.topFindings.length, 5);
  assert.ok(!JSON.stringify(redacted).includes('supersecret'));
  assert.ok(!('cookies' in redacted) && !('rawHeaders' in redacted) && !('apiKey' in redacted));

  const link = buildShareLink('https://complyos.online/', dirty, 30, NOW);
  const decoded = Buffer.from(link.split('#report=')[1], 'base64url').toString('utf8');
  assert.ok(!decoded.includes('supersecret'));
  assert.ok(!decoded.includes('owner@example.com'));
});
