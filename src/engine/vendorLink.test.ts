import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildVendorFixLink,
  loadFixAssignments,
  parseVendorFixLink,
  saveFixAssignment,
  updateFixStatus,
  type VendorFixAssignment,
} from './vendorLink';

const NOW = Date.parse('2026-12-30T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const ASSIGNMENT: VendorFixAssignment = {
  domain: 'Example.COM',
  findingId: 'dns-dmarc-missing',
  title: 'No DMARC record',
  severity: 'high',
  fixRecord: '_dmarc.example.com TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"',
  remediation: 'Add this DNS TXT record, then tighten to p=reject after two weeks of reports.',
  vendorName: 'Web vendor',
  assignedBy: 'IT head',
  dueDate: '2027-01-06T00:00:00.000Z',
};

test('vendor fix link round-trips an assignment via URL fragment', () => {
  const link = buildVendorFixLink('https://complyos.online/', ASSIGNMENT, 14, NOW);
  assert.match(link, /^https:\/\/complyos\.online\/#vendor=[A-Za-z0-9_-]+$/);
  const parsed = parseVendorFixLink(link, NOW + 1000);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.expired, false);
  assert.deepEqual(parsed.assignment, { ...ASSIGNMENT, domain: 'example.com' });
  // Hash-only input also parses.
  assert.equal(parseVendorFixLink(link.slice(link.indexOf('#')), NOW).valid, true);
});

test('vendor fix link expires after its TTL (default 14 days)', () => {
  const link = buildVendorFixLink('https://complyos.online/', ASSIGNMENT, undefined, NOW);
  assert.equal(parseVendorFixLink(link, NOW + 13 * DAY).valid, true);
  const expired = parseVendorFixLink(link, NOW + 15 * DAY);
  assert.equal(expired.valid, false);
  assert.equal(expired.expired, true);
  // Assignment is still returned so the UI can explain what expired.
  assert.equal(expired.assignment?.findingId, 'dns-dmarc-missing');
});

test('tampered vendor fix link fails its integrity check', () => {
  const link = buildVendorFixLink('https://complyos.online/', ASSIGNMENT, 14, NOW);
  const encoded = link.split('#vendor=')[1];
  // Flip one character in the middle of the payload.
  const mid = Math.floor(encoded.length / 2);
  const flipped = encoded[mid] === 'A' ? 'B' : 'A';
  const tampered = `https://complyos.online/#vendor=${encoded.slice(0, mid)}${flipped}${encoded.slice(mid + 1)}`;
  const parsed = parseVendorFixLink(tampered, NOW);
  assert.equal(parsed.valid, false);
  assert.equal(parsed.expired, false);
  assert.equal(parsed.assignment, undefined);
  // Garbage and missing data are invalid, never throw.
  assert.equal(parseVendorFixLink('https://complyos.online/', NOW).valid, false);
  assert.equal(parseVendorFixLink('#vendor=not-base64-json!!!', NOW).valid, false);
  assert.equal(parseVendorFixLink('', NOW).valid, false);
});

test('unicode vendor name survives the round-trip', () => {
  const assignment: VendorFixAssignment = {
    ...ASSIGNMENT,
    vendorName: 'शर्मा वेब सॉल्यूशंस — Café ☕',
    assignedBy: 'José IT',
  };
  const link = buildVendorFixLink('https://complyos.online/', assignment, 14, NOW);
  const parsed = parseVendorFixLink(link, NOW);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.assignment?.vendorName, 'शर्मा वेब सॉल्यूशंस — Café ☕');
  assert.equal(parsed.assignment?.assignedBy, 'José IT');
});

test('local status store is a safe no-op outside a browser', () => {
  // Node test environment has no window/localStorage.
  assert.deepEqual(loadFixAssignments(), []);
  const record = {
    id: 'fix-1',
    assignment: ASSIGNMENT,
    status: 'assigned' as const,
    createdAt: '2026-12-30T12:00:00.000Z',
    updatedAt: '2026-12-30T12:00:00.000Z',
  };
  assert.equal(saveFixAssignment(record).id, 'fix-1');
  assert.deepEqual(loadFixAssignments(), []);
  assert.equal(updateFixStatus('fix-1', 'vendor-done'), null);
});
