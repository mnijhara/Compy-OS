/**
 * Vendor fix links with no server storage and no vendor login.
 *
 * The IT head assigns one finding to the vendor who owns it; the
 * assignment (domain, finding, exact fix record, remediation) is
 * encoded into the URL fragment (#vendor=...), so it never reaches
 * a server. The FNV-1a checksum is an integrity check against
 * accidental corruption/tampering in transit — it is NOT a
 * cryptographic signature and proves nothing about who created the
 * link. Anyone with the link can read it, so never put secrets,
 * cookies, raw headers or credentials in an assignment;
 * redactAssignment() enforces an allowlist before encoding.
 *
 * A fix is closed only when a rescan confirms it: the local status
 * store tracks assigned -> vendor-done -> confirmed | still-open
 * on the IT head's own machine (localStorage), nothing is uploaded.
 */
import type { FindingSeverity } from './types';

export interface VendorFixAssignment {
  domain: string;
  findingId: string;
  title: string;
  severity: FindingSeverity;
  fixRecord?: string; // exact copyable record/header, e.g. DNS TXT value
  remediation: string;
  vendorName?: string;
  assignedBy?: string;
  dueDate?: string; // ISO date/datetime
}

export interface ParseVendorFixLinkResult {
  valid: boolean;
  expired: boolean;
  assignment?: VendorFixAssignment;
  issuedAt?: string;
  expiresAt?: string;
  error?: string;
}

export type FixStatus = 'assigned' | 'vendor-done' | 'confirmed' | 'still-open';

export interface FixAssignmentRecord {
  id: string;
  assignment: VendorFixAssignment;
  status: FixStatus;
  createdAt: string; // ISO
  updatedAt: string; // ISO
}

interface VendorPayload {
  v: 1;
  iat: number; // issued-at, epoch ms
  exp: number; // expiry, epoch ms
  assignment: VendorFixAssignment;
  checksum: string;
}

const SEVERITIES: readonly FindingSeverity[] = ['critical', 'high', 'medium', 'low'];
const STATUSES: readonly FixStatus[] = ['assigned', 'vendor-done', 'confirmed', 'still-open'];
export const DEFAULT_VENDOR_TTL_DAYS = 14;
export const FIX_ASSIGNMENTS_STORAGE_KEY = 'complyos:fix-assignments';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function cleanDomain(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/[^a-z0-9.-]/g, '')
    .slice(0, 253);
}

function cleanText(value: unknown, maxLength: number): string {
  if (typeof value !== 'string') return '';
  return value
    .replace(/\b(?:bearer|token|secret|password|api[_-]?key)\b\s*[:=]?\s*\S+/gi, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function cleanOptionalText(value: unknown, maxLength: number): string | undefined {
  const cleaned = cleanText(value, maxLength);
  return cleaned ? cleaned : undefined;
}

function cleanDate(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
}

/**
 * Allowlist-redact arbitrary input into a vendor assignment.
 * Every field not explicitly allowed (secrets, cookies, raw
 * headers, credentials, ...) is dropped.
 */
export function redactAssignment(input: unknown): VendorFixAssignment {
  const source = isRecord(input) ? input : {};
  const severity = SEVERITIES.includes(source.severity as FindingSeverity)
    ? (source.severity as FindingSeverity)
    : 'medium';
  const assignment: VendorFixAssignment = {
    domain: cleanDomain(source.domain),
    findingId: cleanText(source.findingId, 80),
    title: cleanText(source.title, 160),
    severity,
    remediation: cleanText(source.remediation, 1000),
  };
  const fixRecord = cleanOptionalText(source.fixRecord, 500);
  if (fixRecord) assignment.fixRecord = fixRecord;
  const vendorName = cleanOptionalText(source.vendorName, 120);
  if (vendorName) assignment.vendorName = vendorName;
  const assignedBy = cleanOptionalText(source.assignedBy, 120);
  if (assignedBy) assignment.assignedBy = assignedBy;
  const dueDate = cleanDate(source.dueDate);
  if (dueDate) assignment.dueDate = dueDate;
  return assignment;
}

/** FNV-1a 32-bit integrity checksum (not a signature). */
export function vendorChecksum(text: string): string {
  let hash = 0x811c9dc5;
  const bytes = new TextEncoder().encode(text);
  for (const byte of bytes) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function base64UrlEncode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(encoded: string): string {
  const base64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function canonicalPayload(payload: Omit<VendorPayload, 'checksum'>): string {
  return JSON.stringify({
    v: payload.v,
    iat: payload.iat,
    exp: payload.exp,
    assignment: payload.assignment,
  });
}

/**
 * Build a vendor fix link: `${baseUrl}#vendor=<base64url>`.
 * The assignment is redacted first; daysValid defaults to 14.
 * The vendor needs no account — opening the link is the whole flow.
 */
export function buildVendorFixLink(
  baseUrl: string,
  assignment: VendorFixAssignment,
  daysValid: number = DEFAULT_VENDOR_TTL_DAYS,
  nowMs: number = Date.now()
): string {
  const ttl = Number.isFinite(daysValid) ? daysValid : DEFAULT_VENDOR_TTL_DAYS;
  const unsigned: Omit<VendorPayload, 'checksum'> = {
    v: 1,
    iat: nowMs,
    exp: nowMs + ttl * 24 * 60 * 60 * 1000,
    assignment: redactAssignment(assignment),
  };
  const payload: VendorPayload = {
    ...unsigned,
    checksum: vendorChecksum(canonicalPayload(unsigned)),
  };
  const base = baseUrl.split('#')[0];
  return `${base}#vendor=${base64UrlEncode(JSON.stringify(payload))}`;
}

/**
 * Parse a full vendor fix URL or just its hash fragment.
 * Returns valid:false with expired:true for expired links
 * (assignment is still returned so the UI can explain what
 * expired), and valid:false with an error for malformed or
 * tampered links.
 */
export function parseVendorFixLink(
  urlOrHash: string,
  nowMs: number = Date.now()
): ParseVendorFixLinkResult {
  const match = /(?:^|[#?&])vendor=([A-Za-z0-9_-]+)/.exec(urlOrHash ?? '');
  if (!match) return { valid: false, expired: false, error: 'No vendor fix data found in link.' };

  let parsed: unknown;
  try {
    parsed = JSON.parse(base64UrlDecode(match[1]));
  } catch {
    return { valid: false, expired: false, error: 'Vendor fix link is malformed.' };
  }
  if (!isRecord(parsed) || parsed.v !== 1) {
    return { valid: false, expired: false, error: 'Unsupported vendor fix link version.' };
  }
  const { iat, exp, checksum } = parsed;
  if (
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    typeof checksum !== 'string' ||
    !isRecord(parsed.assignment)
  ) {
    return { valid: false, expired: false, error: 'Vendor fix link is malformed.' };
  }

  const assignment = redactAssignment(parsed.assignment);
  const expected = vendorChecksum(canonicalPayload({ v: 1, iat, exp, assignment }));
  if (expected !== checksum) {
    return {
      valid: false,
      expired: false,
      error: 'Vendor fix link failed its integrity check (tampered or corrupted).',
    };
  }

  const issuedAt = new Date(iat).toISOString();
  const expiresAt = new Date(exp).toISOString();
  if (nowMs > exp) {
    return {
      valid: false,
      expired: true,
      assignment,
      issuedAt,
      expiresAt,
      error: 'This vendor fix link has expired. Ask for a fresh link.',
    };
  }
  return { valid: true, expired: false, assignment, issuedAt, expiresAt };
}

/* ------------------------------------------------------------------ */
/* Local status store (IT head's machine only, nothing uploaded)       */
/* ------------------------------------------------------------------ */

function storage(): Storage | null {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return null;
    return window.localStorage;
  } catch {
    return null; // private mode / blocked storage
  }
}

function cleanRecord(value: unknown): FixAssignmentRecord | null {
  if (!isRecord(value)) return null;
  const id = cleanText(value.id, 120);
  if (!id || !isRecord(value.assignment)) return null;
  const status = STATUSES.includes(value.status as FixStatus)
    ? (value.status as FixStatus)
    : 'assigned';
  const createdAt = cleanDate(value.createdAt) ?? new Date(0).toISOString();
  const updatedAt = cleanDate(value.updatedAt) ?? createdAt;
  return { id, assignment: redactAssignment(value.assignment), status, createdAt, updatedAt };
}

/** All locally stored fix assignments, newest first. [] outside a browser. */
export function loadFixAssignments(): FixAssignmentRecord[] {
  const store = storage();
  if (!store) return [];
  try {
    const raw = store.getItem(FIX_ASSIGNMENTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map(cleanRecord)
      .filter((r): r is FixAssignmentRecord => r !== null)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  } catch {
    return [];
  }
}

function persist(records: FixAssignmentRecord[]): void {
  const store = storage();
  if (!store) return;
  try {
    store.setItem(FIX_ASSIGNMENTS_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Quota/private-mode failure: tracking is best-effort, never throw.
  }
}

/**
 * Insert or replace one assignment record (matched by id).
 * Returns the stored record; a no-op outside a browser.
 */
export function saveFixAssignment(record: FixAssignmentRecord): FixAssignmentRecord {
  const cleaned = cleanRecord(record) ?? record;
  const records = loadFixAssignments().filter((r) => r.id !== cleaned.id);
  records.unshift(cleaned);
  persist(records);
  return cleaned;
}

/**
 * Move one assignment to a new status. A fix is closed only when
 * a rescan confirms it — callers pass 'confirmed' or 'still-open'
 * after rescanning, never on the vendor's word alone.
 * Returns the updated record, or null if the id is unknown.
 */
export function updateFixStatus(id: string, status: FixStatus): FixAssignmentRecord | null {
  const records = loadFixAssignments();
  const index = records.findIndex((r) => r.id === id);
  if (index === -1) return null;
  const updated: FixAssignmentRecord = {
    ...records[index],
    status,
    updatedAt: new Date().toISOString(),
  };
  records[index] = updated;
  persist(records);
  return updated;
}
