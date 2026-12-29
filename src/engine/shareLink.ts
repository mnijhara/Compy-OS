/**
 * Shareable report links with no server storage.
 *
 * A redacted summary (domain, grade, score, date, top finding
 * titles/severities only) is encoded into the URL fragment
 * (#report=...), so it never reaches a server. The FNV-1a checksum
 * is an integrity check against accidental corruption/tampering in
 * transit — it is NOT a cryptographic signature and proves nothing
 * about who created the link. Anyone with the link can read it, so
 * never put secrets, cookies, raw headers or snippets in a summary;
 * redactSummary() enforces an allowlist before encoding.
 */
import type { FindingSeverity } from './types';

export interface ShareFinding {
  title: string;
  severity: FindingSeverity;
}

export interface ShareReportSummary {
  domain: string;
  grade: string;
  score: number;
  date: string; // ISO date/datetime the report was produced
  topFindings: ShareFinding[];
}

export interface ParseShareLinkResult {
  ok: boolean;
  summary?: ShareReportSummary;
  expired?: boolean;
  issuedAt?: string;
  expiresAt?: string;
  error?: string;
}

interface SharePayload {
  v: 1;
  iat: number; // issued-at, epoch ms
  exp: number; // expiry, epoch ms
  summary: ShareReportSummary;
  checksum: string;
}

const SEVERITIES: readonly FindingSeverity[] = ['critical', 'high', 'medium', 'low'];
const MAX_FINDINGS = 5;
const MAX_TITLE_LENGTH = 120;
export const DEFAULT_SHARE_TTL_DAYS = 30;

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

function cleanGrade(value: unknown): string {
  if (typeof value !== 'string') return '';
  const grade = value.trim().toUpperCase();
  return /^[A-F][+-]?$/.test(grade) ? grade : '';
}

function cleanScore(value: unknown): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return 0;
  return Math.min(100, Math.max(0, Math.round(n)));
}

function cleanDate(value: unknown): string {
  if (typeof value !== 'string') return '';
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? '' : new Date(parsed).toISOString();
}

function cleanTitle(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value
    .replace(/\b(?:bearer|token|secret|password|api[_-]?key)\b\s*[:=]?\s*\S+/gi, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_TITLE_LENGTH);
}

function cleanFindings(value: unknown): ShareFinding[] {
  if (!Array.isArray(value)) return [];
  const findings: ShareFinding[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const title = cleanTitle(item.title);
    const severity = SEVERITIES.includes(item.severity as FindingSeverity)
      ? (item.severity as FindingSeverity)
      : null;
    if (!title || !severity) continue;
    findings.push({ title, severity });
    if (findings.length >= MAX_FINDINGS) break;
  }
  return findings;
}

/**
 * Allowlist-redact arbitrary input into a shareable summary.
 * Every field not explicitly allowed (secrets, cookies, raw
 * headers, snippets, file paths, emails, ...) is dropped.
 */
export function redactSummary(input: unknown): ShareReportSummary {
  const source = isRecord(input) ? input : {};
  return {
    domain: cleanDomain(source.domain),
    grade: cleanGrade(source.grade),
    score: cleanScore(source.score),
    date: cleanDate(source.date),
    topFindings: cleanFindings(source.topFindings),
  };
}

/** FNV-1a 32-bit integrity checksum (not a signature). */
export function shareChecksum(text: string): string {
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

function canonicalPayload(payload: Omit<SharePayload, 'checksum'>): string {
  return JSON.stringify({
    v: payload.v,
    iat: payload.iat,
    exp: payload.exp,
    summary: payload.summary,
  });
}

/**
 * Build a shareable link: `${baseUrl}#report=<base64url>`.
 * The summary is redacted first; ttlDays defaults to 30.
 */
export function buildShareLink(
  baseUrl: string,
  summary: unknown,
  ttlDays: number = DEFAULT_SHARE_TTL_DAYS,
  nowMs: number = Date.now()
): string {
  const ttl = Number.isFinite(ttlDays) ? ttlDays : DEFAULT_SHARE_TTL_DAYS;
  const unsigned: Omit<SharePayload, 'checksum'> = {
    v: 1,
    iat: nowMs,
    exp: nowMs + ttl * 24 * 60 * 60 * 1000,
    summary: redactSummary(summary),
  };
  const payload: SharePayload = {
    ...unsigned,
    checksum: shareChecksum(canonicalPayload(unsigned)),
  };
  const base = baseUrl.split('#')[0];
  return `${base}#report=${base64UrlEncode(JSON.stringify(payload))}`;
}

/**
 * Parse a full share URL or just its hash fragment.
 * Returns ok:false with expired:true for expired links (summary is
 * still returned so the UI can explain what expired), and
 * ok:false with an error for malformed or tampered links.
 */
export function parseShareLink(
  urlOrHash: string,
  nowMs: number = Date.now()
): ParseShareLinkResult {
  const match = /(?:^|[#?&])report=([A-Za-z0-9_-]+)/.exec(urlOrHash ?? '');
  if (!match) return { ok: false, error: 'No report data found in link.' };

  let parsed: unknown;
  try {
    parsed = JSON.parse(base64UrlDecode(match[1]));
  } catch {
    return { ok: false, error: 'Report link is malformed.' };
  }
  if (!isRecord(parsed) || parsed.v !== 1) {
    return { ok: false, error: 'Unsupported report link version.' };
  }
  const { iat, exp, checksum } = parsed;
  if (
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    typeof checksum !== 'string' ||
    !isRecord(parsed.summary)
  ) {
    return { ok: false, error: 'Report link is malformed.' };
  }

  const summary = redactSummary(parsed.summary);
  const expected = shareChecksum(
    canonicalPayload({ v: 1, iat, exp, summary })
  );
  if (expected !== checksum) {
    return { ok: false, error: 'Report link failed its integrity check (tampered or corrupted).' };
  }

  const issuedAt = new Date(iat).toISOString();
  const expiresAt = new Date(exp).toISOString();
  if (nowMs > exp) {
    return { ok: false, expired: true, summary, issuedAt, expiresAt, error: 'This report link has expired.' };
  }
  return { ok: true, expired: false, summary, issuedAt, expiresAt };
}
