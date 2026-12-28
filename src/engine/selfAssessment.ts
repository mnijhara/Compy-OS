import type { AuditFinding, AuditReport, FindingSeverity } from './types';

export type ReviewStatus = 'unreviewed' | 'verified' | 'needs_fix' | 'na';

export interface ScopeCharter {
  targetName: string;
  environment: 'Local' | 'Staging' | 'Internal QA' | 'Authorized Production';
  ownerEmail: string;
  scopeNotes: string;
  authorizedConfirmed: boolean;
  updatedAt: string;
}

export interface HeaderAuditFinding {
  id: string;
  header: string;
  severity: FindingSeverity;
  status: 'missing' | 'weak' | 'disclosure';
  title: string;
  observed: string;
  impact: string;
  remediation: string;
  recommendedHeader: string;
}

export interface HeaderAuditResult {
  parsedHeaderCount: number;
  cookieCount: number;
  findings: HeaderAuditFinding[];
  passedChecks: string[];
  bySeverity: Record<FindingSeverity, number>;
}

export interface SecurityReviewControl {
  id: string;
  standard: string;
  category: string;
  title: string;
  checkObjective: string;
  remediationGuidance: string;
  relatedRuleIds: string[];
}

export interface ChecklistEntryState {
  status: ReviewStatus;
  notes: string;
  updatedAt: string;
}

export type ChecklistStateMap = Record<string, ChecklistEntryState>;

export const DEFAULT_SCOPE_CHARTER: ScopeCharter = {
  targetName: 'Payments Web Portal (Staging)',
  environment: 'Staging',
  ownerEmail: '',
  scopeNotes: 'Configuration review, HTTP header hardening, and authorized OWASP checklist verification. No live destructive testing.',
  authorizedConfirmed: false,
  updatedAt: new Date().toISOString(),
};

export const SAMPLE_WEAK_HEADERS = `HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: Express
Content-Type: text/html; charset=utf-8
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Set-Cookie: session_id=redacted_sample_value; Path=/
Cache-Control: no-store`;

export const SAMPLE_HARDENED_HEADERS = `HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Set-Cookie: session_id=redacted_sample_value; Path=/; HttpOnly; Secure; SameSite=Lax
Cache-Control: no-store`;

export const SECURITY_REVIEW_CONTROLS: SecurityReviewControl[] = [
  {
    id: 'CHK-01',
    standard: 'OWASP A01',
    category: 'Access Control',
    title: 'Server-side authorization on every endpoint',
    checkObjective:
      'Confirm every state-changing and data-reading route enforces tenant ownership and role checks on the server rather than relying on hidden UI controls.',
    remediationGuidance:
      'Use deny-by-default authorization middleware verifying the authenticated principal owns the requested record before reading or mutating data.',
    relatedRuleIds: ['SEC-008', 'SEC-011', 'SEC-012', 'SEC-016', 'SEC-019', 'SEC-020'],
  },
  {
    id: 'CHK-02',
    standard: 'OWASP A02',
    category: 'Cryptography & TLS',
    title: 'Strong TLS verification and modern hashing',
    checkObjective:
      'Verify outbound service calls validate certificates strictly, secrets come from runtime vaults, and passwords/tokens use modern cryptographic primitives.',
    remediationGuidance:
      'Enforce rejectUnauthorized: true, load keys from environment/secrets managers, use Argon2id/scrypt/bcrypt for passwords, and CSPRNG tokens.',
    relatedRuleIds: ['SEC-001', 'SEC-003', 'SEC-007', 'SEC-014', 'SEC-018'],
  },
  {
    id: 'CHK-03',
    standard: 'OWASP A03',
    category: 'Input Validation',
    title: 'Parameterized queries & safe rendering',
    checkObjective:
      'Confirm database access uses bound parameters, dynamic HTML sinks are sanitized or eliminated, and shell/dynamic code execution APIs are avoided.',
    remediationGuidance:
      'Use prepared SQL statements, framework auto-escaping (or DOMPurify allowlist sanitization), and execFile/spawn argument arrays with shell: false.',
    relatedRuleIds: ['SEC-002', 'SEC-004', 'SEC-005', 'SEC-017', 'SEC-021'],
  },
  {
    id: 'CHK-04',
    standard: 'OWASP A05',
    category: 'Headers & CORS',
    title: 'Strict CORS allowlist & browser defense headers',
    checkObjective:
      'Confirm cross-origin policies never pair wildcard origins with credentials and responses include CSP, HSTS, nosniff, and clickjacking protections.',
    remediationGuidance:
      'Validate CORS origins against an explicit allowlist and verify responses in the Header Hardening Analyzer above.',
    relatedRuleIds: ['SEC-006'],
  },
  {
    id: 'CHK-05',
    standard: 'OWASP A06',
    category: 'Supply Chain',
    title: 'Pinned dependencies & least-privilege containers',
    checkObjective:
      'Verify package dependencies, container base images, and CI install steps use pinned versions/digests and run workloads as non-root users.',
    remediationGuidance:
      'Replace floating "latest" tags with exact versions or sha256 digests and declare a dedicated non-root USER in Dockerfiles.',
    relatedRuleIds: ['SEC-009', 'SEC-010', 'SEC-019'],
  },
  {
    id: 'CHK-06',
    standard: 'OWASP A07',
    category: 'Auth & Sessions',
    title: 'Hardened session cookies & token expiry',
    checkObjective:
      'Verify session cookies set HttpOnly, Secure, and SameSite attributes, enforce idle/absolute expiration, and invalidate tokens on sign-out or password reset.',
    remediationGuidance:
      'Set HttpOnly, Secure, and SameSite=Lax/Strict on session cookies and rotate session identifiers upon authentication state changes.',
    relatedRuleIds: ['SEC-007', 'SEC-013', 'SEC-014'],
  },
  {
    id: 'CHK-07',
    standard: 'OWASP A09',
    category: 'Logging & Detection',
    title: 'No swallowed errors & actionable audit logs',
    checkObjective:
      'Confirm failures are never silently dropped in empty catch blocks and security-relevant events (auth changes, denials, webhook failures) emit structured logs.',
    remediationGuidance:
      'Emit structured error context without logging credentials or PII, and route failed asynchronous jobs to retry/dead-letter queues.',
    relatedRuleIds: ['REL-006', 'SEC-015'],
  },
  {
    id: 'CHK-08',
    standard: 'Resilience / API4',
    category: 'Availability & Timeouts',
    title: 'Bounded timeouts, pagination, and retry caps',
    checkObjective:
      'Verify external HTTP calls define explicit timeouts, queries enforce pagination limits, async I/O replaces sync blocking, and retries use bounded backoff.',
    remediationGuidance:
      'Attach AbortSignal.timeout(ms) on outbound requests, cap LIMIT/take sizes, use fs/promises, and implement max retry counts with jittered backoff.',
    relatedRuleIds: ['REL-001', 'REL-002', 'REL-005', 'REL-008', 'REL-009', 'REL-010', 'REL-011', 'REL-013', 'REL-014', 'REL-015'],
  },
  {
    id: 'CHK-09',
    standard: 'EU DORA Art. 9',
    category: 'Redundancy & Failover',
    title: 'Multi-replica availability & health probes',
    checkObjective:
      'Confirm production workloads run multiple replicas with readiness/liveness probes, resource limits, and configurable multi-region endpoints.',
    remediationGuidance:
      'Set replicas >= 2, add readiness/liveness probes and CPU/memory limits, and externalize regional service URLs for failover.',
    relatedRuleIds: ['REL-003', 'REL-007'],
  },
  {
    id: 'CHK-10',
    standard: 'SOC 2 CC8.1',
    category: 'Safe Rollouts',
    title: 'Reversible database migrations & rollback plan',
    checkObjective:
      'Verify every feature rollout avoids destructive schema drops during live traffic and maintains a tested rollback procedure.',
    remediationGuidance:
      'Adopt expand-and-contract migrations: deprecate reads/writes in release N and remove unused columns only in release N+1.',
    relatedRuleIds: ['REL-004', 'REL-012'],
  },
];

/**
 * Parses pasted raw HTTP response headers locally without making any network request.
 */
export function parseRawHeaders(raw: string): Record<string, string[]> {
  const map: Record<string, string[]> = {};
  const lines = raw.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Skip HTTP status line (e.g., "HTTP/1.1 200 OK") or comment lines
    if (/^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(trimmed) || trimmed.startsWith('#')) {
      continue;
    }
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (!key) continue;
    if (!map[key]) map[key] = [];
    map[key].push(value);
  }

  return map;
}

/**
 * Performs purely defensive configuration auditing on pasted HTTP response headers.
 */
export function auditSecurityHeaders(rawHeaders: string): HeaderAuditResult {
  const headers = parseRawHeaders(rawHeaders);
  const findings: HeaderAuditFinding[] = [];
  const passedChecks: string[] = [];

  const getFirst = (name: string): string | undefined => headers[name.toLowerCase()]?.[0];
  const parsedHeaderCount = Object.keys(headers).length;

  if (parsedHeaderCount === 0) {
    return {
      parsedHeaderCount: 0,
      cookieCount: 0,
      findings: [],
      passedChecks: [],
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    };
  }

  // 1. Strict-Transport-Security (HSTS)
  const hsts = getFirst('strict-transport-security');
  if (!hsts) {
    findings.push({
      id: 'hdr-hsts-missing',
      header: 'Strict-Transport-Security',
      severity: 'high',
      status: 'missing',
      title: 'HSTS header missing',
      observed: 'Not present',
      impact: 'Users visiting over plain HTTP may be exposed to downgrade interception before HTTPS redirection.',
      remediation: 'Enable Strict-Transport-Security on HTTPS responses with at least a one-year max-age.',
      recommendedHeader: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
    });
  } else {
    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge < 15552000) {
      findings.push({
        id: 'hdr-hsts-weak',
        header: 'Strict-Transport-Security',
        severity: 'medium',
        status: 'weak',
        title: 'HSTS max-age below recommended minimum (180 days)',
        observed: hsts,
        impact: 'Short HSTS durations weaken downgrade protection for returning visitors.',
        remediation: 'Increase max-age to at least 15552000 seconds (ideally 31536000) and includeSubDomains.',
        recommendedHeader: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      });
    } else if (!/includeSubDomains/i.test(hsts)) {
      findings.push({
        id: 'hdr-hsts-subdomains',
        header: 'Strict-Transport-Security',
        severity: 'low',
        status: 'weak',
        title: 'HSTS omits includeSubDomains directive',
        observed: hsts,
        impact: 'Subdomains may still be reachable over plaintext HTTP before redirects occur.',
        remediation: 'Add includeSubDomains to protect every subdomain under this origin.',
        recommendedHeader: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      });
    } else {
      passedChecks.push('HSTS enforced with strong max-age and includeSubDomains');
    }
  }

  // 2. Content-Security-Policy (CSP)
  const csp = getFirst('content-security-policy');
  if (!csp) {
    findings.push({
      id: 'hdr-csp-missing',
      header: 'Content-Security-Policy',
      severity: 'high',
      status: 'missing',
      title: 'Content-Security-Policy header missing',
      observed: 'Not present',
      impact: 'Without a restrictive CSP, browsers cannot block unauthorized inline scripts or unexpected third-party origins.',
      remediation: 'Deploy a baseline CSP starting in Report-Only mode, then enforce default-src, script-src, and frame-ancestors.',
      recommendedHeader: "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
    });
  } else if (/'unsafe-inline'|'unsafe-eval'/i.test(csp)) {
    findings.push({
      id: 'hdr-csp-weak',
      header: 'Content-Security-Policy',
      severity: 'medium',
      status: 'weak',
      title: "CSP permits 'unsafe-inline' or 'unsafe-eval'",
      observed: csp.slice(0, 140),
      impact: 'Weak script directives reduce CSP protection against script injection defects.',
      remediation: "Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or strict hashes where possible.",
      recommendedHeader: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
    });
  } else {
    passedChecks.push('Content-Security-Policy configured without unsafe script directives');
  }

  // 3. X-Content-Type-Options
  const xcto = getFirst('x-content-type-options');
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'hdr-xcto',
      header: 'X-Content-Type-Options',
      severity: 'medium',
      status: xcto ? 'weak' : 'missing',
      title: 'X-Content-Type-Options not set to nosniff',
      observed: xcto ?? 'Not present',
      impact: 'Browsers may MIME-sniff untrusted responses into executable content types.',
      remediation: 'Return X-Content-Type-Options: nosniff on all HTTP responses.',
      recommendedHeader: 'X-Content-Type-Options: nosniff',
    });
  } else {
    passedChecks.push('MIME-type sniffing blocked (nosniff)');
  }

  // 4. Clickjacking protection (frame-ancestors or X-Frame-Options)
  const xfo = getFirst('x-frame-options');
  const hasFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));
  if (!hasFrameAncestors && (!xfo || !/^(deny|sameorigin)$/i.test(xfo.trim()))) {
    findings.push({
      id: 'hdr-framing',
      header: 'X-Frame-Options / frame-ancestors',
      severity: 'medium',
      status: xfo ? 'weak' : 'missing',
      title: 'Clickjacking framing protection missing',
      observed: xfo ?? 'Not present',
      impact: 'External pages could embed sensitive authenticated screens inside an invisible frame.',
      remediation: "Set CSP frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY.",
      recommendedHeader: 'X-Frame-Options: DENY',
    });
  } else {
    passedChecks.push('Clickjacking protection active (frame-ancestors or X-Frame-Options)');
  }

  // 5. Referrer-Policy
  const referrerPolicy = getFirst('referrer-policy');
  if (!referrerPolicy) {
    findings.push({
      id: 'hdr-referrer',
      header: 'Referrer-Policy',
      severity: 'low',
      status: 'missing',
      title: 'Referrer-Policy header missing',
      observed: 'Not present',
      impact: 'Internal URL paths or identifiers may be leaked to external origins when users follow outbound links.',
      remediation: 'Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
      recommendedHeader: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  } else {
    passedChecks.push(`Referrer-Policy set (${referrerPolicy})`);
  }

  // 6. Permissions-Policy
  const permissionsPolicy = getFirst('permissions-policy');
  if (!permissionsPolicy) {
    findings.push({
      id: 'hdr-permissions',
      header: 'Permissions-Policy',
      severity: 'low',
      status: 'missing',
      title: 'Permissions-Policy header missing',
      observed: 'Not present',
      impact: 'Browser hardware capabilities (camera, microphone, geolocation) are not explicitly restricted for embedded contexts.',
      remediation: 'Explicitly disable unused browser features via Permissions-Policy.',
      recommendedHeader: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
    });
  } else {
    passedChecks.push('Permissions-Policy explicitly configured');
  }

  // 7. Permissive CORS check
  const acao = getFirst('access-control-allow-origin');
  const acac = getFirst('access-control-allow-credentials');
  if (acao === '*' && acac?.toLowerCase() === 'true') {
    findings.push({
      id: 'hdr-cors-critical',
      header: 'Access-Control-Allow-Origin',
      severity: 'critical',
      status: 'weak',
      title: 'Wildcard CORS paired with credentials',
      observed: `Origin: ${acao}, Credentials: ${acac}`,
      impact: 'Misconfigured credentialed CORS policies expose authenticated API data to untrusted third-party sites.',
      remediation: 'Return only exact allowlisted origins when Access-Control-Allow-Credentials is true.',
      recommendedHeader: 'Access-Control-Allow-Origin: https://app.yourcompany.com',
    });
  } else if (acao === '*') {
    findings.push({
      id: 'hdr-cors-wildcard',
      header: 'Access-Control-Allow-Origin',
      severity: 'medium',
      status: 'weak',
      title: 'Wildcard Access-Control-Allow-Origin detected',
      observed: acao,
      impact: 'Any external website can read non-credentialed responses from this endpoint.',
      remediation: 'Restrict CORS to trusted origins unless this endpoint is intentionally public.',
      recommendedHeader: 'Access-Control-Allow-Origin: https://app.yourcompany.com',
    });
  } else if (acao) {
    passedChecks.push(`CORS origin restricted (${acao})`);
  }

  // 8. Server / Framework version disclosure
  const serverHeader = getFirst('server');
  if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
    findings.push({
      id: 'hdr-server-version',
      header: 'Server',
      severity: 'low',
      status: 'disclosure',
      title: 'Server header discloses software version',
      observed: serverHeader,
      impact: 'Exact web server versions help external reconnaissance narrow down known configuration issues.',
      remediation: 'Configure reverse proxies to suppress version tokens (e.g., server_tokens off in nginx).',
      recommendedHeader: 'Server: (version omitted)',
    });
  }
  const poweredBy = getFirst('x-powered-by');
  if (poweredBy) {
    findings.push({
      id: 'hdr-powered-by',
      header: 'X-Powered-By',
      severity: 'low',
      status: 'disclosure',
      title: 'X-Powered-By exposes application framework',
      observed: poweredBy,
      impact: 'Revealing the runtime framework assists targeted fingerprinting.',
      remediation: 'Disable X-Powered-By (e.g., app.disable("x-powered-by") in Express).',
      recommendedHeader: '(Remove X-Powered-By header)',
    });
  }

  // 8b. Deprecated X-XSS-Protection and modern Cross-Origin-Opener-Policy
  const xxss = getFirst('x-xss-protection');
  if (xxss && /^1\b/.test(xxss.trim())) {
    findings.push({
      id: 'hdr-xxss-deprecated',
      header: 'X-XSS-Protection',
      severity: 'low',
      status: 'weak',
      title: 'Deprecated X-XSS-Protection header enabled',
      observed: xxss,
      impact: 'Legacy browser XSS auditors can introduce cross-site leak side channels in older engines.',
      remediation: 'Disable the legacy filter (X-XSS-Protection: 0) or remove it and enforce a strict Content-Security-Policy.',
      recommendedHeader: 'X-XSS-Protection: 0',
    });
  }
  const coop = getFirst('cross-origin-opener-policy');
  if (coop && /^same-origin/i.test(coop.trim())) {
    passedChecks.push(`Cross-Origin-Opener-Policy isolated (${coop})`);
  }
  const corp = getFirst('cross-origin-resource-policy');
  if (corp && /^(same-origin|same-site)$/i.test(corp.trim())) {
    passedChecks.push(`Cross-Origin-Resource-Policy restricted (${corp})`);
  }

  // 9. Set-Cookie defensive flags
  const cookies = headers['set-cookie'] ?? [];
  cookies.forEach((cookieLine, idx) => {
    const cookieName = cookieLine.split('=')[0]?.trim() || `cookie_${idx + 1}`;
    const lower = cookieLine.toLowerCase();
    const missingFlags: string[] = [];
    if (!/\bhttponly\b/.test(lower)) missingFlags.push('HttpOnly');
    if (!/\bsecure\b/.test(lower)) missingFlags.push('Secure');
    if (!/\bsamesite=(strict|lax|none)\b/.test(lower)) missingFlags.push('SameSite');

    if (missingFlags.length > 0) {
      findings.push({
        id: `hdr-cookie-${idx}`,
        header: `Set-Cookie (${cookieName})`,
        severity: missingFlags.includes('HttpOnly') || missingFlags.includes('Secure') ? 'high' : 'medium',
        status: 'weak',
        title: `Cookie missing defensive flag${missingFlags.length > 1 ? 's' : ''}: ${missingFlags.join(', ')}`,
        observed: `${cookieName}=<redacted>; ${cookieLine.split(';').slice(1).map((p) => p.trim()).join('; ') || 'no attributes'}`,
        impact: 'Missing HttpOnly exposes cookies to client scripts; missing Secure allows plaintext transmission; missing SameSite weakens CSRF defense.',
        remediation: `Append ${missingFlags.join(', ')} attributes to Set-Cookie for ${cookieName}.`,
        recommendedHeader: `Set-Cookie: ${cookieName}=<value>; Path=/; HttpOnly; Secure; SameSite=Lax`,
      });
    } else {
      passedChecks.push(`Cookie "${cookieName}" sets HttpOnly, Secure, and SameSite`);
    }

    // RFC 6265bis cookie prefix invariants (__Host- and __Secure-)
    const lowerName = cookieName.toLowerCase();
    if (lowerName.startsWith('__host-')) {
      const prefixIssues: string[] = [];
      if (!/\bsecure\b/.test(lower)) prefixIssues.push('must set Secure');
      if (/\bdomain\s*=/i.test(cookieLine)) prefixIssues.push('must NOT set Domain=');
      if (!/\bpath\s*=\s*\/(?:\s*;|$)/i.test(cookieLine)) prefixIssues.push('must set Path=/');
      if (prefixIssues.length > 0) {
        findings.push({
          id: `hdr-cookie-prefix-${idx}`,
          header: `Set-Cookie (${cookieName})`,
          severity: 'medium',
          status: 'weak',
          title: `__Host- cookie violates RFC 6265bis: ${prefixIssues.join(', ')}`,
          observed: `${cookieName}=<redacted>; ${cookieLine.split(';').slice(1).map((p) => p.trim()).join('; ') || 'no attributes'}`,
          impact: 'Modern browsers silently reject invalid __Host- cookies, breaking login/session flows or weakening host-only cookie isolation.',
          remediation: `Update ${cookieName} to include Secure, Path=/, and omit Domain=.`,
          recommendedHeader: `Set-Cookie: ${cookieName}=<value>; Path=/; HttpOnly; Secure; SameSite=Lax`,
        });
      }
    } else if (lowerName.startsWith('__secure-') && !/\bsecure\b/.test(lower)) {
      findings.push({
        id: `hdr-cookie-prefix-${idx}`,
        header: `Set-Cookie (${cookieName})`,
        severity: 'medium',
        status: 'weak',
        title: `__Secure- cookie missing required Secure attribute`,
        observed: `${cookieName}=<redacted>`,
        impact: 'Browsers reject __Secure- cookies without the Secure flag, causing silent session failures.',
        remediation: `Add the Secure attribute to ${cookieName}.`,
        recommendedHeader: `Set-Cookie: ${cookieName}=<value>; Path=/; HttpOnly; Secure; SameSite=Lax`,
      });
    }
  });

  // 10. Cache-Control safety on cookie-bearing responses carrying likely session/auth cookies
  const isLikelySessionCookie = (cookieLine: string): boolean => {
    const rawName = (cookieLine.split('=')[0] ?? '').trim().toLowerCase();
    if (!rawName) return false;
    // Ignore well-known non-auth cookies (CDN bot guards, analytics, consent, CSRF tokens, load-balancer affinity)
    if (/^(?:__cf_bm|_cfuvid|cf_clearance|_ga|_gid|_gat|_fbp|_gcl_|utm_|lang|locale|theme|consent|cookie_consent|xsrf-token|csrf|csrftoken|awsalb|awsalbcors|__cflb)/i.test(rawName)) {
      return false;
    }
    return /^(?:__host-|__secure-)|(?:^|[_.-])(?:session|sess|sid|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session|wordpress_logged_in|auth|id_token|access_token|refresh_token|jwt|sso|login)(?:$|[_.-])/i.test(rawName);
  };

  if (cookies.length > 0) {
    const sessionCookies = cookies.filter(isLikelySessionCookie);
    const cacheControl = getFirst('cache-control');
    if (sessionCookies.length > 0) {
      if (!cacheControl || (!/\bno-store\b/i.test(cacheControl) && !/\bprivate\b/i.test(cacheControl))) {
        const names = sessionCookies.map((c) => c.split('=')[0]?.trim()).filter(Boolean).slice(0, 3).join(', ');
        findings.push({
          id: 'hdr-cache-auth',
          header: 'Cache-Control',
          severity: cacheControl && /\bpublic\b/i.test(cacheControl) ? 'high' : 'medium',
          status: cacheControl ? 'weak' : 'missing',
          title: 'Session-cookie response lacks Cache-Control: no-store or private',
          observed: `${cacheControl ?? 'Not present'} (session cookie: ${names || 'detected'})`,
          impact: 'Shared CDNs or intermediate proxies may cache sensitive responses carrying session identifiers.',
          remediation: 'Return Cache-Control: no-store on responses that issue session cookies or contain user-specific data.',
          recommendedHeader: 'Cache-Control: no-store',
        });
      } else {
        passedChecks.push(`Cache-Control protects session-cookie response (${cacheControl})`);
      }
    } else if (cacheControl && (/\bno-store\b/i.test(cacheControl) || /\bprivate\b/i.test(cacheControl))) {
      passedChecks.push(`Cache-Control restricts shared caching (${cacheControl})`);
    } else {
      passedChecks.push('Only non-session cookie(s) detected on this response (no auth cache warning raised)');
    }
  }

  const bySeverity: Record<FindingSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity]++;
  }

  const order: Record<FindingSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    parsedHeaderCount,
    cookieCount: cookies.length,
    findings,
    passedChecks,
    bySeverity,
  };
}

export function getRelatedCodeFindings(
  control: SecurityReviewControl,
  report: AuditReport
): AuditFinding[] {
  const ruleSet = new Set(control.relatedRuleIds);
  return report.findings.filter((f) => !f.suppressed && ruleSet.has(f.ruleId));
}

export function summarizeChecklist(state: ChecklistStateMap) {
  let verified = 0;
  let needsFix = 0;
  let na = 0;
  let unreviewed = 0;

  for (const control of SECURITY_REVIEW_CONTROLS) {
    const status = state[control.id]?.status ?? 'unreviewed';
    if (status === 'verified') verified++;
    else if (status === 'needs_fix') needsFix++;
    else if (status === 'na') na++;
    else unreviewed++;
  }

  const applicable = SECURITY_REVIEW_CONTROLS.length - na;
  const completed = verified + needsFix;

  return {
    total: SECURITY_REVIEW_CONTROLS.length,
    applicable,
    completed,
    verified,
    needsFix,
    na,
    unreviewed,
  };
}

export function exportSelfAssessmentMarkdown(params: {
  charter: ScopeCharter;
  headerResult: HeaderAuditResult;
  checklistState: ChecklistStateMap;
  activeReport: AuditReport;
}): string {
  const { charter, headerResult, checklistState, activeReport } = params;
  const stats = summarizeChecklist(checklistState);

  const lines: string[] = [
    `# Comply OS Authorized Self-Assessment Report`,
    '',
    `- **Target System:** ${charter.targetName || 'Unspecified'}`,
    `- **Environment:** ${charter.environment}`,
    `- **System Owner:** ${charter.ownerEmail || 'Not specified'}`,
    `- **Authorization Confirmed:** ${charter.authorizedConfirmed ? 'Yes (local declaration)' : 'Pending confirmation'}`,
    `- **Scope Notes:** ${charter.scopeNotes || 'None'}`,
    `- **Execution Mode:** 100% local defensive review (0 outbound attack probes, 0 bytes uploaded)`,
    '',
    '## HTTP Header & Cookie Hardening Summary',
    `- **Headers Parsed:** ${headerResult.parsedHeaderCount}`,
    `- **Issues Detected:** ${headerResult.findings.length} (Critical: ${headerResult.bySeverity.critical}, High: ${headerResult.bySeverity.high}, Medium: ${headerResult.bySeverity.medium}, Low: ${headerResult.bySeverity.low})`,
    '',
  ];

  if (headerResult.findings.length > 0) {
    for (const f of headerResult.findings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.header}** — ${f.title}`,
        `  - Fix: \`${f.recommendedHeader}\``
      );
    }
  } else {
    lines.push('No header configuration issues detected (or no headers pasted).');
  }

  lines.push(
    '',
    '## OWASP & Resilience Control Checklist',
    `- **Verified:** ${stats.verified} / ${stats.applicable} applicable`,
    `- **Needs Fix:** ${stats.needsFix}`,
    `- **Unreviewed:** ${stats.unreviewed}`,
    `- **Correlated Baseline Repo:** ${activeReport.projectName} (${activeReport.summary.activeFindings} active code findings)`,
    ''
  );

  for (const control of SECURITY_REVIEW_CONTROLS) {
    const entry = checklistState[control.id];
    const status = entry?.status ?? 'unreviewed';
    const related = getRelatedCodeFindings(control, activeReport).length;
    lines.push(
      `### ${control.id} (${control.standard}) — ${control.title}`,
      `- **Status:** ${status.replace('_', ' ').toUpperCase()}`,
      `- **Linked Code Scan Findings:** ${related}`,
      ...(entry?.notes ? [`- **Auditor Notes:** ${entry.notes}`] : []),
      ''
    );
  }

  return lines.join('\n');
}

export function exportSelfAssessmentJson(params: {
  charter: ScopeCharter;
  headerResult: HeaderAuditResult;
  checklistState: ChecklistStateMap;
  activeReport: AuditReport;
}): string {
  const { charter, headerResult, checklistState, activeReport } = params;
  const stats = summarizeChecklist(checklistState);

  return JSON.stringify(
    {
      tool: 'Comply OS',
      exportedAt: new Date().toISOString(),
      executionMode: 'local-only-zero-egress',
      charter,
      headerAudit: headerResult,
      checklistSummary: stats,
      correlatedBaseline: {
        projectName: activeReport.projectName,
        activeFindings: activeReport.summary.activeFindings,
        bySeverity: activeReport.summary.bySeverity,
      },
      controls: SECURITY_REVIEW_CONTROLS.map((control) => {
        const entry = checklistState[control.id];
        const relatedFindings = getRelatedCodeFindings(control, activeReport).length;
        return {
          id: control.id,
          standard: control.standard,
          category: control.category,
          title: control.title,
          status: entry?.status ?? 'unreviewed',
          notes: entry?.notes ?? '',
          linkedCodeFindings: relatedFindings,
          auditConflict: entry?.status === 'verified' && relatedFindings > 0,
        };
      }),
    },
    null,
    2
  );
}
