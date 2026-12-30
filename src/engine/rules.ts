import type {
  AuditPolicy,
  AuditRule,
  CustomRuleDefinition,
  LocalFile,
  RuleMatch,
} from './types';

const HASH_COMMENT_EXTS = ['.py', '.sh', '.yaml', '.yml', '.tf', '.conf', '.env'];

function isHashCommentFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return HASH_COMMENT_EXTS.some((ext) => lower.endsWith(ext));
}

function regexLineMatcher(
  pattern: RegExp,
  options?: {
    excludeLine?: RegExp;
    excludeFile?: RegExp;
    excludeFilePath?: RegExp;
    requireFileContent?: RegExp;
    detail?: (match: RegExpExecArray, line: string) => string;
  }
): (file: LocalFile, lines: string[]) => RuleMatch[] {
  return (file, lines) => {
    if (options?.excludeFilePath && options.excludeFilePath.test(file.path)) {
      return [];
    }
    if (options?.excludeFile && options.excludeFile.test(file.content)) {
      return [];
    }
    if (options?.requireFileContent && !options.requireFileContent.test(file.content)) {
      return [];
    }
    const results: RuleMatch[] = [];
    const hashComments = isHashCommentFile(file.path);
    let inBlockComment = false;

    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();

      // Track /* ... */ block comments for C-style / JS / TS / SQL files
      if (!hashComments) {
        if (inBlockComment) {
          if (trimmed.includes('*/')) {
            inBlockComment = false;
          }
          continue;
        }
        if (trimmed.startsWith('/*')) {
          if (!trimmed.includes('*/')) {
            inBlockComment = true;
          }
          continue;
        }
        if (trimmed.startsWith('//') || trimmed.startsWith('* ')) {
          continue;
        }
      } else if (trimmed.startsWith('#')) {
        continue;
      }

      if (options?.excludeLine && options.excludeLine.test(rawLine)) {
        continue;
      }
      const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
      const re = new RegExp(pattern.source, flags);
      const match = re.exec(rawLine);
      if (match) {
        results.push({
          line: i + 1,
          column: (match.index ?? 0) + 1,
          snippet: rawLine.trim().slice(0, 180),
          detail: options?.detail ? options.detail(match, rawLine) : undefined,
        });
      }
    }
    return results;
  };
}

export const BUILTIN_RULES: AuditRule[] = [
  // =========================================================================
  // SECURITY / HACK PREVENTION RULES
  // =========================================================================
  {
    id: 'SEC-001',
    title: 'Hardcoded secret or credential literal',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-798',
    summary:
      'API keys, cloud tokens, JWT signing secrets, or private keys embedded directly in source or config files can be extracted from repositories, build bundles, or browser assets.',
    blastRadius:
      'Full unauthorized access to downstream cloud accounts, payment gateways, or session token forgery across all active users.',
    remediation:
      'Move credentials into a local secrets manager or runtime environment variables loaded at startup, and rotate any exposed token immediately.',
    safeExample: `const signingSecret = process.env.JWT_SIGNING_SECRET;\nif (!signingSecret) {\n  throw new Error('JWT_SIGNING_SECRET must be set');\n}`,
    match: regexLineMatcher(
      /(?:(?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|client[_-]?secret|auth[_-]?token|db[_-]?password|private[_-]?key)\s*[:=]\s*['"`][A-Za-z0-9_\-/.+=]{12,}['"`]|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/i,
      {
        excludeLine: /(?:MY_|YOUR_|EXAMPLE|PLACEHOLDER|CHANGEME|process\.env|import\.meta\.env|\$\{)/i,
      }
    ),
  },
  {
    id: 'SEC-002',
    title: 'SQL query built with string interpolation',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-89',
    summary:
      'Interpolating variables directly into SQL statements allows attackers to inject arbitrary SQL clauses to dump, modify, or wipe production databases.',
    blastRadius:
      'Complete data exfiltration, unauthorized account elevation, or destructive table deletion across tenant databases.',
    remediation:
      'Use parameterized queries or prepared statements with bound placeholders ($1, ?) instead of template literals or string concatenation.',
    safeExample: `const rows = await db.query(\n  'SELECT id, email FROM users WHERE org_id = $1 AND status = $2',\n  [orgId, status]\n);`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.rb', '.php'],
    match: regexLineMatcher(
      /(?:query|execute|raw)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i
    ),
  },
  {
    id: 'SEC-003',
    title: 'TLS certificate validation disabled',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-295',
    summary:
      'Disabling TLS certificate verification exposes internal service-to-service and upstream API traffic to silent man-in-the-middle interception and credential theft.',
    blastRadius:
      'Attackers on the network path can spoof identity providers, hijack session cookies, or inject malicious payloads into internal calls.',
    remediation:
      'Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED=0; provision a valid internal CA certificate bundle instead.',
    safeExample: `const agent = new https.Agent({\n  rejectUnauthorized: true,\n  ca: fs.readFileSync(process.env.INTERNAL_CA_PATH!),\n});`,
    match: regexLineMatcher(
      /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)/
    ),
  },
  {
    id: 'SEC-004',
    title: 'Dynamic code execution or shell command injection',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-78 / CWE-95',
    summary:
      'Calling eval(), new Function(), or passing interpolated strings to child_process.exec() enables remote code execution whenever untrusted data reaches the call.',
    blastRadius:
      'Full host or container takeover, lateral movement across cloud VPCs, and persistence inside production workloads.',
    remediation:
      'Replace eval() with safe JSON parsing or explicit lookup tables, and replace exec() with execFile()/spawn() passing argument arrays with shell: false.',
    safeExample: `import { execFile } from 'node:child_process';\nexecFile('/usr/bin/convert', [inputPath, outputPath], { shell: false });`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'],
    match: regexLineMatcher(
      /(?:\beval\s*\(|new\s+Function\s*\(|(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)|subprocess\.(?:run|Popen)\([^)]*shell\s*=\s*True)/
    ),
  },
  {
    id: 'SEC-005',
    title: 'Unsafe HTML injection sink (XSS risk)',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-79',
    summary:
      'Writing dynamic strings to dangerouslySetInnerHTML, innerHTML, or document.write without strict sanitization enables cross-site scripting in user browsers.',
    blastRadius:
      'Session hijacking, credential harvesting, and unauthorized administrative actions executed under victim accounts.',
    remediation:
      'Render plain text through framework bindings, or sanitize HTML through an allowlist sanitizer such as DOMPurify before rendering.',
    safeExample: `import DOMPurify from 'dompurify';\nconst cleanHtml = DOMPurify.sanitize(rawMarkup);\nreturn <div dangerouslySetInnerHTML={{ __html: cleanHtml }} />;`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.html', '.vue', '.svelte'],
    match: (_file, lines) => {
      const results: RuleMatch[] = [];
      const sinkRe = /(?:dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:|\.innerHTML\s*=|\bdocument\.write\s*\()/;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        const match = sinkRe.exec(line);
        if (match) {
          const contextWindow = lines.slice(Math.max(0, i - 6), i + 1).join('\n');
          if (!/DOMPurify\.sanitize|sanitizeHtml/i.test(contextWindow)) {
            results.push({
              line: i + 1,
              column: (match.index ?? 0) + 1,
              snippet: trimmed.slice(0, 180),
            });
          }
        }
      }
      return results;
    },
  },
  {
    id: 'SEC-006',
    title: 'Overly permissive CORS policy',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-942',
    summary:
      'Wildcard CORS origins or reflecting arbitrary origins alongside credentialed requests permits malicious external sites to read private API responses.',
    blastRadius:
      'Cross-origin data theft of authenticated enterprise dashboards, customer records, and internal configuration endpoints.',
    remediation:
      'Enforce an explicit allowlist of trusted origins loaded from configuration and never combine wildcard origin with credentials: true.',
    safeExample: `const ALLOWED_ORIGINS = new Set(['https://portal.company.internal']);\napp.use(cors({\n  origin: (origin, cb) => cb(null, Boolean(origin && ALLOWED_ORIGINS.has(origin))),\n  credentials: true,\n}));`,
    match: regexLineMatcher(
      /(?:Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|origin\s*:\s*(?:true|['"]\*['"]))/,
      {
        excludeLine: /ALLOWED_ORIGINS/i,
        requireFileContent: /(?:Access-Control-Allow-Origin|\bcors\b|credentials\s*:)/i,
      }
    ),
  },
  {
    id: 'SEC-007',
    title: 'Weak cryptographic hash or non-cryptographic token generator',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-328 / CWE-338',
    summary:
      'Using MD5/SHA-1 for password or integrity checks, or Math.random() to mint session tokens and reset codes, makes tokens predictable and hashes crackable.',
    blastRadius:
      'Account takeover via predictable password reset links, session IDs, or offline credential cracking.',
    remediation:
      'Use crypto.randomBytes() / crypto.randomUUID() for tokens, and Argon2id, scrypt, or bcrypt for password hashing.',
    safeExample: `import { randomBytes, scryptSync } from 'node:crypto';\nconst token = randomBytes(32).toString('hex');`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go'],
    match: regexLineMatcher(
      /(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(|(?:token|secret|session|nonce|otp|resetCode)\s*[:=].*Math\.random\s*\()/i
    ),
  },
  {
    id: 'SEC-008',
    title: 'Unrestricted network exposure (0.0.0.0/0)',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-284',
    summary:
      'Infrastructure rules opening SSH, database, or internal administrative ports to 0.0.0.0/0 expose critical control planes directly to the public internet.',
    blastRadius:
      'Automated brute-force compromise, ransomware deployment, or direct database infiltration.',
    remediation:
      'Restrict ingress CIDR blocks to corporate VPN, bastion subnets, or private VPC ranges only.',
    safeExample: `cidr_blocks = ["10.24.0.0/16"] # Internal VPC subnet only`,
    fileExtensions: ['.tf', '.yaml', '.yml', '.json', '.conf'],
    match: regexLineMatcher(
      /(?:0\.0\.0\.0\/0|::\/0)/,
      {
        excludeLine: /(?:egress|outbound|route_table|default_route|gateway)/i,
      }
    ),
  },
  {
    id: 'SEC-009',
    title: 'Container running as privileged root user or remote pipe-to-shell',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-250 / CWE-829',
    summary:
      'Executing containers as root or piping remote scripts directly into bash during builds expands container escape risk and supply-chain compromise.',
    blastRadius:
      'Compromised application process gains root privileges or executes tampered upstream install scripts during CI/CD builds.',
    remediation:
      'Switch to a dedicated non-root USER in Dockerfiles, and download checksum-verified artifacts instead of curl | sh.',
    safeExample: `RUN addgroup -S app && adduser -S app -G app\nUSER app`,
    fileNamePatterns: [/Dockerfile/i, /\.ya?ml$/i, /\.sh$/i],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.trim().startsWith('#')) continue;
        if (/curl\s+[^|\n]*\|\s*(?:ba)?sh\b|wget\s+[^|\n]*\|\s*(?:ba)?sh\b/i.test(line)) {
          results.push({
            line: i + 1,
            column: 1,
            snippet: line.trim().slice(0, 180),
            detail: 'Unverified remote script piped directly into shell.',
          });
        }
        if (/^\s*USER\s+root\b/i.test(line) || /privileged\s*:\s*true/i.test(line)) {
          results.push({
            line: i + 1,
            column: 1,
            snippet: line.trim().slice(0, 180),
            detail: 'Workload explicitly requests root or privileged execution.',
          });
        }
      }
      if (/Dockerfile/i.test(file.path) && !/^\s*USER\s+(?!root\b)\S+/im.test(file.content)) {
        const fromIdx = lines.findIndex((l) => /^\s*FROM\s+/i.test(l));
        results.push({
          line: fromIdx >= 0 ? fromIdx + 1 : 1,
          column: 1,
          snippet: (lines[fromIdx >= 0 ? fromIdx : 0] ?? 'Dockerfile').trim(),
          detail: 'Dockerfile does not switch to a non-root USER before runtime.',
        });
      }
      return results;
    },
  },
  {
    id: 'SEC-010',
    title: 'Unpinned dependency version or floating container tag',
    category: 'security',
    severity: 'medium',
    cweOrPattern: 'CWE-1104',
    summary:
      'Using "*", "latest", or unpinned container tags pulls unreviewed upstream updates into production builds automatically.',
    blastRadius:
      'Supply-chain hijacks or unexpected breaking upstream releases can take down or compromise every newly rolled-out build.',
    remediation:
      'Pin exact semantic versions or immutable image digests (sha256) and update dependencies via audited pull requests.',
    safeExample: `FROM node:22.14.0-alpine@sha256:9b56...`,
    fileNamePatterns: [/package\.json$/i, /Dockerfile/i, /\.ya?ml$/i],
    match: regexLineMatcher(
      /(?:"[^"]+"\s*:\s*"(?:\*|latest)"|^\s*FROM\s+\S+:latest\b|image:\s*\S+:latest\b)/i
    ),
  },

  // =========================================================================
  // SERVICE DISRUPTION & OUTAGE PREVENTION RULES
  // =========================================================================
  {
    id: 'REL-001',
    title: 'Outbound HTTP call without explicit timeout',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Cascading Outage / Hang',
    summary:
      'Calling fetch() or axios without an AbortSignal timeout causes connections to hang indefinitely when an upstream cloud vendor or third-party API degrades.',
    blastRadius:
      'Thread-pool and socket exhaustion cascades from a single degraded partner API into a full website or service outage.',
    remediation:
      'Attach AbortSignal.timeout(ms) on every fetch() call and configure explicit timeout + bounded retries with exponential backoff.',
    safeExample: `const res = await fetch(endpoint, {\n  signal: AbortSignal.timeout(4000),\n});`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        if (/\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(/.test(line)) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 7)).join('\n');
          if (!/(?:signal|timeout|AbortController|AbortSignal)/i.test(windowText)) {
            results.push({
              line: i + 1,
              column: Math.max(1, line.search(/\b(?:fetch|axios)/) + 1),
              snippet: trimmed.slice(0, 180),
              detail: 'No timeout or AbortSignal found within call options.',
            });
          }
        }
      }
      return results;
    },
  },
  {
    id: 'REL-002',
    title: 'Blocking synchronous I/O inside runtime service path',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Event Loop Starvation',
    summary:
      'Synchronous filesystem or subprocess calls (readFileSync, writeFileSync, execSync) freeze the Node.js event loop for all concurrent requests until completion.',
    blastRadius:
      'Under normal traffic spikes or slow disk I/O, health checks time out, load balancers evict healthy nodes, and the service enters a restart storm.',
    remediation:
      'Replace synchronous calls with async fs/promises APIs or stream-based processing outside startup initialization.',
    safeExample: `import { readFile } from 'node:fs/promises';\nconst payload = await readFile(configPath, 'utf8');`,
    fileExtensions: ['.ts', '.js', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\b(?:readFileSync|writeFileSync|appendFileSync|readdirSync|execSync|spawnSync)\s*\(/,
      {
        excludeFilePath: /(?:^|\/)(?:vite\.config\.|webpack\.config\.|rollup\.config\.|scripts\/)/i,
      }
    ),
  },
  {
    id: 'REL-003',
    title: 'Single-replica deployment or missing health/readiness probes',
    category: 'disruption',
    severity: 'critical',
    cweOrPattern: 'Single Point of Failure',
    summary:
      'Running replicas: 1 or omitting readinessProbe/livenessProbe leaves zero redundancy during node maintenance, rolling updates, or process deadlocks.',
    blastRadius:
      'Guaranteed downtime on every deployment, zone outage, or silent memory hang where traffic continues routing to a dead instance.',
    remediation:
      'Set replicas >= 2 with PodDisruptionBudget and define both readinessProbe and livenessProbe with explicit resource limits.',
    safeExample: `spec:\n  replicas: 3\n  template:\n    spec:\n      containers:\n        - name: api\n          readinessProbe:\n            httpGet: { path: /healthz, port: 8080 }\n          livenessProbe:\n            httpGet: { path: /livez, port: 8080 }`,
    fileExtensions: ['.yaml', '.yml'],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      const isDeployment = /kind:\s*Deployment\b/i.test(file.content);
      for (let i = 0; i < lines.length; i++) {
        if (/^\s*replicas:\s*1\b/.test(lines[i])) {
          results.push({
            line: i + 1,
            column: 1,
            snippet: lines[i].trim(),
            detail: 'Single replica creates a single point of failure during rollouts or host failures.',
          });
        }
      }
      if (isDeployment) {
        if (!/readinessProbe:/i.test(file.content)) {
          const idx = lines.findIndex((l) => /containers:/i.test(l));
          results.push({
            line: idx >= 0 ? idx + 1 : 1,
            column: 1,
            snippet: (lines[idx >= 0 ? idx : 0] ?? 'containers:').trim(),
            detail: 'Deployment lacks a readinessProbe; traffic can route to unready pods during rollout.',
          });
        }
        if (!/limits:/i.test(file.content)) {
          const idx = lines.findIndex((l) => /containers:/i.test(l));
          results.push({
            line: idx >= 0 ? idx + 1 : 1,
            column: 1,
            snippet: (lines[idx >= 0 ? idx : 0] ?? 'containers:').trim(),
            detail: 'Container omits memory/CPU resource limits, risking noisy-neighbor node OOM crashes.',
          });
        }
      }
      return results;
    },
  },
  {
    id: 'REL-004',
    title: 'Destructive database migration without safe expand-contract guard',
    category: 'disruption',
    severity: 'critical',
    cweOrPattern: 'Irreversible Rollout Breakage',
    summary:
      'Executing DROP TABLE, TRUNCATE, or DROP COLUMN in a live rollout breaks running application instances immediately and makes zero-downtime rollback impossible.',
    blastRadius:
      'Immediate 500 error storm across existing pods during rolling deploys plus permanent data loss if a rollback is triggered.',
    remediation:
      'Use expand-and-contract migrations: stop reading/writing the column in release N, then drop it only in release N+1 after verifying traffic stability.',
    safeExample: `-- Release N: add nullable column without locking table\nALTER TABLE billing_accounts ADD COLUMN IF NOT EXISTS retry_policy TEXT;`,
    fileExtensions: ['.sql', '.ts', '.js', '.py'],
    match: regexLineMatcher(
      /\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+\S+\s+DROP\s+COLUMN)\b/i
    ),
  },
  {
    id: 'REL-005',
    title: 'Unbounded database query or missing pagination limit',
    category: 'disruption',
    severity: 'medium',
    cweOrPattern: 'Memory Exhaustion / OOM',
    summary:
      'Querying entire tables with SELECT * or findMany() without a LIMIT/take clause causes heap OOM crashes and database CPU spikes as datasets grow.',
    blastRadius:
      'Service crashes under production data volume, starving shared database connections across unrelated endpoints.',
    remediation:
      'Enforce explicit page size limits (LIMIT / take) and select only required columns.',
    safeExample: `const orders = await prisma.order.findMany({\n  where: { tenantId },\n  take: 50,\n  orderBy: { createdAt: 'desc' },\n});`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.sql', '.py'],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('--')) continue;
        if (/\bSELECT\s+\*\s+FROM\b/i.test(line)) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
          if (!/\bLIMIT\b/i.test(windowText)) {
            results.push({
              line: i + 1,
              column: 1,
              snippet: line.trim().slice(0, 180),
              detail: 'SELECT * query has no LIMIT clause.',
            });
          }
        } else if (/\.findMany\s*\(\s*(?:\{\s*\}|\s*)\)/.test(line)) {
          results.push({
            line: i + 1,
            column: 1,
            snippet: line.trim().slice(0, 180),
            detail: 'Unbounded findMany() without pagination take limit.',
          });
        }
      }
      return results;
    },
  },
  {
    id: 'REL-006',
    title: 'Swallowed exception in empty catch block',
    category: 'disruption',
    severity: 'medium',
    cweOrPattern: 'Silent Failure / Blind Spot',
    summary:
      'Empty catch blocks suppress runtime errors, hiding failed payments, dropped webhooks, or corrupted state until customers report an outage.',
    blastRadius:
      'Silent data drift and prolonged mean-time-to-detect (MTTD) during cascading partial failures.',
    remediation:
      'Log structured error context, emit a failure counter metric, and either propagate the error or trigger an explicit fallback path.',
    safeExample: `try {\n  await syncBillingWebhook(event);\n} catch (err) {\n  logger.error({ err, eventId: event.id }, 'Billing webhook failed');\n  await deadLetterQueue.enqueue(event);\n}`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx'],
    match: regexLineMatcher(/catch\s*(?:\([^)]*\))?\s*\{\s*\}/),
  },
  {
    id: 'REL-007',
    title: 'Hardcoded single-region cloud endpoint or raw IP address',
    category: 'disruption',
    severity: 'medium',
    cweOrPattern: 'Regional Outage Lock-in',
    summary:
      'Hardcoding raw IP addresses or a single cloud region URL prevents automated DNS failover when a regional cloud zone experiences disruption.',
    blastRadius:
      'Service remains offline for the entire duration of an upstream cloud region outage because traffic cannot fail over cleanly.',
    remediation:
      'Route traffic through configurable multi-region DNS endpoints or environment-injected service discovery variables with fallback targets.',
    safeExample: `const authBaseUrl = process.env.IDENTITY_ENDPOINT_URL ?? 'https://auth-global.company.internal';`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.json', '.yaml', '.yml', '.env', '.conf'],
    match: regexLineMatcher(
      /(?:https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|https?:\/\/[a-z0-9.-]*\.(?:us-east-1|eu-west-1|eastus|westus2)\.(?:amazonaws\.com|azurewebsites\.net|database\.windows\.net))/i,
      {
        excludeLine: /(?:127\.0\.0\.1|0\.0\.0\.0|localhost|10\.\d+\.\d+\.\d+|192\.168\.)/i,
      }
    ),
  },
  {
    id: 'REL-008',
    title: 'Infinite retry loop without backoff or circuit breaker cap',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Retry Storm / Self-DDoS',
    summary:
      'Retrying failed network or queue operations inside an unbounded while(true) loop without backoff creates a retry storm that amplifies minor hiccups into total outage.',
    blastRadius:
      'Self-inflicted DDoS against your own identity, database, or payment services prevents recovery even after the original issue clears.',
    remediation:
      'Cap maximum retry attempts (e.g., max 3) with exponential backoff + jitter and wrap unstable dependencies in a circuit breaker.',
    safeExample: `for (let attempt = 1; attempt <= 3; attempt++) {\n  try { return await callUpstream(); } catch (e) {\n    if (attempt === 3) throw e;\n    await delay(200 * 2 ** attempt + Math.random() * 100);\n  }\n}`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go'],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) continue;
        if (/while\s*\(\s*(?:true|1)\s*\)/.test(lines[i])) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
          if (/(?:fetch|axios|retry|request|connect|query)/i.test(windowText) && !/(?:maxRetries|maxAttempts|backoff|circuit)/i.test(windowText)) {
            results.push({
              line: i + 1,
              column: 1,
              snippet: lines[i].trim().slice(0, 180),
              detail: 'Unbounded while(true) retry loop without retry cap or exponential backoff.',
            });
          }
        }
      }
      return results;
    },
  },
  {
    id: 'SEC-011',
    title: 'Potential SSRF via unvalidated request URL',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-918',
    summary:
      'Passing request parameters directly into outbound HTTP calls (fetch/axios) allows attackers to target cloud metadata services or internal VPC endpoints.',
    blastRadius:
      'Exfiltration of cloud IAM credentials, internal microservice probing, and bypass of network perimeter controls.',
    remediation:
      'Validate target URLs against an explicit hostname allowlist, enforce https:, and block private/link-local IP ranges before issuing the request.',
    safeExample: `const parsed = new URL(rawUrl);\nif (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error('Host not allowed');\nconst res = await fetch(parsed, { signal: AbortSignal.timeout(4000) });`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|params\.|ctx\.(?:query|request\.body))/i
    ),
  },
  {
    id: 'SEC-012',
    title: 'Potential path traversal with user-controlled input',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-22',
    summary:
      'Constructing filesystem paths directly from request inputs enables directory traversal sequences (../) to read or overwrite sensitive host files.',
    blastRadius:
      'Unauthorized disclosure of environment secrets, TLS private keys, source code, or arbitrary file overwrite inside containers.',
    remediation:
      'Resolve the target path relative to an allowlisted root directory and verify the resolved path starts with that root prefix before accessing disk.',
    safeExample: `const resolved = path.resolve(SAFE_ROOT, path.basename(userFile));\nif (!resolved.startsWith(SAFE_ROOT + path.sep)) throw new Error('Invalid path');`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync)\s*\([^)\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params))/i
    ),
  },
  {
    id: 'SEC-013',
    title: 'Cookie set with insecure client-side or plaintext options',
    category: 'security',
    severity: 'medium',
    cweOrPattern: 'CWE-614 / CWE-1004',
    summary:
      'Setting session or authentication cookies with httpOnly: false or secure: false exposes credentials to JavaScript theft or plaintext HTTP interception.',
    blastRadius:
      'Session hijacking via XSS or passive network interception on downgraded connections.',
    remediation:
      'Configure httpOnly: true, secure: true, and sameSite: "lax" (or "strict") on all session and auth cookies.',
    safeExample: `res.cookie('session_id', token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: 'lax',\n});`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (_file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        if (/\bres\.cookie\s*\(/.test(line)) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 7)).join('\n');
          if (/httpOnly\s*:\s*false|secure\s*:\s*false/i.test(windowText)) {
            results.push({
              line: i + 1,
              column: Math.max(1, line.indexOf('res.cookie') + 1),
              snippet: trimmed.slice(0, 180),
              detail: 'Cookie explicitly disables httpOnly or secure protection.',
            });
          }
        }
      }
      return results;
    },
  },
  {
    id: 'REL-009',
    title: 'Unbounded Promise.all fan-out over dynamic array',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Concurrency Stampede',
    summary:
      'Launching an unbounded Promise.all(items.map(...)) against upstream APIs or databases saturates connection pools and triggers rate-limit storms as list size grows.',
    blastRadius:
      'Sudden latency spikes, 429/503 cascading failures, and database connection exhaustion during peak traffic or batch jobs.',
    remediation:
      'Bound concurrency using p-limit, a worker queue, or chunked sequential batches (e.g., max 5–10 in flight).',
    safeExample: `import pLimit from 'p-limit';\nconst limit = pLimit(5);\nconst results = await Promise.all(items.map((item) => limit(() => fetchItem(item))));`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: (_file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
        if (/Promise\.all\s*\(\s*[\w.]+\.map\s*\(/.test(line)) {
          const windowText = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 6)).join('\n');
          if (/(?:fetch|axios|query|execute|sendMail|publish)/i.test(windowText) && !/(?:pLimit|limit\(|chunk|batch|slice\()/i.test(windowText)) {
            results.push({
              line: i + 1,
              column: Math.max(1, line.indexOf('Promise.all') + 1),
              snippet: trimmed.slice(0, 180),
              detail: 'Unbounded parallel fan-out of network or database calls without concurrency cap.',
            });
          }
        }
      }
      return results;
    },
  },
  {
    id: 'REL-010',
    title: 'Destructive global cache flush command in runtime code',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Cache Stampede Outage',
    summary:
      'Executing flushall() or flushdb() wipes shared production caches instantaneously, routing 100% of read traffic straight to primary databases.',
    blastRadius:
      'Immediate database saturation, thundering-herd timeouts, and multi-minute outage recovery across all tenant endpoints.',
    remediation:
      'Invalidate only targeted keys by namespace prefix or versioned cache keys instead of flushing the entire cache cluster.',
    safeExample: `// Prefer versioned keys or targeted deletion\nawait redis.del(\`tenant:\${tenantId}:profile:v\${schemaVersion}\`);`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.py', '.go', '.rb'],
    match: regexLineMatcher(/\b(?:flushall|flushdb)\s*\(\s*\)/i),
  },
  {
    id: 'SEC-014',
    title: 'Hardcoded fallback secret when environment variable is unset',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-798',
    summary:
      'Using expressions like process.env.JWT_SECRET || "dev-secret" silently boots production with a publicly known signing key if environment configuration drifts.',
    blastRadius:
      'Complete authentication bypass and arbitrary session/JWT token forgery whenever the runtime variable is omitted or misspelled.',
    remediation:
      'Fail fast at startup if a required secret environment variable is missing instead of falling back to a hardcoded string literal.',
    safeExample: `const jwtSecret = process.env.JWT_SECRET;\nif (!jwtSecret) {\n  throw new Error('JWT_SECRET environment variable is required');\n}`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /process\.env\.[A-Z0-9_]*(?:SECRET|JWT|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|SIGNING_KEY)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*['"`][^'"`]{4,}['"`]/i
    ),
  },
  {
    id: 'SEC-015',
    title: 'Potential credential or secret logged to stdout/telemetry',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-532',
    summary:
      'Passing password, apiKey, privateKey, jwtSecret, or authToken fields straight into console or structured log statements leaks sensitive secrets into shared log pipelines.',
    blastRadius:
      'Permanent exposure of production credentials and session tokens inside log aggregators, SIEM dashboards, or support bundles.',
    remediation:
      'Redact sensitive fields explicitly before logging and never emit raw Authorization headers, tokens, or passwords.',
    safeExample: `logger.info({ userId: user.id, event: 'auth.login' }, 'User authenticated');`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:log|info|warn|error|debug))\s*\([^;\n]*\b(?:password|passwd|apiKey|api_key|jwtSecret|privateKey|clientSecret|authToken|authorization)\b/i,
      {
        excludeLine: /(?:redacted|masked|\[REDACTED\]|length|missing|required|invalid|must be|not set)/i,
      }
    ),
  },
  {
    id: 'SEC-016',
    title: 'Potential open redirect from unvalidated request input',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-601',
    summary:
      'Calling res.redirect() directly with req.query, req.body, or req.params enables attackers to bounce authenticated users to phishing sites using your trusted domain.',
    blastRadius:
      'Credential phishing, OAuth token leakage via redirect chains, and brand reputation abuse during login or checkout flows.',
    remediation:
      'Allow only relative same-origin paths (starting with "/" and not "//") or verify the destination hostname against a strict allowlist.',
    safeExample: `const next = String(req.query.next ?? '/');\nconst safeTarget = next.startsWith('/') && !next.startsWith('//') ? next : '/';\nreturn res.redirect(safeTarget);`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\bres\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?(?:req\.(?:query|body|params)|request\.(?:query|body|params))/i
    ),
  },
  {
    id: 'REL-011',
    title: 'Blocking Redis KEYS * command in runtime path',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Single-Threaded Cache Freeze',
    summary:
      'Calling redis.keys("*") or keys("prefix:*") executes an O(N) blocking scan on single-threaded Redis, stalling every concurrent request across the cluster.',
    blastRadius:
      'Latency spikes, upstream gateway timeouts, and cascading P0 outages across all services sharing the cache cluster.',
    remediation:
      'Replace KEYS with incremental cursor-based SCAN / scanIterator or maintain an explicit key index set.',
    safeExample: `for await (const key of redis.scanIterator({ MATCH: 'session:*', COUNT: 100 })) {\n  await redis.del(key);\n}`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb'],
    match: regexLineMatcher(
      /\b(?:redis|cache|client)\s*\.\s*keys\s*\(\s*['"`][^'"`]*\*[^'"`]*['"`]/i
    ),
  },
  {
    id: 'REL-012',
    title: 'Blocking CREATE INDEX without CONCURRENTLY in SQL migration',
    category: 'disruption',
    severity: 'medium',
    cweOrPattern: 'Table Write-Lock Outage',
    summary:
      'Running CREATE INDEX without CONCURRENTLY in PostgreSQL acquires a SHARE lock that blocks all INSERT/UPDATE/DELETE writes until index building finishes.',
    blastRadius:
      'Application write stalls, connection pool exhaustion, and customer-facing 5xx errors during live production deployments.',
    remediation:
      'Use CREATE INDEX CONCURRENTLY (outside an explicit transaction block) so production writes continue unimpeded.',
    safeExample: `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_tenant_created\n  ON orders (tenant_id, created_at DESC);`,
    fileExtensions: ['.sql'],
    match: regexLineMatcher(
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)/i,
      {
        excludeLine: /CONCURRENTLY/i,
      }
    ),
  },
  {
    id: 'SEC-017',
    title: 'Unsafe deserialization of untrusted payloads',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-502',
    summary:
      'Calling pickle.loads(), yaml.load() without SafeLoader, or Java ObjectInputStream.readObject() allows attackers to achieve arbitrary code execution via crafted payloads.',
    blastRadius:
      'Immediate remote code execution (RCE) inside application servers or worker queues processing external messages.',
    remediation:
      'Use JSON or yaml.safe_load() / SafeLoader for structured data, and avoid pickle or native object deserialization on untrusted input.',
    safeExample: `import yaml\nconfig = yaml.safe_load(raw_yaml)`,
    fileExtensions: ['.py', '.java', '.kt', '.rb', '.php'],
    match: regexLineMatcher(
      /\b(?:pickle\.loads?|cPickle\.loads?|yaml\.load\s*\([^)\n]*(?!SafeLoader)|ObjectInputStream\s*\(|Marshal\.load\s*\(|unserialize\s*\()/i,
      {
        excludeLine: /(?:safe_load|SafeLoader|CSafeLoader)/i,
      }
    ),
  },
  {
    id: 'SEC-018',
    title: 'Plaintext HTTP URL used with credentials or sensitive endpoint',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-319',
    summary:
      'Sending authorization tokens, passwords, or payment/billing traffic over unencrypted http:// exposes credentials and session data to passive interception or tampering.',
    blastRadius:
      'Credential theft, API token hijacking, and man-in-the-middle payload manipulation across public or internal networks.',
    remediation:
      'Upgrade the endpoint scheme to https:// with strict TLS certificate validation.',
    safeExample: `const billingUrl = 'https://billing.company.internal/v2/charge';`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.java', '.yaml', '.yml', '.env', '.conf'],
    match: regexLineMatcher(
      /http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\])[^\s'"`]*\b(?:auth|login|oauth|token|secret|password|billing|payment|checkout|admin)\b/i,
      {
        excludeLine: /(?:example\.com|schema\.org|w3\.org|xmlns|test\.local)/i,
      }
    ),
  },
  {
    id: 'SEC-019',
    title: 'World-writable or world-executable permissions (chmod 777)',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-276',
    summary:
      'Assigning 0777 / 0o777 permissions lets any local user or compromised sidecar process read, overwrite, or execute sensitive binaries and configuration files.',
    blastRadius:
      'Local privilege escalation, tampered runtime scripts, and unauthorized disclosure of secrets inside shared hosts or containers.',
    remediation:
      'Apply least-privilege permissions such as 0640 for config files, 0600 for private keys, or 0750 for executable directories.',
    safeExample: `chmod 0640 /etc/app/config.yaml`,
    fileExtensions: ['.sh', '.ts', '.js', '.py', '.go', '.tf', '.yaml', '.yml'],
    fileNamePatterns: [/Dockerfile/i],
    match: regexLineMatcher(
      /(?:\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b|\b(?:chmod|chmodSync|os\.chmod)\s*\([^,\n]+,\s*(?:0o?|['"])?0?777\b)/i
    ),
  },
  {
    id: 'REL-013',
    title: 'Dynamic RegExp constructed from request input (ReDoS risk)',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'CWE-1333 / Event-Loop Freeze',
    summary:
      'Passing unescaped user-supplied request strings directly into new RegExp() allows catastrophic backtracking inputs that pin CPU at 100% and freeze the entire event loop.',
    blastRadius:
      'Single-request denial of service (DoS) taking down every concurrent user session on the worker process.',
    remediation:
      'Use literal string matching (.includes()/.startsWith()) or escape regex metacharacters and cap input length before constructing RegExp.',
    safeExample: `const needle = String(req.query.q ?? '').slice(0, 80).toLowerCase();\nconst matches = items.filter((i) => i.name.toLowerCase().includes(needle));`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /\bnew\s+RegExp\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|params\.|ctx\.(?:query|request\.body))/i
    ),
  },
  {
    id: 'SEC-020',
    title: 'Public cloud storage bucket ACL or allUsers IAM binding',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-732',
    summary:
      'Configuring storage buckets with public-read / public-read-write ACLs or granting allUsers IAM access exposes private backups, exports, or customer files to the entire internet.',
    blastRadius:
      'Mass data leakage of sensitive documents, database snapshots, or user uploads discovered by automated bucket scanners.',
    remediation:
      'Enforce private ACLs with Block Public Access enabled and serve authorized downloads via short-lived signed URLs.',
    safeExample: `acl = "private"\n# Serve assets via CloudFront OAC or short-lived presigned URLs`,
    fileExtensions: ['.tf', '.yaml', '.yml', '.json'],
    match: regexLineMatcher(
      /(?:\bacl\s*[:=]\s*['"](?:public-read|public-read-write)['"]|['"](?:allUsers|allAuthenticatedUsers)['"])/i
    ),
  },
  {
    id: 'SEC-021',
    title: 'Potential prototype pollution from unsafe request object merge',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-1321',
    summary:
      'Merging untrusted request bodies directly into objects via Object.assign() or referencing __proto__/constructor.prototype allows attackers to inject properties across all JS objects.',
    blastRadius:
      'Authentication bypass, privilege escalation, denial of service, or downstream remote code execution in Node.js services.',
    remediation:
      'Validate and explicitly pick allowlisted fields (e.g., via Zod/schema) or store untrusted key-value pairs in a Map / Object.create(null).',
    safeExample: `const { displayName, timezone } = profileSchema.parse(req.body);\nObject.assign(profile, { displayName, timezone });`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(
      /(?:Object\.assign\s*\([^,\n]+,\s*(?:req\.(?:body|query)|request\.(?:body|query))\b|__proto__|constructor\.prototype)/i
    ),
  },
  {
    id: 'REL-014',
    title: 'Abrupt process.exit() inside runtime application code',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Crash Loop / Dropped Traffic',
    summary:
      'Calling process.exit() inside request handlers or library modules terminates the entire runtime immediately without draining in-flight HTTP requests or closing DB pools.',
    blastRadius:
      'Instant 502/503 spikes for unrelated users and container crash-loop storms under transient errors.',
    remediation:
      'Throw typed errors to be handled at the route/worker boundary and reserve controlled shutdown for SIGTERM/SIGINT handlers.',
    safeExample: `// Signal failure to supervisor via thrown error or graceful shutdown\nserver.close(() => db.end().finally(() => process.exitCode = 1));`,
    fileExtensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    match: regexLineMatcher(/\bprocess\.exit\s*\(/, {
      excludeFilePath: /(?:^|\/)(?:scripts\/|cli\/|bin\/|vite\.config\.|webpack\.config\.)/i,
      excludeLine: /exitCode/i,
    }),
  },
  {
    id: 'REL-015',
    title: 'Full-table random sort via ORDER BY RAND() / RANDOM()',
    category: 'disruption',
    severity: 'high',
    cweOrPattern: 'Database CPU Saturation',
    summary:
      'Executing ORDER BY RAND() or ORDER BY RANDOM() forces the database to assign random keys and sort the entire table on every query, ignoring all indexes.',
    blastRadius:
      '100% database CPU spikes, slow query pileups, and cascading outage across unrelated read/write endpoints as tables grow.',
    remediation:
      'Sample by indexed ID range, maintain a pre-shuffled cache, or use TABLESAMPLE for approximate random selection.',
    safeExample: `SELECT id, title FROM catalog\nWHERE id >= FLOOR(RANDOM() * (SELECT MAX(id) FROM catalog))\nLIMIT 10;`,
    fileExtensions: ['.sql', '.ts', '.tsx', '.js', '.jsx', '.py', '.go', '.rb', '.php'],
    match: regexLineMatcher(/\bORDER\s+BY\s+(?:RAND|RANDOM)\s*\(\s*\)/i),
  },
  // =========================================================================
  // MULTI-LANGUAGE (JAVA, .NET/C#, PHP, PYTHON) & CRYPTO RULES
  // =========================================================================
  {
    id: 'LANG-JAVA-001',
    title: 'Java unsafe deserialization or OS command execution',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-502 / CWE-78 (Java)',
    summary:
      'Calling ObjectInputStream.readObject() on untrusted streams or Runtime.getRuntime().exec() with dynamic input enables remote code execution in Java/Spring enterprise apps.',
    blastRadius:
      'Full server takeover, lateral movement inside internal networks, and exposure of regulated customer records.',
    remediation:
      'Use JSON/Protobuf with strict DTO types instead of Java serialization, and pass fixed argument arrays to ProcessBuilder without invoking a shell.',
    safeExample: `ProcessBuilder pb = new ProcessBuilder("/usr/bin/pdftotext", validatedPath);\npb.redirectErrorStream(true);\nProcess proc = pb.start();`,
    fileExtensions: ['.java', '.kt'],
    match: regexLineMatcher(/\b(?:ObjectInputStream\s*\(|\.readObject\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()/),
  },
  {
    id: 'LANG-DOTNET-001',
    title: '.NET unsafe BinaryFormatter or dynamic SQL command',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-502 / CWE-89 (.NET)',
    summary:
      'BinaryFormatter is deprecated due to remote code execution risk, and concatenating strings into SqlCommand allows SQL injection in ASP.NET applications.',
    blastRadius:
      'Arbitrary code execution on Windows/Linux app servers or full database exfiltration.',
    remediation:
      'Migrate BinaryFormatter to System.Text.Json and always use SqlParameter bindings for SqlCommand queries.',
    safeExample: `using var cmd = new SqlCommand("SELECT id, name FROM Users WHERE Email = @email", conn);\ncmd.Parameters.AddWithValue("@email", email);`,
    fileExtensions: ['.cs', '.vb'],
    match: regexLineMatcher(/\b(?:BinaryFormatter\b|new\s+SqlCommand\s*\([^)]*(?:\+|string\.Format|\$"))/),
  },
  {
    id: 'LANG-PHP-001',
    title: 'PHP dangerous execution, unserialize, or legacy mysql_* call',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-94 / CWE-502 / CWE-89 (PHP)',
    summary:
      'PHP functions like eval(), shell_exec(), unserialize(), and removed mysql_query() expose web portals to code injection, object injection, and SQL injection.',
    blastRadius:
      'Remote shell execution, website defacement, and database breach.',
    remediation:
      'Replace unserialize() with json_decode(), remove eval()/shell_exec(), and use PDO prepared statements.',
    safeExample: `$stmt = $pdo->prepare('SELECT id, email FROM users WHERE id = :id');\n$stmt->execute(['id' => (int) $userId]);`,
    fileExtensions: ['.php', '.phtml'],
    match: regexLineMatcher(/\b(?:eval|shell_exec|passthru|unserialize|mysql_query)\s*\(/),
  },
  {
    id: 'LANG-PY-001',
    title: 'Python unsafe pickle, yaml.load, or shell=True subprocess',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-502 / CWE-78 (Python)',
    summary:
      'pickle.loads(), yaml.load() without SafeLoader, and subprocess calls with shell=True can execute arbitrary Python or shell commands on untrusted inputs.',
    blastRadius:
      'Code execution in Django/Flask/FastAPI workers, data pipelines, and ML inference APIs.',
    remediation:
      'Use json.loads(), yaml.safe_load(), and pass an argument list with shell=False to subprocess.run().',
    safeExample: `import json, subprocess, yaml\ndata = yaml.safe_load(raw_text)\nsubprocess.run(["/usr/bin/ls", "-la", safe_dir], shell=False, check=True)`,
    fileExtensions: ['.py'],
    match: regexLineMatcher(/\b(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True)/),
  },
  {
    id: 'SEC-CRYPTO-001',
    title: 'Weak cryptographic hash algorithm (MD5 or SHA-1)',
    category: 'security',
    severity: 'medium',
    cweOrPattern: 'CWE-328',
    summary:
      'MD5 and SHA-1 are collision-prone and unsuitable for passwords, integrity tokens, or signatures across Java, .NET, PHP, Python, and JS services.',
    blastRadius:
      'Password cracking, forged checksums, and non-compliance with DPDP Rule 6 / RBI / NIST cryptographic baselines.',
    remediation:
      'Use Argon2id or bcrypt for passwords, and SHA-256 / SHA-384 for integrity digests.',
    safeExample: `// Use SHA-256 for digests or Argon2id/bcrypt for passwords\nMessageDigest digest = MessageDigest.getInstance("SHA-256");`,
    fileExtensions: ['.java', '.cs', '.php', '.py', '.ts', '.js', '.go'],
    match: regexLineMatcher(/\b(?:md5\s*\(|sha1\s*\(|MD5\.Create\s*\(|SHA1\.Create\s*\(|hashlib\.(?:md5|sha1)\s*\(|getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|createHash\s*\(\s*['"](?:md5|sha1)['"])/i),
  },
  // =========================================================================
  // CLOUD CONFIGURATION RULES (S3, IAM, ENCRYPTION)
  // =========================================================================
  {
    id: 'CLD-001',
    title: 'Publicly accessible cloud storage bucket configuration',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-284 (Cloud Storage)',
    summary:
      'Cloud storage buckets configured with public-read, public-read-write, or allUsers expose stored documents, backups, and PII directly to the internet.',
    blastRadius:
      'Mass data leak of customer KYC files, student records, invoices, or database snapshots.',
    remediation:
      'Block public bucket access at the account level and serve private objects only via short-lived signed URLs.',
    safeExample: `resource "aws_s3_bucket_public_access_block" "private" {\n  bucket                  = aws_s3_bucket.docs.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}`,
    fileExtensions: ['.tf', '.tfvars', '.yaml', '.yml', '.json'],
    match: regexLineMatcher(/(?:acl\s*=\s*["']public-read(?:-write)?["']|"allUsers"|"allAuthenticatedUsers")/i),
  },
  {
    id: 'CLD-002',
    title: 'Overly broad IAM wildcard permission (*)',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-250 (IAM Least Privilege)',
    summary:
      'IAM policies granting Action: "*" or actions = ["*"] violate least privilege and let any compromised workload administer the entire cloud account.',
    blastRadius:
      'Account-wide ransomware deletion, privilege escalation, and exfiltration of all cloud secrets and backups.',
    remediation:
      'Scope IAM actions and Resource ARNs strictly to the specific buckets, tables, or queues this workload needs.',
    safeExample: `"Action": ["s3:GetObject", "s3:PutObject"],\n"Resource": "arn:aws:s3:::prod-app-docs/*"`,
    fileExtensions: ['.tf', '.json', '.yaml', '.yml'],
    match: regexLineMatcher(/(?:"Action"\s*:\s*"\*"|"Action"\s*:\s*\[\s*"\*"\s*\]|actions\s*=\s*\[\s*"\*"\s*\])/i),
  },
  {
    id: 'CLD-003',
    title: 'Unencrypted cloud database, volume, or backup disk',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-311 (Cloud Encryption)',
    summary:
      'Setting encrypted = false or storage_encrypted = false stores regulated data in plaintext at rest.',
    blastRadius:
      'Violation of DPDP Rule 6 encryption expectations, RBI/SEBI directives, and exposure of snapshots if leaked.',
    remediation:
      'Enable encryption at rest using cloud-managed or customer-managed KMS keys.',
    safeExample: `storage_encrypted = true\nkms_key_id        = aws_kms_key.prod.arn`,
    fileExtensions: ['.tf', '.tfvars', '.yaml', '.yml'],
    match: regexLineMatcher(/\b(?:storage_encrypted|encrypted)\s*[:=]\s*false\b/i),
  },
  // =========================================================================
  // INFRASTRUCTURE FILES (DOCKER, TERRAFORM, KUBERNETES)
  // =========================================================================
  {
    id: 'INF-001',
    title: 'Dockerfile runs container as root (missing non-root USER)',
    category: 'security',
    severity: 'medium',
    cweOrPattern: 'CWE-250 (Container Hardening)',
    summary:
      'Dockerfiles without a USER directive run application processes as UID 0 (root), increasing container escape impact.',
    blastRadius:
      'A single app RCE grants root inside the container and widens lateral movement across Kubernetes nodes.',
    remediation:
      'Create a dedicated unprivileged user and switch to it with USER before ENTRYPOINT/CMD.',
    safeExample: `RUN addgroup -S app && adduser -S app -G app\nUSER app\nCMD ["node", "dist/server.js"]`,
    fileNamePatterns: [/(?:^|\/)Dockerfile(?:\.[^/]+)?$/i],
    match: (file, lines) => {
      const hasFrom = lines.some((l) => /^\s*FROM\s+/i.test(l));
      const hasNonRootUser = lines.some((l) => /^\s*USER\s+(?!root\b|0\b)\S+/i.test(l));
      if (!hasFrom || hasNonRootUser) return [];
      const idx = lines.findIndex((l) => /^\s*FROM\s+/i.test(l));
      return [
        {
          line: idx >= 0 ? idx + 1 : 1,
          column: 1,
          snippet: (lines[idx] ?? file.path).trim().slice(0, 140),
          detail: 'No non-root USER directive found in Dockerfile',
        },
      ];
    },
  },
  {
    id: 'INF-002',
    title: 'Container image uses mutable :latest tag',
    category: 'disruption',
    severity: 'medium',
    cweOrPattern: 'Supply Chain & Rollout Drift',
    summary:
      'Referencing :latest in Dockerfiles or Kubernetes manifests breaks reproducible builds and can silently pull breaking or compromised upstream images.',
    blastRadius:
      'Unexpected production outages on pod restarts and unverified upstream code entering production.',
    remediation:
      'Pin base and deployment images to a specific version tag or immutable SHA-256 digest.',
    safeExample: `FROM node:22.14-alpine3.20@sha256:<digest>`,
    fileNamePatterns: [/(?:^|\/)Dockerfile(?:\.[^/]+)?$/i, /\.ya?ml$/i],
    match: regexLineMatcher(/^\s*(?:FROM|image:)\s+\S+:latest(?:\s|$)/i),
  },
  {
    id: 'INF-003',
    title: 'Open firewall rule (0.0.0.0/0) on admin/database port',
    category: 'security',
    severity: 'critical',
    cweOrPattern: 'CWE-284 (Network Exposure)',
    summary:
      'Security groups allowing 0.0.0.0/0 ingress alongside SSH (22), RDP (3389), Postgres (5432), MySQL (3306), Redis (6379), or MongoDB (27017) expose infrastructure to the whole internet.',
    blastRadius:
      'Automated brute-force attacks, ransomware, and direct database compromise within minutes of deployment.',
    remediation:
      'Restrict admin and database ingress strictly to private VPC CIDRs, bastion hosts, or corporate VPN IPs.',
    safeExample: `cidr_blocks = ["10.0.0.0/16"] # Internal VPC only`,
    fileExtensions: ['.tf', '.tfvars', '.yaml', '.yml'],
    match: regexLineMatcher(/0\.0\.0\.0\/0/, {
      requireFileContent: /\b(?:from_port|to_port|port|containerPort)\s*[:=]\s*(?:22|3389|5432|3306|6379|27017)\b/i,
      excludeLine: /egress|0\.0\.0\.0\/0\s*#\s*allow-public-web/i,
    }),
  },
  // =========================================================================
  // MOBILE APP SECURITY RULES (ANDROID & iOS)
  // =========================================================================
  {
    id: 'MOB-001',
    title: 'Insecure AndroidManifest flag (debuggable, backup, or cleartext)',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-489 / CWE-319 (Android)',
    summary:
      'Enabling android:debuggable="true", android:allowBackup="true", or android:usesCleartextTraffic="true" exposes app memory, backups, or plaintext network traffic.',
    blastRadius:
      'Extraction of stored tokens/PII via adb backup or interception of mobile API calls on public Wi-Fi.',
    remediation:
      'Set android:debuggable="false", android:allowBackup="false", and android:usesCleartextTraffic="false" for release builds.',
    safeExample: `<application\n  android:debuggable="false"\n  android:allowBackup="false"\n  android:usesCleartextTraffic="false">`,
    fileNamePatterns: [/AndroidManifest\.xml$/i],
    match: regexLineMatcher(/android:(?:debuggable|allowBackup|usesCleartextTraffic)\s*=\s*"true"/i),
  },
  {
    id: 'MOB-002',
    title: 'iOS App Transport Security (ATS) globally disabled',
    category: 'security',
    severity: 'high',
    cweOrPattern: 'CWE-319 (iOS ATS)',
    summary:
      'NSAllowsArbitraryLoads allows the iOS app to send sensitive requests over unencrypted HTTP.',
    blastRadius:
      'Session hijacking and man-in-the-middle interception on untrusted mobile networks.',
    remediation:
      'Remove NSAllowsArbitraryLoads or scope temporary exceptions strictly to a single legacy non-sensitive domain.',
    safeExample: `<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <false/>\n</dict>`,
    fileNamePatterns: [/Info\.plist$/i],
    match: (file, lines) => {
      const results: RuleMatch[] = [];
      for (let i = 0; i < lines.length; i++) {
        if (/NSAllowsArbitraryLoads/i.test(lines[i])) {
          const next = lines[i + 1] ?? '';
          if (/<true\s*\/>/i.test(lines[i]) || /<true\s*\/>/i.test(next)) {
            results.push({
              line: i + 1,
              column: 1,
              snippet: `${lines[i].trim()} ${next.trim()}`.trim().slice(0, 140),
              detail: 'iOS Info.plist disables HTTPS enforcement via NSAllowsArbitraryLoads',
            });
          }
        }
      }
      return results;
    },
  },
  // =========================================================================
  // AUDIT & ACCESS LOGGING CHECK
  // =========================================================================
  {
    id: 'LOG-001',
    title: 'Auth or API handler lacks structured access/security logging',
    category: 'security',
    severity: 'medium',
    cweOrPattern: 'CWE-778 (Insufficient Logging)',
    summary:
      'Controller, route, or authentication files without structured logging hinder breach forensics and fail CERT-In / DPDP audit-trail expectations.',
    blastRadius:
      'Teams cannot detect brute-force attacks, unauthorized record access, or reconstruct incidents for regulators within the required 6-hour CERT-In reporting window.',
    remediation:
      'Add structured audit logging (without passwords/tokens) for login attempts, permission failures, and data exports/mutations.',
    safeExample: `logger.info({ event: 'auth.login.succeeded', userId: user.id, ip: req.ip }, 'User signed in');`,
    fileExtensions: ['.ts', '.js', '.java', '.cs', '.php', '.py'],
    match: (file, lines) => {
      const isHandlerFile = /(?:auth|login|controller|route|handler|api\/|views\.py|security)/i.test(file.path);
      const isTestOrUi = /(?:\.test\.|\.spec\.|components\/|__tests__|migrations\/)/i.test(file.path);
      if (!isHandlerFile || isTestOrUi || lines.length < 15) return [];
      const hasHandlerLogic = /(?:app\.(?:post|put|delete)|router\.(?:post|put|delete)|@PostMapping|@HttpPost|def\s+login|function\s+login|password|token)/i.test(file.content);
      const hasLogging = /\b(?:logger\.|logging\.|log\.(?:info|warn|error|debug)|log4j|ILogger|_logger|error_log|winston|pino|morgan|Serilog|Monolog|auditLog)/i.test(file.content);
      if (!hasHandlerLogic || hasLogging) return [];
      return [
        {
          line: 1,
          column: 1,
          snippet: file.path,
          detail: 'Handler/auth file contains no structured access or security event logger calls',
        },
      ];
    },
  },
  // =========================================================================
  // ATTACK-PATTERN PACK (2026 fintech/API incidents: leaked client certs,
  // cloud compromise, mimicked payout APIs, machine-speed automation)
  // =========================================================================
  {
    id: 'SEC-051', title: 'Client certificate / private key material in repo or config', category: 'security', severity: 'critical', cweOrPattern: 'CWE-798 / CWE-312',
    summary: 'mTLS client certificates and private keys (.p12/.pfx/.pem/.key) committed to a repo or baked into images can be leaked and replayed against production APIs — the exact pattern in recent payout heists.',
    blastRadius: 'Attacker impersonates a trusted machine (bank/partner) and calls production payout/admin APIs as if legitimate.',
    remediation: 'Remove key material from git history, rotate/revoke the certificate, store keys in KMS/HSM or a secrets manager, use short-lived certs with automated rotation and revocation checks.',
    safeExample: `// Load via KMS/HSM-backed secret store at runtime; never commit .p12/.pem files.\nconst cert = await secrets.get('partner-mtls-cert');`,
    match: regexLineMatcher(/(?:-----BEGIN (?:CERTIFICATE|PRIVATE KEY)-----|\.(?:p12|pfx|keystore|jks)\b|client[_-]?(?:cert|certificate|key)\s*[:=]\s*['"][^'"]+\.(?:pem|crt|cer|key|p12|pfx)['"])/i, { excludeLine: /(?:example|placeholder|test|fixture)/i }),
  },
  {
    id: 'SEC-052', title: 'Payout/transfer API without idempotency, limit or approval guard', category: 'security', severity: 'critical', cweOrPattern: 'CWE-840 (Business Logic)',
    summary: 'Payout, transfer, refund or escrow-release handlers with no idempotency key, amount/velocity limit, dual approval or anomaly check can be replayed at machine speed.',
    blastRadius: 'Hundreds of unauthorised payouts in hours before humans notice, as in recent escrow-account incidents.',
    remediation: 'Require idempotency keys, per-account amount and velocity caps, maker-checker approval above thresholds, beneficiary allowlists, and real-time anomaly alerts with an automatic kill switch.',
    safeExample: `await payout({ idempotencyKey, amount, beneficiary, approvedBy }); // caps + velocity checked server-side`,
    match: (file, lines) => {
      const isPayout = /(?:payout|transfer|escrow|refund|disburs)/i.test(file.path + file.content.slice(0, 4000));
      const hasHandler = /(?:app|router)\.(?:post|put)\s*\(|@PostMapping|def\s+\w*(?:payout|transfer)/i.test(file.content);
      const hasGuard = /(?:idempoten|velocity|dailyLimit|amountLimit|maxAmount|maker|checker|dualApproval|allowlist|anomaly|killSwitch|rateLimit)/i.test(file.content);
      if (!isPayout || !hasHandler || hasGuard || /(?:\.test\.|__tests__)/i.test(file.path)) return [];
      return [{ line: 1, column: 1, snippet: file.path, detail: 'Payout/transfer handler has no idempotency, limit, approval or anomaly guard' }];
    },
  },
  {
    id: 'SEC-053', title: 'Webhook handler without signature verification', category: 'security', severity: 'critical', cweOrPattern: 'CWE-347',
    summary: 'Payment/bank webhook endpoints that trust the payload without HMAC/signature verification can be forged by anyone who finds the URL.',
    blastRadius: 'Fake payment-success/payout events credit wallets or release orders without real money moving.',
    remediation: 'Verify the provider signature (HMAC-SHA256, timing-safe compare) on the raw body before trusting any field; reject replays with timestamp + event-id dedupe.',
    safeExample: `if (!verifySignature(rawBody, req.headers['x-signature'], secret)) return res.status(400).end();`,
    match: (file) => {
      const isWebhook = /webhook/i.test(file.path) && /(?:app|router)\.post|@PostMapping|def\s+\w*webhook/i.test(file.content);
      const verified = /(?:signature|hmac|createHmac|timingSafeEqual|verify)/i.test(file.content);
      if (!isWebhook || verified || /(?:\.test\.|__tests__)/i.test(file.path)) return [];
      return [{ line: 1, column: 1, snippet: file.path, detail: 'Webhook handler shows no signature/HMAC verification' }];
    },
  },
  {
    id: 'SEC-054', title: 'JWT verification disabled or alg=none accepted', category: 'security', severity: 'critical', cweOrPattern: 'CWE-347 / CWE-287',
    summary: 'Decoding JWTs without verifying signature/algorithm lets attackers forge admin or partner tokens.',
    blastRadius: 'Full authentication bypass with a self-made token.',
    remediation: 'Always verify signature with a pinned algorithm allowlist (RS256/ES256), check iss/aud/exp, and never trust jwt.decode() output for authorization.',
    safeExample: `const claims = jwt.verify(token, publicKey, { algorithms: ['RS256'], audience: 'api' });`,
    match: regexLineMatcher(/(?:jwt\.decode\s*\(|algorithms?\s*[:=]\s*\[?\s*['"]none['"]|verify_signature['"]?\s*[:=]\s*False|options\s*=\s*\{\s*['"]verify_signature['"]\s*:\s*False)/i),
  },
  {
    id: 'SEC-055', title: 'Cloud metadata endpoint reachable (169.254.169.254)', category: 'security', severity: 'critical', cweOrPattern: 'CWE-918 (SSRF)',
    summary: 'Code or config referencing the cloud metadata IP, or SSRF-prone fetchers without metadata blocking, can leak IAM credentials from compromised containers.',
    blastRadius: 'Cloud account takeover from a single SSRF or container escape.',
    remediation: 'Enforce IMDSv2, block 169.254.169.254/100.100.100.200 in egress and SSRF allowlists, and scope instance roles to least privilege.',
    safeExample: `// Egress policy: deny 169.254.0.0/16; require IMDSv2 hop limit 1.`,
    match: regexLineMatcher(/(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/),
  },
  {
    id: 'SEC-056', title: 'Kubernetes pod: privileged, hostNetwork or automounted SA token', category: 'security', severity: 'high', cweOrPattern: 'CWE-250',
    summary: 'Privileged pods, host networking/PID, or automounted service-account tokens turn a container compromise into cluster/cloud compromise.',
    blastRadius: 'Attacker pivots from one pod to secrets, other workloads and cloud credentials.',
    remediation: 'Run non-root, drop ALL capabilities, set automountServiceAccountToken: false unless needed, and apply Pod Security Standards (restricted).',
    safeExample: `securityContext: { runAsNonRoot: true, capabilities: { drop: ['ALL'] } }\nautomountServiceAccountToken: false`,
    match: regexLineMatcher(/(?:privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|automountServiceAccountToken\s*:\s*true|allowPrivilegeEscalation\s*:\s*true)/),
  },
  {
    id: 'SEC-057', title: 'Long-lived cloud access keys in config or CI', category: 'security', severity: 'high', cweOrPattern: 'CWE-798',
    summary: 'Static AWS/GCP/Azure keys in env files, CI variables or code outlive people and projects and are prime leak targets.',
    blastRadius: 'Persistent cloud access even after password resets; used to reach production API servers and storage.',
    remediation: 'Use OIDC federation / workload identity with short-lived tokens; rotate and delete static keys; alert on key creation.',
    safeExample: `# GitHub Actions: use aws-actions/configure-aws-credentials with role-to-assume (OIDC), no static keys.`,
    match: regexLineMatcher(/(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|GOOGLE_APPLICATION_CREDENTIALS\s*[:=]\s*['"][^'"]+\.json|AZURE_CLIENT_SECRET)\s*[:=]/),
  },
  {
    id: 'SEC-058', title: 'Auth/payment endpoint without rate limiting', category: 'security', severity: 'high', cweOrPattern: 'CWE-307 / CWE-799',
    summary: 'Login, OTP, payout and API-key endpoints without rate limits or lockout are brute-forced and replayed by automated/AI agents at machine speed.',
    blastRadius: 'Credential stuffing, OTP exhaustion and payout flooding before detection.',
    remediation: 'Add per-IP + per-account rate limits, exponential backoff/lockout, CAPTCHA/bot controls on auth, and velocity alerts on money movement.',
    safeExample: `app.post('/login', rateLimit({ windowMs: 60_000, max: 10 }), loginHandler);`,
    match: (file) => {
      const sensitive = /(?:login|otp|payout|transfer|auth)/i.test(file.path);
      const hasRoute = /(?:app|router)\.post\s*\(/i.test(file.content);
      const limited = /(?:rateLimit|rate-limit|throttle|lockout|backoff|limiter)/i.test(file.content);
      if (!sensitive || !hasRoute || limited || /(?:\.test\.|components\/)/i.test(file.path)) return [];
      return [{ line: 1, column: 1, snippet: file.path, detail: 'Sensitive endpoint file shows no rate limiting / lockout' }];
    },
  },
  {
    id: 'SEC-059', title: 'Admin/internal API route without auth middleware', category: 'security', severity: 'critical', cweOrPattern: 'CWE-862 (Missing Authorization)',
    summary: 'Admin, internal, payout or config routes registered without authentication/authorization middleware are one URL guess away from takeover.',
    blastRadius: 'Unauthenticated admin actions, config changes or money movement.',
    remediation: 'Protect every non-public route with authn + authz middleware, deny by default, and add tests that unauthenticated calls return 401/403.',
    safeExample: `router.post('/admin/payouts', requireAuth, requireRole('ops'), handler);`,
    match: regexLineMatcher(/(?:app|router)\.(?:get|post|put|delete|patch)\s*\(\s*['"`]\/(?:admin|internal|payouts?|escrow|config|debug)[^'"`]*['"`]\s*,\s*(?:async\s*)?\(/i),
  },
  {
    id: 'SEC-060', title: 'mTLS/API trust based only on certificate, no request signing or IP allowlist', category: 'security', severity: 'high', cweOrPattern: 'CWE-295 / CWE-352',
    summary: 'Partner/bank APIs that trust a client certificate alone — no per-request HMAC signature, timestamp/nonce, IP allowlist or cert-expiry/revocation monitoring — fall to a single leaked cert.',
    blastRadius: 'One leaked certificate becomes unlimited, undetectable API impersonation.',
    remediation: 'Layer defences: short-lived rotated certs + per-request signing with nonce/timestamp, IP allowlists, cert expiry/revocation alerts, and anomaly detection on request patterns.',
    safeExample: `// Verify cert AND HMAC signature + timestamp window + source IP allowlist on every payout call.`,
    match: (file) => {
      const mtls = /(?:mtls|clientCert|requestCert|ssl_client|mutual[_-]?tls)/i.test(file.content);
      const layered = /(?:hmac|signature|nonce|allowlist|whitelist|timestamp)/i.test(file.content);
      if (!mtls || layered || /(?:\.test\.|__tests__)/i.test(file.path)) return [];
      return [{ line: 1, column: 1, snippet: file.path, detail: 'mTLS present but no request signing / nonce / IP allowlist layer found' }];
    },
  },
  {
    id: 'SEC-061', title: 'Debug/actuator/metrics endpoint exposed in production config', category: 'security', severity: 'high', cweOrPattern: 'CWE-489',
    summary: 'Spring Actuator, /debug, /metrics, heapdump or env endpoints exposed without auth leak secrets and internal topology.',
    blastRadius: 'Credential and config disclosure leading to full compromise.',
    remediation: 'Disable or auth-protect management endpoints, bind them to localhost/admin network only, never expose env/heapdump.',
    safeExample: `management.endpoints.web.exposure.include=health,info`,
    match: regexLineMatcher(/(?:management\.endpoints\.web\.exposure\.include\s*=\s*\*|actuator\/(?:env|heapdump|configprops)|['"`]\/(?:debug|actuator|metrics|heapdump)['"`]\s*[,)]|DEBUG\s*[:=]\s*(?:true|True|1)\b.*(?:prod|production))/i),
  },
  {
    id: 'SEC-062', title: 'No reconciliation / balance-drift check around money movement', category: 'security', severity: 'high', cweOrPattern: 'CWE-840 (Business Logic)',
    summary: 'Escrow/payout systems without continuous reconciliation between ledger, bank balance and payout records detect heists days late.',
    blastRadius: 'Unauthorised payouts drain escrow for days before anyone notices.',
    remediation: 'Reconcile ledger vs bank/escrow balance in near-real time, alert on drift and unusual beneficiary/velocity patterns, and auto-freeze payouts on mismatch.',
    safeExample: `// Every 5 min: assert ledgerBalance === bankBalance; on drift -> freeze payouts + page on-call.`,
    match: (file) => {
      const money = /(?:escrow|payout|ledger)/i.test(file.path + file.content.slice(0, 3000));
      const reconciles = /(?:reconcil|balanceCheck|drift|ledgerBalance|freeze)/i.test(file.content);
      if (!money || reconciles || /(?:\.test\.|__tests__|components\/)/i.test(file.path)) return [];
      return [{ line: 1, column: 1, snippet: file.path, detail: 'Money-movement code shows no reconciliation / drift-freeze check' }];
    },
  },

  // WORLD-THREAT PACK 2026.12.6: identity, supply chain, edge, BOLA, fail-open, AI
  {
    id: 'SEC-063', title: 'OAuth/access token stored in localStorage', category: 'security', severity: 'critical', cweOrPattern: 'CWE-922',
    summary: 'Tokens in localStorage are readable by any XSS and infostealers; stolen OAuth refresh tokens drove major SaaS supply-chain breaches.',
    blastRadius: 'Session/account takeover without password or MFA.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"`](?:access[_-]?token|refresh[_-]?token|auth[_-]?token|jwt|session)/i),
  },
  {
    id: 'SEC-064', title: 'CI workflow uses pull_request_target with checkout of PR code', category: 'security', severity: 'critical', cweOrPattern: 'CWE-829',
    summary: 'pull_request_target runs with secrets; checking out untrusted PR code lets forks steal CI/cloud tokens (supply-chain worm pattern).',
    blastRadius: 'CI token theft, poisoned releases, worm spread to maintainers.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/pull_request_target/i, { requireFileContent: /actions\/checkout/i }),
  },
  {
    id: 'SEC-065', title: 'Dependency install scripts / remote code in build', category: 'security', severity: 'high', cweOrPattern: 'CWE-829',
    summary: 'postinstall/preinstall scripts and curl-pipe-shell in builds execute third-party code with developer/CI privileges.',
    blastRadius: 'Supply-chain compromise of every downstream user.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:\"(?:pre|post)install\"\s*:|curl[^|\n]*\|\s*(?:sh|bash)|wget[^|\n]*\|\s*(?:sh|bash))/i),
  },
  {
    id: 'SEC-066', title: 'Remote desktop / SMB / admin port exposed to internet', category: 'security', severity: 'critical', cweOrPattern: 'CWE-668',
    summary: 'RDP 3389, SMB 445, Telnet, VNC or database ports open to 0.0.0.0/0 are ransomware\'s favourite doors.',
    blastRadius: 'Brute-force, exploit, ransomware entry.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:3389|445|23|5900|27017|6379|9200)[^\n]*(?:0\.0\.0\.0\/0|::\/0)|(?:0\.0\.0\.0\/0|::\/0)[^\n]*(?:3389|445|5900)/i),
  },
  {
    id: 'SEC-067', title: 'Default or weak admin credentials', category: 'security', severity: 'critical', cweOrPattern: 'CWE-1392',
    summary: 'admin/admin, password123 and vendor defaults on portals, VPNs and IoT/edge devices are scanned continuously.',
    blastRadius: 'Instant admin takeover of edge/app.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:admin|root|user)\s*[:=]\s*['\"](?:admin|password|password123|123456|changeme|letmein)['\"]/i),
  },
  {
    id: 'SEC-068', title: 'IDOR/BOLA: object fetched by user-supplied id without ownership check', category: 'security', severity: 'critical', cweOrPattern: 'CWE-639',
    summary: 'Handlers fetching records by req.params.id without tenant/owner scoping let any user read others\' data — OWASP A01/API1.',
    blastRadius: 'Mass data breach by enumerating ids.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:findById|findUnique|get_object_or_404)\s*\([^)]*(?:req\.params|params\.id|request\.args)/i),
  },
  {
    id: 'SEC-069', title: 'Mass assignment from request body', category: 'security', severity: 'high', cweOrPattern: 'CWE-915',
    summary: 'Passing req.body directly into create/update lets attackers set role/isAdmin/balance fields.',
    blastRadius: 'Privilege escalation and balance tampering.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:create|update|save)\s*\(\s*(?:req\.body|request\.body|request\.json)/i),
  },
  {
    id: 'SEC-070', title: 'Fail-open error handling in auth/payment path', category: 'security', severity: 'critical', cweOrPattern: 'CWE-636',
    summary: 'Catch blocks returning true/allow/next() on error turn outages and malformed input into auth bypass (OWASP A10).',
    blastRadius: 'Authentication/payment checks silently skipped.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/catch[^{]*\{[^}]*(?:return\s+true|next\s*\(\s*\)|allow\s*=\s*true)/i),
  },
  {
    id: 'SEC-071', title: 'Unrestricted file upload', category: 'security', severity: 'critical', cweOrPattern: 'CWE-434',
    summary: 'Uploads without type/size/AV checks and web-served storage lead to webshells and stored XSS.',
    blastRadius: 'Remote code execution on server.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:multer|upload\.single|upload\.array|FileUpload|move_uploaded_file)/i, { excludeFile: /(?:fileFilter|limits\s*:|mimetype|allowedTypes)/i }),
  },
  {
    id: 'SEC-072', title: 'XXE: XML parser with external entities enabled', category: 'security', severity: 'high', cweOrPattern: 'CWE-611',
    summary: 'XML parsers resolving external entities leak files and trigger SSRF.',
    blastRadius: 'File disclosure, internal network access.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:resolve_entities\s*=\s*True|XMLParser\s*\([^)]*resolve|DocumentBuilderFactory|libxml_disable_entity_loader\s*\(\s*false)/i),
  },
  {
    id: 'SEC-073', title: 'Server-side template injection / eval of user input', category: 'security', severity: 'critical', cweOrPattern: 'CWE-94',
    summary: 'Rendering user input as template/code (render_template_string, eval, Function) is direct RCE.',
    blastRadius: 'Full server takeover.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:render_template_string|new\s+Function\s*\(|eval\s*\(\s*(?:req|request|input|user))/i),
  },
  {
    id: 'SEC-074', title: 'GraphQL introspection / unbounded query depth in production', category: 'security', severity: 'medium', cweOrPattern: 'CWE-200',
    summary: 'Introspection plus no depth/complexity limit exposes schema and enables DoS/data scraping.',
    blastRadius: 'API mapping, resource exhaustion.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:introspection\s*:\s*true|graphiql\s*:\s*true|playground\s*:\s*true)/i),
  },
  {
    id: 'SEC-075', title: 'PII/secrets written to logs or analytics', category: 'security', severity: 'high', cweOrPattern: 'CWE-532',
    summary: 'Logging passwords, OTPs, tokens, Aadhaar/PAN/card data creates a second breach target and DPDP liability.',
    blastRadius: 'Credential/PII leak from log access.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:console\.log|logger\.\w+|print)\s*\([^)]*(?:password|otp|token|aadhaar|pan\b|cardNumber|cvv)/i),
  },
  {
    id: 'SEC-076', title: 'Password reset / OTP token weak or non-expiring', category: 'security', severity: 'high', cweOrPattern: 'CWE-640',
    summary: 'Predictable, long-lived or reusable reset/OTP tokens enable account takeover at scale.',
    blastRadius: 'Mass account takeover.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:resetToken|otp)\s*[:=]\s*(?:Math\.random|Date\.now|uuidv1)/i),
  },
  {
    id: 'SEC-077', title: 'MFA optional / SMS-only for admin or payout actions', category: 'security', severity: 'high', cweOrPattern: 'CWE-308',
    summary: 'Admin, VPN and payout approvals without phishing-resistant MFA fall to help-desk social engineering and MFA fatigue.',
    blastRadius: 'Admin takeover despite strong passwords.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:mfa|twoFactor|2fa)[^\n]*(?:optional|disabled|false)|smsOtpOnly\s*[:=]\s*true/i),
  },
  {
    id: 'SEC-078', title: 'Backup unencrypted, online-only or never restore-tested', category: 'security', severity: 'high', cweOrPattern: 'CWE-311',
    summary: 'Ransomware deletes/encrypts online backups; untested backups fail when needed.',
    blastRadius: 'Unrecoverable data loss / ransom payment.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:backup[^\n]*(?:encrypt\s*[:=]\s*false|public\s*[:=]\s*true)|skipBackup\s*[:=]\s*true)/i),
  },
  {
    id: 'SEC-079', title: 'LLM/AI agent with unrestricted tools or prompt-injection surface', category: 'security', severity: 'high', cweOrPattern: 'CWE-1427',
    summary: 'AI agents given shell/SQL/payment tools without allowlists, approval and output validation can be prompt-injected into actions.',
    blastRadius: 'Automated data exfiltration or money movement by injected instructions.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:tools\s*:\s*\[[^\]]*(?:shell|exec|sql|payment|transfer)|dangerouslyAllow|allowDangerous)/i),
  },
  {
    id: 'SEC-080', title: 'Hot wallet / signing key online in app config', category: 'security', severity: 'critical', cweOrPattern: 'CWE-798',
    summary: 'Crypto/payment signing keys kept hot in app servers/env enable instant, irreversible drainage.',
    blastRadius: 'Total funds loss in minutes.',
    remediation: 'Apply least privilege, deny-by-default, phishing-resistant MFA, short-lived scoped tokens, patch internet-facing edge first, and alert on abuse. See THREAT-COVERAGE.md for the incident pattern and full fix.',
    safeExample: `// Deny by default; scope tokens; verify server-side; log and alert.`,
    match: regexLineMatcher(/(?:privateKey|signingKey|mnemonic|seedPhrase)\s*[:=]\s*['\"][A-Za-z0-9 ]{20,}['\"]/i),
  },

  {
    id: 'SEC-081', title: 'Source maps shipped to production', category: 'security', severity: 'medium', cweOrPattern: 'CWE-540',
    summary: 'Public .map files expose original source, comments, internal paths and logic to anyone who views page source.',
    blastRadius: 'Attackers read your real code and find weak spots faster; vendor IP leaks.',
    remediation: 'Ask your website vendor to disable source maps in the production build (sourcemap: false) or upload them only to your error tracker, then redeploy and confirm the .map URL returns 404.',
    safeExample: `// vite.config: build: { sourcemap: false } // maps kept private in error tracker`,
    match: regexLineMatcher(/(?:sourcemap\s*[:=]\s*true|sourceMappingURL\s*=\s*\S+\.map|devtool\s*:\s*['"]source-map['"])/i),
  },
  {
    id: 'SEC-082', title: 'Staging/dev/internal URLs in shipped code or config', category: 'security', severity: 'medium', cweOrPattern: 'CWE-540',
    summary: 'Staging, dev, test or internal hostnames in production code hand attackers a map of weaker environments to try first.',
    blastRadius: 'Staging usually has weaker passwords and real data copies; it becomes the entry point.',
    remediation: 'Have your vendor remove staging/dev/internal URLs from production builds, keep them in environment config per deployment, and put staging behind login/VPN with no real customer data.',
    safeExample: `// API base from environment config per deployment; staging behind SSO/VPN`,
    match: regexLineMatcher(/https?:\/\/(?:staging|dev|test|qa|uat|internal|preprod)[.-][a-z0-9.-]+|https?:\/\/[a-z0-9.-]+\.local\b/i),
  },
  {
    id: 'SEC-083', title: 'Hardcoded employee email addresses in shipped code', category: 'security', severity: 'low', cweOrPattern: 'CWE-359',
    summary: 'Named employee emails in public code/config feed phishing, help-desk impersonation and org-chart harvesting.',
    blastRadius: 'Targeted phishing against named staff, including finance and IT approvers.',
    remediation: 'Replace personal addresses in shipped code with role mailboxes (support@, it@) or server-side config, and remind staff that named approvers get impersonated — verify payment changes by callback.',
    safeExample: `// alerts to it@yourcompany.in (role mailbox), never a named person in client code`,
    match: regexLineMatcher(/(?:adminEmail|ownerEmail|alertEmail|contactEmail)\s*[:=]\s*['"][a-z]+\.[a-z]+@[a-z0-9.-]+\.[a-z]{2,}['"]/i),
  },
  {
    id: 'SEC-084', title: 'Public cloud storage bucket URL in code/config', category: 'security', severity: 'high', cweOrPattern: 'CWE-732',
    summary: 'S3/GCS/Azure blob URLs in shipped code often point at buckets that allow public listing or download of uploads and backups.',
    blastRadius: 'Customer documents, invoices or backups downloadable by anyone who guesses or finds the URL.',
    remediation: 'Ask your vendor to confirm the bucket blocks public access, serve files via signed expiring URLs, and rotate anything sensitive that was ever public. Test the bucket URL logged out.',
    safeExample: `// private bucket + signed URL (expires in minutes) generated server-side`,
    match: regexLineMatcher(/(?:[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.amazonaws\.com|storage\.googleapis\.com\/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net)/i),
  },
  {
    id: 'SEC-085', title: 'Swagger/OpenAPI docs exposed in production config', category: 'security', severity: 'medium', cweOrPattern: 'CWE-540',
    summary: 'Public API docs list every endpoint, parameter and admin route — a ready-made attack menu.',
    blastRadius: 'Attackers enumerate admin/payment endpoints without guessing.',
    remediation: 'Disable Swagger/OpenAPI UI in production or put it behind staff login; keep docs in your internal wiki for vendors who need them.',
    safeExample: `// swagger enabled only when NODE_ENV !== 'production'`,
    match: regexLineMatcher(/(?:swagger|openapi|api-docs)[^\n]*(?:enabled\s*[:=]\s*true|setup\s*\(|serve\s*\()/i),
  },
  {
    id: 'SEC-086', title: 'Directory listing / autoindex enabled', category: 'security', severity: 'medium', cweOrPattern: 'CWE-548',
    summary: 'Autoindex lets anyone browse folders and download backups, uploads and config files by name.',
    blastRadius: 'Public browsing of files never meant to be linked.',
    remediation: 'Turn autoindex off on the web server (nginx autoindex off; Apache Options -Indexes), then test a folder URL logged out — it should return 403/404.',
    safeExample: `// nginx: autoindex off;  Apache: Options -Indexes`,
    match: regexLineMatcher(/(?:autoindex\s+on|Options\s+\+?Indexes\b|directoryListing\s*[:=]\s*true)/i),
  },
  {
    id: 'SEC-087', title: 'Session replay/analytics capturing sensitive input', category: 'security', severity: 'high', cweOrPattern: 'CWE-359',
    summary: 'Replay/analytics tools recording form input can capture passwords, OTPs, card and Aadhaar/PAN entries and send them to a third party.',
    blastRadius: 'Customer credentials and DPDP-regulated data leak to an analytics vendor.',
    remediation: 'Mask all inputs in replay tools (maskAllInputs), exclude login/payment/KYC pages entirely, and get the vendor to confirm in writing what is captured and where it is stored.',
    safeExample: `// replay init: maskAllInputs: true; exclude /login, /pay, /kyc routes`,
    match: regexLineMatcher(/(?:fullstory|hotjar|logrocket|clarity|sessionReplay)[^\n]*(?:maskAllInputs\s*[:=]\s*false|recordInput|unmask)/i),
  },
  {
    id: 'SEC-088', title: 'Client-side API key in shipped JS/config', category: 'security', severity: 'high', cweOrPattern: 'CWE-798',
    summary: 'API keys in browser-shipped JS/config are public — anyone can copy and abuse them against your quota, billing or data.',
    blastRadius: 'Quota/billing abuse, data access, impersonation of your app.',
    remediation: 'Move the key server-side behind your own API, restrict any truly public key by domain/referrer and scope, and rotate the exposed key — assume it is already copied.',
    safeExample: `// browser calls your server; server holds the key in env/secret manager`,
    match: regexLineMatcher(/(?:apiKey|api_key|clientSecret)\s*[:=]\s*['"][A-Za-z0-9_\-]{20,}['"]/i),
  },

];

export const RULE_PACK_VERSION = '2026.12.7';

const MAX_CUSTOM_PATTERN_LENGTH = 240;

export function compileCustomRules(customRules: CustomRuleDefinition[] = []): AuditRule[] {
  const compiled: AuditRule[] = [];
  for (const def of customRules) {
    if (!def.id.trim() || !def.pattern.trim() || def.pattern.length > MAX_CUSTOM_PATTERN_LENGTH) {
      continue;
    }
    let re: RegExp;
    try {
      re = new RegExp(def.pattern, def.caseInsensitive === false ? 'g' : 'gi');
    } catch {
      continue;
    }
    const extensions = def.fileExtensions
      ?.map((ext) => ext.trim().toLowerCase())
      .filter(Boolean)
      .map((ext) => (ext.startsWith('.') ? ext : `.${ext}`));

    compiled.push({
      id: def.id.trim(),
      title: def.title.trim() || def.id.trim(),
      category: def.category,
      severity: def.severity,
      cweOrPattern: def.cweOrPattern?.trim() || 'Custom Policy Rule',
      summary: `Custom local policy rule matching pattern /${def.pattern}/.`,
      blastRadius: 'Flagged by your organization’s local Comply OS custom rulepack.',
      remediation: def.remediation.trim() || 'Review and refactor this line to satisfy your local policy.',
      safeExample: `// Satisfy custom rule ${def.id.trim()}\n// Remove or guard the matched pattern before rollout.`,
      fileExtensions: extensions && extensions.length > 0 ? extensions : undefined,
      match: regexLineMatcher(re),
    });
  }
  return compiled;
}

export const DEFAULT_POLICY: AuditPolicy = {
  disabledRuleIds: [],
  blockOnNewCritical: true,
  blockOnNewHighSecurity: true,
  blockOnNewHighDisruption: true,
  maxTotalCritical: 0,
  maxTotalHigh: 5,
  requireRollbackGuard: true,
  customRules: [],
};
