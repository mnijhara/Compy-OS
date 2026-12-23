import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  SAMPLE_GITHUB_AUDIT_JSON,
  SAMPLE_WEBSITE_SNAPSHOT,
  auditGitHubActionsYaml,
  auditGitHubRepoJson,
  auditWebsiteSnapshot,
  auditWorkspaceWorkflows,
  exportGitHubAuditMarkdown,
  exportUnifiedInfoSecDossierMarkdown,
  exportWebsiteAuditMarkdown,
  generateGitHubAuditScript,
  generateWebsiteAuditScript,
  normalizeGitHubRepoSlug,
  scoreToGrade,
  validateAuditUrl,
} from './liveAudit';
import { runLocalAudit } from './analyzer';
import { SAMPLE_WORKSPACES } from '../data/samples';

test('validates website URLs and normalizes GitHub owner/repo slugs', () => {
  const okUrl = validateAuditUrl('complyos.online/');
  assert.equal(okUrl.valid, true);
  if (okUrl.valid) {
    assert.equal(okUrl.url, 'https://complyos.online');
    assert.equal(okUrl.hostname, 'complyos.online');
  }
  assert.equal(validateAuditUrl('ftp://bad.host').valid, false);
  assert.equal(validateAuditUrl('').valid, false);

  const okRepo = normalizeGitHubRepoSlug('https://github.com/mnijhara/Compy-OS.git');
  assert.equal(okRepo.valid, true);
  if (okRepo.valid) assert.equal(okRepo.slug, 'mnijhara/Compy-OS');
  assert.equal(normalizeGitHubRepoSlug('not-a-repo').valid, false);
});

test('audits live website snapshot JSON including redirect chain, headers, TLS expiry, security.txt, and robots.txt', () => {
  const result = auditWebsiteSnapshot({
    targetUrl: 'https://portal.example-corp.internal',
    rawHeaders: SAMPLE_WEBSITE_SNAPSHOT,
  });
  const ids = new Set(result.findings.map((f) => f.id));
  assert.equal(result.statusChain.length, 2);
  assert.equal(ids.has('hdr-cors-critical'), true);
  assert.equal(ids.has('hdr-cache-auth'), true);
  assert.equal(ids.has('web-tls-expiring-soon'), true);
  assert.equal(ids.has('web-security-txt-expired'), true);
  assert.equal(ids.has('web-robots-disclosure'), true);
  assert.ok(result.score < 50);
  assert.ok(result.hardeningSnippets.htaccess.includes('Strict-Transport-Security'));
  assert.ok(exportWebsiteAuditMarkdown(result).includes('portal.example-corp.internal'));

  const clean = auditWebsiteSnapshot({
    targetUrl: 'https://secure.example.com',
    rawHeaders: `HTTP/2 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store
Set-Cookie: sid=abc; HttpOnly; Secure; SameSite=Lax`,
    tlsProtocol: 'TLSv1.3',
    tlsDaysRemaining: 80,
    securityTxt: 'Contact: mailto:sec@example.com\nExpires: 2029-01-01T00:00:00.000Z',
    robotsTxt: 'User-agent: *\nDisallow:',
  });
  assert.equal(clean.findings.length, 0);
  assert.equal(clean.grade, 'A+');
  assert.equal(scoreToGrade(95), 'A+');
});

test('audits GitHub Actions YAML and repository governance JSON accurately', () => {
  const wfFindings = auditGitHubActionsYaml(
    '.github/workflows/bad.yml',
    `name: Bad\non: [pull_request_target]\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@main\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: echo "\${{ github.event.pull_request.title }}"`
  );
  assert.ok(wfFindings.some((f) => f.severity === 'critical' && f.title.includes('pull_request_target')));
  assert.ok(wfFindings.some((f) => f.title.includes('script injection')));
  assert.ok(wfFindings.some((f) => f.title.includes('write-all')));
  assert.ok(wfFindings.some((f) => f.title.includes('mutable branch')));

  const ghResult = auditGitHubRepoJson(SAMPLE_GITHUB_AUDIT_JSON);
  assert.equal(ghResult.repo, 'acme-corp/payments-gateway');
  assert.equal(ghResult.workflowsScanned, 1);
  assert.ok(ghResult.findings.some((f) => f.id === 'gh-push-protection-off'));
  assert.ok(ghResult.findings.some((f) => f.id === 'gh-no-pr-reviews'));
  assert.ok(ghResult.findings.some((f) => f.id === 'gh-force-push'));
  assert.ok(ghResult.findings.some((f) => f.id === 'gh-open-dependabot'));
  assert.ok(exportGitHubAuditMarkdown(ghResult).includes('acme-corp/payments-gateway'));

  const wsWf = auditWorkspaceWorkflows([
    { path: '.github/workflows/ci.yml', content: 'name: CI\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v7\n' },
  ]);
  assert.equal(wsWf.workflowFiles.length, 1);

  const codeReport = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: SAMPLE_WORKSPACES[0].name,
    sourceType: 'sample',
  });
  const webResult = auditWebsiteSnapshot({ targetUrl: 'https://portal.example-corp.internal', rawHeaders: SAMPLE_WEBSITE_SNAPSHOT });
  const dossier = exportUnifiedInfoSecDossierMarkdown({
    codeReport,
    websiteResult: webResult,
    githubResult: ghResult,
  });
  assert.ok(dossier.includes('Executive 3-Pillar Scorecard'));
  assert.ok(dossier.includes('Source Code'));
  assert.ok(dossier.includes('Live Website'));
  assert.ok(dossier.includes('GitHub / CI'));
});

test('generated website and GitHub collector .mjs scripts pass node --check syntax validation', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'comply-os-ext-'));
  try {
    const webPath = path.join(tmpDir, 'web.mjs');
    const ghPath = path.join(tmpDir, 'gh.mjs');
    fs.writeFileSync(webPath, generateWebsiteAuditScript('https://complyos.online'), 'utf8');
    fs.writeFileSync(ghPath, generateGitHubAuditScript('mnijhara/Compy-OS'), 'utf8');
    execFileSync(process.execPath, ['--check', webPath]);
    execFileSync(process.execPath, ['--check', ghPath]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
