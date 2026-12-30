import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { runLocalAudit } from './analyzer';
import { BUILTIN_RULES, RULE_PACK_VERSION } from './rules';
import { exportCycloneDxSbomJson, scanDependenciesAndSbom } from './sbom';
import { auditWebsiteSnapshot } from './liveAudit';
import {
  buildGitHubIssueUrl,
  buildJiraTicketText,
  generateGitHistorySecretScript,
  generateVendorAuditRequestMessage,
  sha256Hex,
} from './enterprise';
import { mapRuleCodeToFrameworks } from './frameworks';

test('v1.13.0 Rulepack includes 88 rules covering Java, .NET, PHP, Python, cloud, Docker, Terraform, mobile, and logging', () => {
  assert.equal(RULE_PACK_VERSION, '2026.12.7');
  assert.equal(BUILTIN_RULES.length, 88);

  const report = runLocalAudit(
    [
      { path: 'App.java', content: 'ObjectInputStream ois = new ObjectInputStream(in); ois.readObject();' },
      { path: 'Repo.cs', content: 'var cmd = new SqlCommand("SELECT * FROM Users WHERE Id=" + id, conn);' },
      { path: 'index.php', content: '<?php $x = unserialize($_POST["d"]); echo md5($pw);' },
      { path: 'worker.py', content: 'import pickle\ndata = pickle.loads(raw)\n' },
      { path: 'main.tf', content: 'resource "aws_s3_bucket" "b" { acl = "public-read" }\nstorage_encrypted = false\nfrom_port = 22\ncidr_blocks = ["0.0.0.0/0"]' },
      { path: 'iam.json', content: '{"Action": "*", "Resource": "*"}' },
      { path: 'Dockerfile', content: 'FROM node:latest\nCOPY . .\nCMD ["node", "index.js"]' },
      { path: 'AndroidManifest.xml', content: '<application android:debuggable="true">' },
      { path: 'Info.plist', content: '<key>NSAllowsArbitraryLoads</key>\n<true/>' },
      {
        path: 'src/api/authController.ts',
        content: `export function register(app: any) {\n  app.post('/login', (req: any, res: any) => {\n    const password = req.body.password;\n    if (!password) return res.status(400).end();\n    const ok = password.length > 8;\n    const a = 1;\n    const b = 2;\n    const c = 3;\n    const d = 4;\n    const e = 5;\n    const f = 6;\n    const g = 7;\n    const h = 8;\n    const i = 9;\n    return res.json({ ok, sum: a+b+c+d+e+f+g+h+i });\n  });\n}`,
      },
    ],
    { projectName: 'Multi-Lang Enterprise Suite', sourceType: 'files' }
  );

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of [
    'LANG-JAVA-001',
    'LANG-DOTNET-001',
    'LANG-PHP-001',
    'LANG-PY-001',
    'SEC-CRYPTO-001',
    'CLD-001',
    'CLD-002',
    'CLD-003',
    'INF-001',
    'INF-002',
    'INF-003',
    'MOB-001',
    'MOB-002',
    'LOG-001',
  ]) {
    assert.equal(ruleIds.has(expected), true, `Expected rule ${expected} to trigger`);
  }
  assert.ok(mapRuleCodeToFrameworks('LOG-001').certIn.includes('180-day'));
});

test('offline SBOM scanner parses npm, PyPI, Maven, Composer, and NuGet manifests and flags known vulnerable versions', () => {
  const scan = scanDependenciesAndSbom([
    { path: 'package.json', content: JSON.stringify({ dependencies: { lodash: '^4.17.15', react: '^19.0.0' } }) },
    { path: 'requirements.txt', content: 'Django==4.2.10\nrequests==2.31.0\n' },
    { path: 'pom.xml', content: '<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>' },
    { path: 'composer.json', content: JSON.stringify({ require: { 'guzzlehttp/guzzle': '7.4.0' } }) },
    { path: 'App.csproj', content: '<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />' },
  ]);

  assert.equal(scan.components.length, 7);
  const cves = new Set(scan.findings.map((f) => f.cve));
  assert.equal(cves.has('CVE-2021-23337'), true);
  assert.equal(cves.has('CVE-2024-41991'), true);
  assert.equal(cves.has('CVE-2021-44228'), true);
  assert.equal(cves.has('CVE-2022-31090'), true);
  assert.equal(cves.has('CVE-2024-21907'), true);

  const cdx = JSON.parse(exportCycloneDxSbomJson(scan, 'demo-enterprise'));
  assert.equal(cdx.bomFormat, 'CycloneDX');
  assert.equal(cdx.components.length, 7);
  assert.ok(cdx.vulnerabilities.length >= 5);
});

test('website audit detects exposed sensitive paths (WEB-EXP-001) and EOL server banners (WEB-SRV-001)', () => {
  const res = auditWebsiteSnapshot({
    targetUrl: 'https://legacy.example.edu.in',
    rawHeaders: 'HTTP/1.1 200 OK\nServer: Apache/2.2.34\nX-Powered-By: PHP/7.4.3',
    exposedPaths: [{ path: '/.env', status: 200 }],
  });
  const codes = new Set(res.findings.map((f) => f.code));
  assert.equal(codes.has('WEB-EXP-001'), true);
  assert.equal(codes.has('WEB-SRV-001'), true);
  assert.ok(res.findings.some((f) => f.code === 'WEB-EXP-001' && f.severity === 'critical'));
});

test('git history secret scanner script passes node --check and enterprise ticket/hash helpers work', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'comply-os-hist-'));
  try {
    const file = path.join(tmpDir, 'git-history.mjs');
    fs.writeFileSync(file, generateGitHistorySecretScript(), 'utf8');
    execFileSync(process.execPath, ['--check', file]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const msg = generateVendorAuditRequestMessage('Campus ERP');
  assert.ok(msg.includes('Campus ERP'));
  assert.ok(msg.includes('DPDP Rules'));

  const sampleFinding = {
    id: 'f1',
    code: 'DNS-DMARC-001',
    source: 'dns' as const,
    severity: 'high' as const,
    title: 'Missing DMARC record',
    observed: 'None',
    impact: 'Spoofing risk',
    remediation: 'Add _dmarc TXT record',
  };
  const ghUrl = buildGitHubIssueUrl('acme/customer-repo', sampleFinding, 'example.edu.in');
  assert.ok(ghUrl?.startsWith('https://github.com/acme/customer-repo/issues/new?'));
  // No explicit customer repo -> no link at all. Never default to a
  // public repo where a customer would post their own weakness.
  assert.equal(buildGitHubIssueUrl('', sampleFinding, 'example.edu.in'), null);
  assert.equal(buildGitHubIssueUrl('owner/repo', sampleFinding, 'example.edu.in'), null);
  assert.equal(buildGitHubIssueUrl('not a repo', sampleFinding, 'example.edu.in'), null);
  const jira = buildJiraTicketText(sampleFinding, 'example.edu.in');
  assert.ok(jira.includes('h3. HIGH'));
  assert.ok(jira.includes('DPDP Rules'));

  const digest = await sha256Hex('comply-os');
  assert.equal(digest.length, 64);
});
