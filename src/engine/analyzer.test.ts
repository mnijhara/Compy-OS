import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  runLocalAudit,
  applySuppressionsToReport,
  isSuppressionExpired,
  shouldSkipFile,
} from './analyzer';
import { evaluateFeatureRollout } from './diff';
import { DEFAULT_POLICY } from './rules';
import {
  exportAuditJson,
  exportAuditMarkdown,
  exportAuditSarif,
  exportFindingsCsv,
  exportHistoryCsv,
  exportRolloutJson,
  exportRolloutMarkdown,
  generateGitHubActionsYaml,
  generateGitLabCiYaml,
  generateLocalGateHookScript,
  generateNodeCiRunnerScript,
  parseAndValidatePolicyJson,
  parseAndValidateSuppressionsJson,
  redactSecrets,
} from './export';
import { SAMPLE_ROLLOUT_PAIRS, SAMPLE_WORKSPACES } from '../data/samples';

test('skips vendor, git, lockfiles, and binary paths without skipping substring matches', () => {
  assert.equal(shouldSkipFile('node_modules/react/index.js'), true);
  assert.equal(shouldSkipFile('.git/config'), true);
  assert.equal(shouldSkipFile('dist/index.js'), true);
  assert.equal(shouldSkipFile('packages/web/build/app.js'), true);
  assert.equal(shouldSkipFile('assets/logo.png'), true);
  assert.equal(shouldSkipFile('src/api/billingService.ts'), false);
  assert.equal(shouldSkipFile('src/rebuild/api.ts'), false);
  assert.equal(shouldSkipFile('src/distribution/service.ts'), false);
  assert.equal(shouldSkipFile('deploy/k8s-deployment.yaml'), false);
});

test('detects critical security and disruption findings on Payments Web Portal sample', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: SAMPLE_WORKSPACES[0].name,
    sourceType: 'sample',
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-001'), true, 'Expected hardcoded Stripe secret (SEC-001)');
  assert.equal(ruleIds.has('SEC-002'), true, 'Expected SQL injection (SEC-002)');
  assert.equal(ruleIds.has('SEC-005'), true, 'Expected unsafe HTML sink (SEC-005)');
  assert.equal(ruleIds.has('SEC-009'), true, 'Expected non-root Dockerfile warning (SEC-009)');
  assert.equal(ruleIds.has('REL-001'), true, 'Expected outbound fetch without timeout (REL-001)');
  assert.equal(ruleIds.has('REL-002'), true, 'Expected synchronous readFileSync (REL-002)');
  assert.equal(ruleIds.has('REL-003'), true, 'Expected single replica & missing readiness probe (REL-003)');
  assert.equal(ruleIds.has('REL-006'), true, 'Expected empty catch block (REL-006)');
  assert.ok(report.summary.bySeverity.critical >= 3);
  assert.ok(report.summary.byCategory.security >= 4);
  assert.ok(report.summary.byCategory.disruption >= 4);
  const uniqueIds = new Set(report.findings.map((f) => f.id));
  assert.equal(uniqueIds.size, report.findings.length, 'All finding IDs must be strictly unique');

  // Verify rawLine preserves YAML indentation
  const replicaFinding = report.findings.find(
    (f) => f.ruleId === 'REL-003' && f.filePath.endsWith('k8s-deployment.yaml') && f.snippet.includes('replicas: 1')
  );
  assert.ok(replicaFinding?.rawLine?.startsWith('  replicas: 1'));
});

test('detects weak crypto, wildcard CORS, 0.0.0.0/0 ingress, and infinite retry loops', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[1].files, {
    projectName: SAMPLE_WORKSPACES[1].name,
    sourceType: 'sample',
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-006'), true, 'Expected permissive CORS (SEC-006)');
  assert.equal(ruleIds.has('SEC-007'), true, 'Expected weak hash / Math.random token (SEC-007)');
  assert.equal(ruleIds.has('SEC-008'), true, 'Expected 0.0.0.0/0 ingress (SEC-008)');
  assert.equal(ruleIds.has('REL-008'), true, 'Expected unbounded retry loop (REL-008)');
});

test('suppression marks matching fingerprint and updates active/suppressed counts', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: 'Test Suppress',
    sourceType: 'sample',
  });
  const target = report.findings[0];
  const initialActive = report.summary.activeFindings;

  const updated = applySuppressionsToReport(report, [
    {
      fingerprint: target.fingerprint,
      ruleId: target.ruleId,
      filePath: target.filePath,
      reason: 'Rotated and scoped to isolated sandbox',
      createdAt: new Date().toISOString(),
    },
  ]);

  assert.equal(updated.summary.activeFindings, initialActive - 1);
  assert.equal(updated.summary.suppressedFindings, 1);
  const suppressedItem = updated.findings.find((f) => f.fingerprint === target.fingerprint);
  assert.equal(suppressedItem?.suppressed, true);
  assert.equal(suppressedItem?.suppressionReason, 'Rotated and scoped to isolated sandbox');
});

test('rollout gate blocks risky v2.14 feature rollout introducing TLS bypass and DROP COLUMN', () => {
  const pair = SAMPLE_ROLLOUT_PAIRS[0];
  const baseline = runLocalAudit(pair.baselineFiles, {
    projectName: pair.baselineName,
    sourceType: 'sample',
  });
  const candidate = runLocalAudit(pair.candidateFiles, {
    projectName: pair.candidateName,
    sourceType: 'sample',
  });

  const diff = evaluateFeatureRollout(baseline, candidate, DEFAULT_POLICY);
  assert.equal(diff.verdict, 'block');
  const introRules = new Set(diff.introduced.map((f) => f.ruleId));
  assert.equal(introRules.has('SEC-003'), true, 'Expected TLS bypass introduced');
  assert.equal(introRules.has('REL-004'), true, 'Expected DROP COLUMN migration introduced');
  assert.equal(introRules.has('REL-008'), true, 'Expected infinite retry loop introduced');
  assert.ok(diff.resolved.length >= 4, 'Expected several baseline findings resolved');
  assert.equal(diff.filesAdded, 1);
  assert.ok(diff.reasons.some((r) => r.includes('Rollback guard')));
});

test('rollout gate enforces requireRollbackGuard even when blockOnNewCritical is false', () => {
  const baseline = runLocalAudit(
    [{ path: 'migrations/001_init.sql', content: 'CREATE TABLE users (id INT PRIMARY KEY);' }],
    { projectName: 'Base', sourceType: 'sample' }
  );
  const candidate = runLocalAudit(
    [
      { path: 'migrations/001_init.sql', content: 'CREATE TABLE users (id INT PRIMARY KEY);' },
      { path: 'migrations/002_drop.sql', content: 'DROP TABLE legacy_users;' },
    ],
    { projectName: 'Cand', sourceType: 'sample' }
  );

  const guarded = evaluateFeatureRollout(baseline, candidate, {
    ...DEFAULT_POLICY,
    blockOnNewCritical: false,
    maxTotalCritical: 10,
    requireRollbackGuard: true,
  });
  assert.equal(guarded.verdict, 'block');
  assert.ok(guarded.reasons.some((r) => r.includes('REL-004')));
});

test('rollout gate passes hardened v2.15 feature rollout with zero new blocking risks', () => {
  const pair = SAMPLE_ROLLOUT_PAIRS[1];
  const baseline = runLocalAudit(pair.baselineFiles, {
    projectName: pair.baselineName,
    sourceType: 'sample',
  });
  const candidate = runLocalAudit(pair.candidateFiles, {
    projectName: pair.candidateName,
    sourceType: 'sample',
  });

  const diff = evaluateFeatureRollout(baseline, candidate, DEFAULT_POLICY);
  assert.equal(diff.verdict, 'pass');
  assert.equal(diff.introduced.length, 0);
  assert.ok(diff.resolved.length >= 6);
});

test('disabled rules in local policy are excluded from scans', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: 'Disabled Rule Test',
    sourceType: 'sample',
    policy: {
      ...DEFAULT_POLICY,
      disabledRuleIds: ['SEC-001', 'REL-002'],
    },
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-001'), false);
  assert.equal(ruleIds.has('REL-002'), false);
});

test('REL-002 excludes config/scripts by file path and regexLineMatcher skips block/hash comments', () => {
  const report = runLocalAudit(
    [
      { path: 'vite.config.ts', content: "import fs from 'node:fs';\nfs.readFileSync('a.txt');" },
      { path: 'scripts/gen.ts', content: "import fs from 'node:fs';\nfs.writeFileSync('out.txt', 'hi');" },
      { path: 'src/app.ts', content: "/*\nconst k = 'sk_live_1234567890abcdef';\n*/\nconst cfg = { origin: true };" },
      { path: 'infra/net.tf', content: '# allow 0.0.0.0/0 example\ncidr_blocks = ["10.0.0.0/16"]' },
    ],
    { projectName: 'Noise Reduction', sourceType: 'sample' }
  );
  assert.equal(report.findings.length, 0);
});

test('SEC-001 detects modern provider token prefixes', () => {
  const report = runLocalAudit(
    [
      {
        path: 'src/tokens.ts',
        content: [
          `const g = '${'AIza'}SyDummyKeyValueForTestingOnly1234567';`,
          `const s = '${'xoxb'}-1234567890-1234567890-abcdefghijklmnop';`,
          `const gh = '${'gho'}_1234567890abcdefghij123456';`,
        ].join('\n'),
      },
    ],
    { projectName: 'Secret Prefixes', sourceType: 'sample' }
  );
  assert.equal(report.findings.filter((f) => f.ruleId === 'SEC-001').length, 3);
});

test('local exporters redact secrets, retain suppression audit trails, include policy provenance, and generate full pre-push hook', () => {
  const baseReport = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: 'Export Check',
    sourceType: 'sample',
  });
  const secTarget = baseReport.findings.find((f) => f.ruleId === 'SEC-001');
  assert.ok(secTarget);
  const report = applySuppressionsToReport(baseReport, [
    {
      fingerprint: secTarget.fingerprint,
      ruleId: secTarget.ruleId,
      filePath: secTarget.filePath,
      reason: 'Ticket SEC-101 — rotated sandbox credential approved by CISO',
      createdAt: new Date().toISOString(),
    },
  ]);

  const customPolicy = {
    ...DEFAULT_POLICY,
    disabledRuleIds: ['REL-001'],
    maxTotalCritical: 2,
    customRules: [
      {
        id: 'ORG-900',
        title: 'Block legacy endpoint',
        category: 'security' as const,
        severity: 'high' as const,
        pattern: 'legacy\\.internal',
        fileExtensions: ['.ts'],
        remediation: 'Use v2 endpoint.',
      },
    ],
  };

  // Markdown masks secret literal on active findings and documents suppression rationale + policy snapshot
  const activeMd = exportAuditMarkdown(baseReport, customPolicy);
  assert.ok(activeMd.includes('<REDACTED>'), 'Active Markdown report must redact secret literals');
  assert.ok(!activeMd.includes('49f8a21c90e2b7d41a8c3f11'));

  const md = exportAuditMarkdown(report, customPolicy);
  assert.ok(md.includes('Comply OS Audit Report: Export Check'));
  assert.ok(md.includes('0 bytes'));
  assert.ok(md.includes('Suppressed Findings (Risk Acceptances)'));
  assert.ok(md.includes('Ticket SEC-101'));
  assert.ok(!md.includes('49f8a21c90e2b7d41a8c3f11'), 'Raw secret must be redacted in Markdown');

  // SARIF includes all results with standard suppressions[] and redacted snippet
  const sarif = JSON.parse(exportAuditSarif(report, customPolicy));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'Comply OS');
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.equal(sarif.runs[0].properties.redacted, true);
  assert.equal(sarif.runs[0].properties.policySnapshot.customRuleCount, 1);
  const sarifSuppressed = sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === 'SEC-001');
  assert.equal(sarifSuppressed.suppressions[0].status, 'accepted');
  assert.ok(!sarifSuppressed.locations[0].physicalLocation.region.snippet.text.includes('49f8a21c90e2b7d41a8c3f11'));

  // JSON export redacts secrets and records policySnapshot
  const jsonExport = JSON.parse(exportAuditJson(report, customPolicy));
  assert.equal(jsonExport.tool, 'Comply OS');
  assert.equal(jsonExport.redacted, true);
  assert.equal(jsonExport.policySnapshot.maxTotalCritical, 2);
  assert.equal(jsonExport.findings.length, report.findings.length);
  assert.equal(jsonExport.findings[0].contextBefore, undefined);
  assert.ok(!JSON.stringify(jsonExport).includes('49f8a21c90e2b7d41a8c3f11'));

  // Rollout exports redact secrets and produce valid JSON + Markdown
  const pair = SAMPLE_ROLLOUT_PAIRS[0];
  const diff = evaluateFeatureRollout(
    runLocalAudit(pair.baselineFiles, { projectName: 'B', sourceType: 'sample' }),
    runLocalAudit(pair.candidateFiles, { projectName: 'C', sourceType: 'sample' })
  );
  const rolloutMd = exportRolloutMarkdown(diff);
  assert.ok(rolloutMd.includes('BLOCK ROLLOUT'));
  const rolloutJson = JSON.parse(exportRolloutJson(diff, customPolicy));
  assert.equal(rolloutJson.verdict, 'block');
  assert.equal(rolloutJson.redacted, true);
  assert.equal(rolloutJson.policySnapshot.rulePackVersion, '2026.12.3');

  // Hook script enforces pre-push & --pre-commit, scans git blobs, all built-in + customRules, and honors disabled/suppressed
  const script = generateLocalGateHookScript(customPolicy, [
    {
      fingerprint: 'fp_test',
      ruleId: 'SEC-003',
      filePath: 'src/dev/tls.ts',
      reason: 'Local dev only',
      createdAt: new Date().toISOString(),
    },
  ]);
  assert.ok(script.includes('#!/usr/bin/env bash'));
  assert.ok(script.includes('MODE="pre-push"'));
  assert.ok(script.includes('--pre-commit'));
  assert.ok(script.includes('git show "$GIT_SPEC"'));
  assert.ok(script.includes('git diff --cached --name-only -z'));
  assert.ok(script.includes('SEC-003:src/dev/tls.ts'));
  assert.ok(script.includes('SEC-011'));
  assert.ok(script.includes('REL-010'));
  assert.ok(script.includes('ORG-900'));
  assert.ok(script.includes('is_disabled "$rule_id"'));
  assert.ok(!script.includes('report_hit HIGH_REL REL-001'));

  // Direct redactSecrets smoke test
  assert.ok(!redactSecrets(`const k = '${'sk_live'}_9999999999999999';`).includes('9999999999999999'));

  const parsed = parseAndValidatePolicyJson(JSON.stringify(customPolicy));
  assert.deepEqual(parsed.disabledRuleIds, ['REL-001']);
  assert.equal(parsed.maxTotalCritical, 2);
  assert.throws(() => parseAndValidatePolicyJson('[]'));
  assert.throws(() => parseAndValidatePolicyJson('not json'));
});

test('detects SEC-011 SSRF, SEC-012 path traversal, SEC-013 insecure cookie, REL-009 unbounded Promise.all, and REL-010 cache flush', () => {
  const report = runLocalAudit(
    [
      {
        path: 'src/api/proxy.ts',
        content: [
          'export async function handler(req: any, res: any, redis: any, items: string[]) {',
          '  const r = await fetch(req.query.targetUrl, { signal: AbortSignal.timeout(2000) });',
          '  const data = readFileSync(req.params.filePath, "utf8");',
          '  res.cookie("sid", "abc", { httpOnly: false, secure: true });',
          '  await Promise.all(items.map((id) => fetch("https://ok.internal/" + id, { signal: AbortSignal.timeout(2000) })));',
          '  await redis.flushall();',
          '  return { r, data };',
          '}',
        ].join('\n'),
      },
    ],
    { projectName: 'New Rules Test', sourceType: 'sample' }
  );

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-011'), true, 'Expected SSRF (SEC-011)');
  assert.equal(ruleIds.has('SEC-012'), true, 'Expected path traversal (SEC-012)');
  assert.equal(ruleIds.has('SEC-013'), true, 'Expected insecure cookie (SEC-013)');
  assert.equal(ruleIds.has('REL-009'), true, 'Expected unbounded Promise.all (REL-009)');
  assert.equal(ruleIds.has('REL-010'), true, 'Expected destructive cache flush (REL-010)');
});

test('compiles custom policy rules safely, skips invalid regexes, and round-trips through policy JSON', () => {
  const policyWithCustom = {
    ...DEFAULT_POLICY,
    customRules: [
      {
        id: 'ORG-001',
        title: 'Disallow deprecated internal auth v1',
        category: 'security' as const,
        severity: 'high' as const,
        pattern: 'legacy-auth\\.internal/v1',
        fileExtensions: ['.ts'],
        remediation: 'Use auth.internal/v2 instead.',
      },
      {
        id: 'ORG-BAD',
        title: 'Broken regex should be ignored safely',
        category: 'disruption' as const,
        severity: 'low' as const,
        pattern: '[unclosed',
        remediation: 'Ignore',
      },
    ],
  };

  const report = runLocalAudit(
    [
      { path: 'src/auth.ts', content: 'const u = "https://legacy-auth.internal/v1/login";' },
      { path: 'README.md', content: 'Docs mention legacy-auth.internal/v1' },
    ],
    { projectName: 'Custom Rules', sourceType: 'sample', policy: policyWithCustom }
  );
  const orgHits = report.findings.filter((f) => f.ruleId === 'ORG-001');
  assert.equal(orgHits.length, 1);
  assert.equal(orgHits[0].filePath, 'src/auth.ts');

  const roundTripped = parseAndValidatePolicyJson(JSON.stringify(policyWithCustom));
  assert.equal(roundTripped.customRules?.length, 1);
  assert.equal(roundTripped.customRules?.[0].id, 'ORG-001');
});

test('expired risk acceptances reactivate findings, omit from hook script, and preserve owner/expiry metadata', () => {
  const base = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: 'Expiry Check',
    sourceType: 'sample',
  });
  const target = base.findings[0];
  const expiredEntry = {
    fingerprint: target.fingerprint,
    ruleId: target.ruleId,
    filePath: target.filePath,
    reason: 'Temporary waiver pending infrastructure upgrade',
    owner: 'ciso@company.com',
    expiresAt: '2020-01-01',
    createdAt: '2019-12-01T00:00:00.000Z',
  };
  assert.equal(isSuppressionExpired(expiredEntry), true);

  const reactivated = applySuppressionsToReport(base, [expiredEntry]);
  assert.equal(reactivated.summary.suppressedFindings, 0);
  const f = reactivated.findings.find((x) => x.fingerprint === target.fingerprint);
  assert.equal(f?.suppressed, false);
  assert.equal(f?.suppressionExpired, true);
  assert.equal(f?.suppressionOwner, 'ciso@company.com');

  const md = exportAuditMarkdown(reactivated, DEFAULT_POLICY);
  assert.ok(md.includes('EXPIRED (2020-01-01)'));

  const hook = generateLocalGateHookScript(DEFAULT_POLICY, [expiredEntry]);
  assert.ok(!hook.includes(`${target.ruleId}:${target.filePath}`));

  const parsed = parseAndValidateSuppressionsJson(JSON.stringify({ suppressions: [expiredEntry] }));
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].owner, 'ciso@company.com');
  assert.equal(parsed[0].expiresAt, '2020-01-01');
  assert.throws(() => parseAndValidateSuppressionsJson('{}'));
});

test('generated Node.js CI runner executes cleanly with rule parity, fingerprint suppressions, expiry, custom rules, and redaction', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'comply-os-ci-test-'));
  try {
    const repoDir = path.join(tmpDir, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    for (const file of SAMPLE_WORKSPACES[0].files) {
      const targetPath = path.join(repoDir, file.path);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, file.content, 'utf8');
    }
    fs.writeFileSync(
      path.join(repoDir, 'custom.ts'),
      'export const apiUrl = "https://legacy-auth.internal/v1/login";\n',
      'utf8'
    );

    const baseReport = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
      projectName: 'Parity Check',
      sourceType: 'sample',
    });
    const sec001 = baseReport.findings.find((f) => f.ruleId === 'SEC-001');
    const rel002 = baseReport.findings.find((f) => f.ruleId === 'REL-002');
    assert.ok(sec001 && rel002);

    const policy = {
      ...DEFAULT_POLICY,
      customRules: [
        {
          id: 'ORG-555',
          title: 'Block legacy auth v1',
          category: 'security' as const,
          severity: 'high' as const,
          pattern: 'legacy-auth\\.internal/v1',
          fileExtensions: ['.ts'],
          remediation: 'Use v2.',
        },
      ],
    };

    const suppressions = [
      {
        fingerprint: rel002.fingerprint,
        ruleId: rel002.ruleId,
        filePath: rel002.filePath,
        reason: 'Waived by platform team for startup-only module',
        owner: 'platform@company.com',
        expiresAt: '2099-12-31',
        createdAt: new Date().toISOString(),
      },
      {
        fingerprint: sec001.fingerprint,
        ruleId: sec001.ruleId,
        filePath: sec001.filePath,
        reason: 'Expired waiver should reactivate automatically',
        owner: 'ciso@company.com',
        expiresAt: '2020-01-01',
        createdAt: '2019-01-01T00:00:00.000Z',
      },
    ];

    const scriptPath = path.join(tmpDir, 'comply-os-scan.mjs');
    const supPath = path.join(tmpDir, 'suppressions.json');
    fs.writeFileSync(scriptPath, generateNodeCiRunnerScript(policy, suppressions), 'utf8');
    fs.writeFileSync(supPath, JSON.stringify({ suppressions }, null, 2), 'utf8');

    // Syntax check generated script
    execFileSync(process.execPath, ['--check', scriptPath]);

    // Execute JSON scan with external suppressions (includes expired SEC-001 waiver)
    const run = spawnSync(
      process.execPath,
      [scriptPath, '--dir', repoDir, '--suppressions', supPath, '--format', 'json'],
      { encoding: 'utf8' }
    );
    assert.equal(run.status, 1, 'Expected exit code 1 when blocking findings exist');
    assert.ok(!run.stdout.includes('49f8a21c90e2b7d41a8c3f11'), 'Raw secret must be redacted in CI JSON output');

    const json = JSON.parse(run.stdout);
    assert.equal(json.blocked, true);
    assert.equal(json.redacted, true);
    const rulesFound = new Set(json.findings.map((f: { ruleId: string }) => f.ruleId));
    assert.equal(rulesFound.has('SEC-001'), true);
    assert.equal(rulesFound.has('SEC-002'), true);
    assert.equal(rulesFound.has('REL-003'), true);
    assert.equal(rulesFound.has('ORG-555'), true);

    const relHit = json.findings.find((f: { ruleId: string; fingerprint: string }) => f.fingerprint === rel002.fingerprint);
    assert.equal(relHit?.suppressed, true, 'Active future-dated suppression must suppress matching fingerprint');

    const secHit = json.findings.find((f: { ruleId: string; fingerprint: string }) => f.fingerprint === sec001.fingerprint);
    assert.equal(secHit?.suppressed, false, 'Expired suppression must reactivate in CI runner');
    assert.equal(secHit?.suppressionExpired, true);

    // Execute SARIF scan
    const sarifOut = path.join(tmpDir, 'report.sarif');
    const sarifRun = spawnSync(
      process.execPath,
      [scriptPath, '--dir', repoDir, '--format', 'sarif', '--output', sarifOut],
      { encoding: 'utf8' }
    );
    assert.equal(sarifRun.status, 1);
    const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].properties.redacted, true);

    // Clean directory exits 0
    const cleanDir = path.join(tmpDir, 'clean');
    fs.mkdirSync(cleanDir, { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'ok.ts'), 'export const sum = (a: number, b: number) => a + b;\n', 'utf8');
    const cleanRun = spawnSync(process.execPath, [scriptPath, '--dir', cleanDir], { encoding: 'utf8' });
    assert.equal(cleanRun.status, 0, 'Expected exit code 0 on clean directory');
    assert.ok(cleanRun.stdout.includes('PASS'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CI workflow YAML generators and formula-safe History CSV exporter work cleanly', () => {
  const ghYaml = generateGitHubActionsYaml();
  assert.ok(ghYaml.includes('actions/checkout@v7'));
  assert.ok(ghYaml.includes('actions/setup-node@v7'));
  assert.ok(ghYaml.includes('node scripts/comply-os-scan.mjs'));
  assert.ok(ghYaml.includes('comply-os.sarif'));

  const glYaml = generateGitLabCiYaml();
  assert.ok(glYaml.includes('comply_os_gate:'));
  assert.ok(glYaml.includes('node scripts/comply-os-scan.mjs'));
  assert.ok(glYaml.includes('comply-os.sarif'));

  const csv = exportHistoryCsv([
    {
      id: 'h1',
      kind: 'rollout',
      title: '=SUM(A1:A2)',
      subtitle: 'Quoted "text", here',
      createdAt: '2026-12-22T00:00:00.000Z',
      verdict: 'block',
      criticalCount: 1,
      highCount: 2,
      mediumCount: 0,
      lowCount: 0,
      filesScanned: 10,
      introducedCount: 1,
      resolvedCount: 3,
    },
  ]);
  const lines = csv.split('\n');
  assert.equal(lines.length, 2);
  assert.ok(lines[0].startsWith('id,kind,title,'));
  assert.ok(lines[1].includes('"\'=SUM(A1:A2)"'), 'Formula prefix must be neutralized in CSV export');
  assert.ok(lines[1].includes('"Quoted ""text"", here"'), 'Embedded quotes must be RFC 4180 escaped');
});

test('detects SEC-014 fallback secret, SEC-015 secret logging, SEC-016 open redirect, REL-011 Redis KEYS *, and REL-012 blocking CREATE INDEX', () => {
  const report = runLocalAudit(
    [
      {
        path: 'src/auth/login.ts',
        content: [
          `const jwtSecret = process.env.JWT_SECRET || 'dev-fallback-key';`,
          `export function login(req: any, res: any, redis: any) {`,
          `  console.log('Attempting login with', req.body.password);`,
          `  res.redirect(req.query.next);`,
          `  return redis.keys('session:*');`,
          `}`,
          `// Safe log line should not trigger SEC-015`,
          `logger.info('JWT secret is missing from environment');`,
        ].join('\n'),
      },
      {
        path: 'migrations/004_idx.sql',
        content: [
          'CREATE INDEX idx_users_email ON users (email);',
          'CREATE INDEX CONCURRENTLY idx_orders_tenant ON orders (tenant_id);',
        ].join('\n'),
      },
    ],
    { projectName: 'Round 6 Rules', sourceType: 'sample' }
  );

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-014'), true, 'Expected SEC-014 fallback secret');
  assert.equal(ruleIds.has('SEC-015'), true, 'Expected SEC-015 secret logging');
  assert.equal(ruleIds.has('SEC-016'), true, 'Expected SEC-016 open redirect');
  assert.equal(ruleIds.has('REL-011'), true, 'Expected REL-011 Redis KEYS *');
  assert.equal(ruleIds.has('REL-012'), true, 'Expected REL-012 blocking CREATE INDEX');
  assert.equal(report.findings.filter((f) => f.ruleId === 'SEC-015').length, 1, 'Safe log message must not false-positive');
  assert.equal(report.findings.filter((f) => f.ruleId === 'REL-012').length, 1, 'CONCURRENTLY index must not trigger REL-012');

  const hook = generateLocalGateHookScript(DEFAULT_POLICY);
  for (const id of ['SEC-014', 'SEC-015', 'SEC-016', 'REL-011', 'REL-012']) {
    assert.ok(hook.includes(id), `Bash hook must enforce ${id}`);
  }
  const nodeRunner = generateNodeCiRunnerScript(DEFAULT_POLICY);
  for (const id of ['SEC-014', 'SEC-015', 'SEC-016', 'REL-011', 'REL-012']) {
    assert.ok(nodeRunner.includes(id), `Node.js CI runner must enforce ${id}`);
  }
});

test('detects SEC-017 deserialization, SEC-018 plaintext auth HTTP, SEC-019 chmod 777, REL-013 ReDoS, and exports redacted findings CSV', () => {
  const report = runLocalAudit(
    [
      {
        path: 'worker/ingest.py',
        content: [
          'import pickle, yaml',
          'payload = pickle.loads(raw)',
          'cfg = yaml.safe_load(raw_yaml)',
          'billing = "http://internal.company.io/billing/charge"',
          'local_ok = "http://localhost:8000/auth/login"',
        ].join('\n'),
      },
      {
        path: 'scripts/setup.sh',
        content: 'chmod 777 /var/app/config\n',
      },
      {
        path: 'src/api/search.ts',
        content: [
          'export function search(req: any) {',
          '  return new RegExp(req.query.q);',
          '}',
          `const key = '${'sk_live'}_98765432109876543210';`,
        ].join('\n'),
      },
    ],
    { projectName: 'Round 7 Rules', sourceType: 'sample' }
  );

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-017'), true, 'Expected SEC-017 deserialization');
  assert.equal(ruleIds.has('SEC-018'), true, 'Expected SEC-018 plaintext HTTP billing endpoint');
  assert.equal(ruleIds.has('SEC-019'), true, 'Expected SEC-019 chmod 777');
  assert.equal(ruleIds.has('REL-013'), true, 'Expected REL-013 dynamic RegExp ReDoS');
  assert.equal(report.findings.filter((f) => f.ruleId === 'SEC-017').length, 1, 'safe_load must not trigger SEC-017');
  assert.equal(report.findings.filter((f) => f.ruleId === 'SEC-018').length, 1, 'localhost HTTP must not trigger SEC-018');

  const hook = generateLocalGateHookScript(DEFAULT_POLICY);
  const runner = generateNodeCiRunnerScript(DEFAULT_POLICY);
  for (const id of ['SEC-017', 'SEC-018', 'SEC-019', 'REL-013']) {
    assert.ok(hook.includes(id), `Bash hook must enforce ${id}`);
    assert.ok(runner.includes(id), `Node.js CI runner must enforce ${id}`);
  }

  const csv = exportFindingsCsv(report.findings);
  assert.ok(csv.startsWith('rule_id,severity,category,'));
  assert.ok(!csv.includes('98765432109876543210'), 'Findings CSV must redact secret literals');
  assert.ok(csv.includes('<REDACTED>'));
});

test('detects SEC-020 public storage ACL, SEC-021 prototype pollution, REL-014 process.exit, and REL-015 ORDER BY RAND()', () => {
  const report = runLocalAudit(
    [
      {
        path: 'infra/storage.tf',
        content: 'resource "aws_s3_bucket_acl" "exports" {\n  acl = "public-read"\n}\n',
      },
      {
        path: 'src/api/profile.ts',
        content: [
          'export function update(req: any, profile: any) {',
          '  Object.assign(profile, req.body);',
          '  if (!profile.ok) process.exit(1);',
          '  return "SELECT * FROM items ORDER BY RAND() LIMIT 5";',
          '}',
        ].join('\n'),
      },
      {
        path: 'scripts/migrate.ts',
        content: 'if (process.argv.includes("--fail")) process.exit(1);\n',
      },
    ],
    { projectName: 'Round 8 Rules', sourceType: 'sample' }
  );

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('SEC-020'), true, 'Expected SEC-020 public bucket ACL');
  assert.equal(ruleIds.has('SEC-021'), true, 'Expected SEC-021 prototype pollution');
  assert.equal(ruleIds.has('REL-014'), true, 'Expected REL-014 abrupt process.exit in runtime code');
  assert.equal(ruleIds.has('REL-015'), true, 'Expected REL-015 ORDER BY RAND()');
  assert.equal(report.findings.filter((f) => f.ruleId === 'REL-014').length, 1, 'scripts/ must be excluded from REL-014');

  const hook = generateLocalGateHookScript(DEFAULT_POLICY);
  const runner = generateNodeCiRunnerScript(DEFAULT_POLICY);
  for (const id of ['SEC-020', 'SEC-021', 'REL-014', 'REL-015']) {
    assert.ok(hook.includes(id), `Bash hook must enforce ${id}`);
    assert.ok(runner.includes(id), `Node.js CI runner must enforce ${id}`);
  }
});
