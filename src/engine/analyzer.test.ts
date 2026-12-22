import test from 'node:test';
import assert from 'node:assert/strict';
import { runLocalAudit, applySuppressionsToReport, shouldSkipFile } from './analyzer';
import { evaluateFeatureRollout } from './diff';
import { DEFAULT_POLICY } from './rules';
import {
  exportAuditJson,
  exportAuditMarkdown,
  exportAuditSarif,
  exportRolloutMarkdown,
  generateLocalGateHookScript,
  parseAndValidatePolicyJson,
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

test('local exporters generate valid Markdown, SARIF 2.1.0, policy-aware shell gate script, and validate policy JSON', () => {
  const report = runLocalAudit(SAMPLE_WORKSPACES[0].files, {
    projectName: 'Export Check',
    sourceType: 'sample',
  });
  const md = exportAuditMarkdown(report);
  assert.ok(md.includes('Comply OS Audit Report: Export Check'));
  assert.ok(md.includes('0 bytes'));

  const sarif = JSON.parse(exportAuditSarif(report));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'Comply OS');
  assert.equal(sarif.runs[0].results.length, report.summary.activeFindings);

  const pair = SAMPLE_ROLLOUT_PAIRS[0];
  const diff = evaluateFeatureRollout(
    runLocalAudit(pair.baselineFiles, { projectName: 'B', sourceType: 'sample' }),
    runLocalAudit(pair.candidateFiles, { projectName: 'C', sourceType: 'sample' })
  );
  const rolloutMd = exportRolloutMarkdown(diff);
  assert.ok(rolloutMd.includes('BLOCK ROLLOUT'));

  const customPolicy = {
    ...DEFAULT_POLICY,
    disabledRuleIds: ['REL-001'],
    maxTotalCritical: 2,
  };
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
  assert.ok(script.includes('Comply OS'));
  assert.ok(script.includes('git diff --cached --name-only -z'));
  assert.ok(script.includes('SEC-003:src/dev/tls.ts'));
  assert.ok(!script.includes('report_hit HIGH_REL REL-001'));

  const parsed = parseAndValidatePolicyJson(JSON.stringify(customPolicy));
  assert.deepEqual(parsed.disabledRuleIds, ['REL-001']);
  assert.equal(parsed.maxTotalCritical, 2);
  assert.throws(() => parseAndValidatePolicyJson('[]'));
  assert.throws(() => parseAndValidatePolicyJson('not json'));

  const jsonExport = JSON.parse(exportAuditJson(report));
  assert.equal(jsonExport.tool, 'Comply OS');
  assert.equal(jsonExport.findings.length, report.findings.length);
  assert.equal(jsonExport.findings[0].contextBefore, undefined);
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
