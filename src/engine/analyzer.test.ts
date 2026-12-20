import test from 'node:test';
import assert from 'node:assert/strict';
import { runLocalAudit, applySuppressionsToReport, shouldSkipFile } from './analyzer';
import { evaluateFeatureRollout } from './diff';
import { DEFAULT_POLICY } from './rules';
import { exportAuditMarkdown, exportAuditSarif, exportRolloutMarkdown, generateLocalGateHookScript } from './export';
import { SAMPLE_ROLLOUT_PAIRS, SAMPLE_WORKSPACES } from '../data/samples';

test('skips vendor, git, lockfiles, and binary paths', () => {
  assert.equal(shouldSkipFile('node_modules/react/index.js'), true);
  assert.equal(shouldSkipFile('.git/config'), true);
  assert.equal(shouldSkipFile('assets/logo.png'), true);
  assert.equal(shouldSkipFile('src/api/billingService.ts'), false);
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

test('local exporters generate valid Markdown, SARIF 2.1.0, and local shell gate script', () => {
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

  const script = generateLocalGateHookScript(DEFAULT_POLICY);
  assert.ok(script.includes('#!/usr/bin/env bash'));
  assert.ok(script.includes('Comply OS'));
});
