import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearAllLocalData,
  exportAllLocalDataJson,
  importAllLocalDataJson,
  savePolicy,
  saveSuppressions,
  saveHistory,
  saveScopeCharter,
  saveSavedHeaders,
  saveChecklistState,
  saveExternalAuditState,
} from './storage';
import { DEFAULT_POLICY } from '../engine/rules';
import { DEFAULT_SCOPE_CHARTER } from '../engine/selfAssessment';

function installMemoryLocalStorage() {
  const store = new Map<string, string>();
  const mock: Storage = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
  (globalThis as unknown as { localStorage: Storage }).localStorage = mock;
  return store;
}

test('exportAllLocalDataJson -> clearAllLocalData -> importAllLocalDataJson round-trips all device data cleanly', () => {
  const store = installMemoryLocalStorage();

  const customPolicy = {
    ...DEFAULT_POLICY,
    disabledRuleIds: ['REL-005'],
    maxTotalCritical: 1,
    customRules: [
      {
        id: 'ORG-123',
        title: 'Disallow internal staging host',
        category: 'security' as const,
        severity: 'medium' as const,
        pattern: 'staging\\.internal',
        remediation: 'Use prod host via env var.',
      },
    ],
  };
  const suppressions = [
    {
      fingerprint: 'fp_abc12345',
      ruleId: 'SEC-001',
      filePath: 'src/config.ts',
      reason: 'Rotated sandbox fixture approved by security lead',
      owner: 'ciso@company.com',
      expiresAt: '2028-12-31',
      createdAt: '2026-12-22T00:00:00.000Z',
    },
  ];
  const history = [
    {
      id: 'h_1',
      kind: 'baseline' as const,
      title: 'Core API',
      subtitle: '0 active findings',
      createdAt: '2026-12-22T00:00:00.000Z',
      verdict: 'pass' as const,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      filesScanned: 12,
    },
  ];
  const charter = {
    ...DEFAULT_SCOPE_CHARTER,
    targetName: 'Core Payments',
    authorizedConfirmed: true,
    ownerEmail: 'security@company.com',
  };
  const checklist = {
    'CHK-01': {
      status: 'verified' as const,
      notes: 'Verified tenant middleware',
      updatedAt: '2026-12-22T00:00:00.000Z',
    },
  };
  const externalAudit = {
    targetUrl: 'https://api.example.com',
    webSnapshot: 'HTTP/2 200 OK',
    repoInput: 'org/repo',
    ghJsonInput: '{"full_name":"org/repo"}',
    workflowInput: 'name: CI',
  };

  savePolicy(customPolicy);
  saveSuppressions(suppressions);
  saveHistory(history);
  saveScopeCharter(charter);
  saveSavedHeaders('Strict-Transport-Security: max-age=31536000; includeSubDomains');
  saveChecklistState(checklist);
  saveExternalAuditState(externalAudit);

  const backupJson = exportAllLocalDataJson();
  assert.ok(backupJson.includes('ORG-123'));
  assert.ok(backupJson.includes('fp_abc12345'));
  assert.ok(backupJson.includes('api.example.com'));

  clearAllLocalData();
  assert.equal(store.size, 0, 'clearAllLocalData must remove all Comply OS keys');

  const restored = importAllLocalDataJson(backupJson);
  assert.equal(restored.restoredKeyCount, 7);
  assert.deepEqual(restored.policy?.disabledRuleIds, ['REL-005']);
  assert.equal(restored.policy?.customRules?.[0].id, 'ORG-123');
  assert.equal(restored.suppressions?.[0].owner, 'ciso@company.com');
  assert.equal(restored.history?.[0].title, 'Core API');
  assert.equal(restored.charter?.targetName, 'Core Payments');
  assert.equal(restored.checklist?.['CHK-01']?.status, 'verified');
  assert.equal(restored.externalAudit?.targetUrl, 'https://api.example.com');
  assert.equal(restored.externalAudit?.repoInput, 'org/repo');
});

test('importAllLocalDataJson rejects invalid or unrecognized backup payloads', () => {
  installMemoryLocalStorage();
  assert.throws(() => importAllLocalDataJson('not json'));
  assert.throws(() => importAllLocalDataJson('[]'));
  assert.throws(() => importAllLocalDataJson('{"tool":"Comply OS"}'));
  assert.throws(() => importAllLocalDataJson('{"data":{"unknown_key":123}}'));
});
