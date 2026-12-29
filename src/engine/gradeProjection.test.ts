import test from 'node:test';
import assert from 'node:assert/strict';
import { projectGradeAfterTopFixes } from './liveAudit';

// SEVERITY_DEDUCTION: critical 25, high 12, medium 6, low 2.
// Grade boundaries: A+ >=95, A >=85, B >=70, C >=55, D >=40, else F.

test('top-3 cap: only the three largest deductions are added back', () => {
  // Unsorted on purpose: top 3 are critical(25) + high(12) + high(12) = 49.
  const findings = [
    { severity: 'low' as const },
    { severity: 'high' as const },
    { severity: 'medium' as const },
    { severity: 'critical' as const },
    { severity: 'high' as const },
  ];
  const result = projectGradeAfterTopFixes(findings, 20);
  assert.equal(result.fixes, 3);
  assert.equal(result.projectedScore, 69);
  assert.equal(result.projectedGrade, 'C');
});

test('empty findings: no fixes, score and grade unchanged', () => {
  const result = projectGradeAfterTopFixes([], 73);
  assert.deepEqual(result, { fixes: 0, projectedScore: 73, projectedGrade: 'B' });
});

test('projected score is capped at 100', () => {
  const findings = [{ severity: 'critical' as const }, { severity: 'high' as const }];
  const result = projectGradeAfterTopFixes(findings, 90);
  assert.equal(result.fixes, 2);
  assert.equal(result.projectedScore, 100);
  assert.equal(result.projectedGrade, 'A+');
});

test('grade boundary: three fixes take a D (50) to exactly a B (70)', () => {
  // high(12) + medium(6) + low(2) = 20; 50 + 20 = 70, the B threshold.
  const findings = [
    { severity: 'high' as const },
    { severity: 'medium' as const },
    { severity: 'low' as const },
  ];
  const result = projectGradeAfterTopFixes(findings, 50);
  assert.equal(result.fixes, 3);
  assert.equal(result.projectedScore, 70);
  assert.equal(result.projectedGrade, 'B');
});

test('fewer findings than n: fixes counts only what exists', () => {
  const result = projectGradeAfterTopFixes([{ severity: 'medium' as const }], 64);
  assert.deepEqual(result, { fixes: 1, projectedScore: 70, projectedGrade: 'B' });
});
