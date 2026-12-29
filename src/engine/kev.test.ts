import test from 'node:test';
import assert from 'node:assert/strict';
import {
  exportCycloneDxSbomJson,
  isKevListed,
  kevPriority,
  scanDependenciesAndSbom,
} from './sbom';

test('KEV helpers recognise actively exploited CVEs, case-insensitively', () => {
  assert.equal(isKevListed('CVE-2021-44228'), true); // Log4Shell
  assert.equal(isKevListed('cve-2022-22965'), true); // Spring4Shell
  assert.equal(isKevListed('CVE-2024-29041'), false);
  assert.equal(kevPriority('CVE-2021-44228'), 0);
  assert.equal(kevPriority('CVE-2024-29041'), 1);
});

test('SBOM findings flag KEV, sort KEV-first, and label patch-first', () => {
  const scan = scanDependenciesAndSbom([
    {
      path: 'pom.xml',
      content:
        '<project><dependencies>' +
        '<dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>' +
        '<dependency><artifactId>jackson-databind</artifactId><version>2.13.0</version></dependency>' +
        '</dependencies></project>',
    },
    {
      path: 'package.json',
      content: JSON.stringify({ dependencies: { minimist: '1.2.5', express: '4.18.0' } }),
    },
  ]);

  assert.ok(scan.findings.length >= 3);
  const first = scan.findings[0];
  assert.equal(first.cve, 'CVE-2021-44228');
  assert.equal(first.kevListed, true);
  assert.match(first.summary, /Actively exploited \(CISA KEV\) — patch first/);

  // Every KEV finding precedes every non-KEV finding.
  const lastKev = scan.findings.map((f) => f.kevListed === true).lastIndexOf(true);
  const firstNonKev = scan.findings.findIndex((f) => f.kevListed !== true);
  assert.ok(firstNonKev === -1 || lastKev < firstNonKev);

  const json = exportCycloneDxSbomJson(scan, 'demo');
  assert.match(json, /complyos:cisaKevListed/);
  assert.match(json, /Actively exploited \(CISA KEV\) — patch first: upgrade log4j-core/);
});
