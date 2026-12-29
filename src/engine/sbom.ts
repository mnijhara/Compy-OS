import type { FindingSeverity, LocalFile } from './types';
import { mapRuleCodeToFrameworks } from './frameworks';

export type PackageEcosystem = 'npm' | 'pypi' | 'maven' | 'packagist' | 'nuget';

export interface SbomComponent {
  ecosystem: PackageEcosystem;
  name: string;
  version: string;
  manifestPath: string;
  purl: string;
}

export interface DependencyAdvisory {
  ruleCode: string;
  ecosystem: PackageEcosystem;
  packageName: string;
  affectedBelow: string; // semver-like dotted version comparison
  cve: string;
  severity: FindingSeverity;
  summary: string;
  fixedIn: string;
}

export interface DependencyFinding {
  id: string;
  ruleCode: string;
  cve: string;
  ecosystem: PackageEcosystem;
  packageName: string;
  installedVersion: string;
  fixedIn: string;
  severity: FindingSeverity;
  manifestPath: string;
  summary: string;
  /** True when the CVE is in the curated offline CISA KEV snapshot. */
  kevListed?: boolean;
}

export interface SbomScanResult {
  components: SbomComponent[];
  findings: DependencyFinding[];
  manifestsScanned: string[];
  advisorySnapshotDate: string;
  disclaimer: string;
}

export const OFFLINE_ADVISORY_SNAPSHOT_DATE = '2026-12-28';

/**
 * Curated offline snapshot of high-impact known vulnerable packages across
 * npm, PyPI, Maven (Java), Packagist (PHP), and NuGet (.NET).
 * Always pair with live OSV/NVD feeds in CI for zero-day coverage.
 */
const OFFLINE_ADVISORIES: DependencyAdvisory[] = [
  { ruleCode: 'DEP-NPM-001', ecosystem: 'npm', packageName: 'lodash', affectedBelow: '4.17.21', cve: 'CVE-2021-23337', severity: 'high', summary: 'Command injection & prototype pollution in older lodash versions.', fixedIn: '4.17.21' },
  { ruleCode: 'DEP-NPM-002', ecosystem: 'npm', packageName: 'axios', affectedBelow: '1.6.0', cve: 'CVE-2023-45857', severity: 'high', summary: 'XSRF-TOKEN header exposure across origins in older axios.', fixedIn: '1.6.0' },
  { ruleCode: 'DEP-NPM-003', ecosystem: 'npm', packageName: 'jsonwebtoken', affectedBelow: '9.0.0', cve: 'CVE-2022-23529', severity: 'high', summary: 'Unsafe secret/key verification handling in jsonwebtoken < 9.0.0.', fixedIn: '9.0.0' },
  { ruleCode: 'DEP-NPM-004', ecosystem: 'npm', packageName: 'express', affectedBelow: '4.19.2', cve: 'CVE-2024-29041', severity: 'medium', summary: 'Open redirect vulnerability in Express res.location/res.redirect.', fixedIn: '4.19.2' },
  { ruleCode: 'DEP-NPM-005', ecosystem: 'npm', packageName: 'minimist', affectedBelow: '1.2.6', cve: 'CVE-2021-44906', severity: 'critical', summary: 'Prototype pollution in minimist argument parsing.', fixedIn: '1.2.6' },
  { ruleCode: 'DEP-NPM-006', ecosystem: 'npm', packageName: 'semver', affectedBelow: '7.5.2', cve: 'CVE-2022-25883', severity: 'high', summary: 'Regular expression denial of service (ReDoS) in semver.', fixedIn: '7.5.2' },
  { ruleCode: 'DEP-PY-001', ecosystem: 'pypi', packageName: 'django', affectedBelow: '4.2.15', cve: 'CVE-2024-41991', severity: 'high', summary: 'Outdated Django version missing security hardening & DoS fixes.', fixedIn: '4.2.15' },
  { ruleCode: 'DEP-PY-002', ecosystem: 'pypi', packageName: 'requests', affectedBelow: '2.32.0', cve: 'CVE-2024-35195', severity: 'medium', summary: 'TLS verify setting bypass on reused sessions in requests < 2.32.0.', fixedIn: '2.32.0' },
  { ruleCode: 'DEP-PY-003', ecosystem: 'pypi', packageName: 'pyyaml', affectedBelow: '5.4.0', cve: 'CVE-2020-14343', severity: 'critical', summary: 'Arbitrary code execution in PyYAML full_load / load.', fixedIn: '5.4.0' },
  { ruleCode: 'DEP-PY-004', ecosystem: 'pypi', packageName: 'pillow', affectedBelow: '10.3.0', cve: 'CVE-2024-28219', severity: 'high', summary: 'Buffer overflow vulnerabilities in older Pillow image decoding.', fixedIn: '10.3.0' },
  { ruleCode: 'DEP-PY-005', ecosystem: 'pypi', packageName: 'cryptography', affectedBelow: '42.0.4', cve: 'CVE-2024-26130', severity: 'high', summary: 'NULL pointer dereference in PKCS12 parsing in older cryptography.', fixedIn: '42.0.4' },
  { ruleCode: 'DEP-MVN-001', ecosystem: 'maven', packageName: 'log4j-core', affectedBelow: '2.17.1', cve: 'CVE-2021-44228', severity: 'critical', summary: 'Log4Shell remote code execution in Apache Log4j2.', fixedIn: '2.17.1' },
  { ruleCode: 'DEP-MVN-002', ecosystem: 'maven', packageName: 'spring-beans', affectedBelow: '5.3.18', cve: 'CVE-2022-22965', severity: 'critical', summary: 'Spring4Shell remote code execution on JDK 9+.', fixedIn: '5.3.18' },
  { ruleCode: 'DEP-MVN-003', ecosystem: 'maven', packageName: 'jackson-databind', affectedBelow: '2.13.4', cve: 'CVE-2022-42003', severity: 'high', summary: 'Deserialization DoS in jackson-databind < 2.13.4.', fixedIn: '2.13.4' },
  { ruleCode: 'DEP-PHP-001', ecosystem: 'packagist', packageName: 'symfony/http-kernel', affectedBelow: '6.4.4', cve: 'CVE-2024-50345', severity: 'high', summary: 'Outdated Symfony HttpKernel missing security fixes.', fixedIn: '6.4.4' },
  { ruleCode: 'DEP-PHP-002', ecosystem: 'packagist', packageName: 'guzzlehttp/guzzle', affectedBelow: '7.4.5', cve: 'CVE-2022-31090', severity: 'high', summary: 'Authorization header leak across cross-host redirects in Guzzle.', fixedIn: '7.4.5' },
  { ruleCode: 'DEP-NET-001', ecosystem: 'nuget', packageName: 'Newtonsoft.Json', affectedBelow: '13.0.1', cve: 'CVE-2024-21907', severity: 'high', summary: 'Stack overflow / DoS on deeply nested JSON in Newtonsoft.Json < 13.0.1.', fixedIn: '13.0.1' },
  { ruleCode: 'DEP-NET-002', ecosystem: 'nuget', packageName: 'System.Text.Encodings.Web', affectedBelow: '5.0.1', cve: 'CVE-2021-26701', severity: 'critical', summary: 'Remote code execution in older System.Text.Encodings.Web.', fixedIn: '5.0.1' },
];

/**
 * Curated offline snapshot of CISA Known Exploited Vulnerabilities (KEV) —
 * CVEs with confirmed exploitation in the wild. Bundled, never fetched:
 * zero-upload means no network call at scan time. Refresh this set with
 * each rulepack release from the public KEV catalog.
 */
export const KEV_CVES: ReadonlySet<string> = new Set([
  // Bundled-advisory CVEs confirmed in KEV
  'CVE-2021-44228', // Log4Shell (log4j-core)
  'CVE-2022-22965', // Spring4Shell (spring-beans)
  // Related Log4j / Spring exploitation chain
  'CVE-2021-45046', 'CVE-2021-45105', 'CVE-2021-44832',
  'CVE-2022-22963', 'CVE-2022-22947',
  // Widely exploited library / framework flaws
  'CVE-2017-5638',  // Apache Struts2 RCE (Equifax)
  'CVE-2023-46604', // Apache ActiveMQ RCE
  'CVE-2024-23897', // Jenkins arbitrary file read
  'CVE-2024-27198', // JetBrains TeamCity auth bypass
  'CVE-2024-4577',  // PHP CGI argument injection
  'CVE-2023-34362', // MOVEit Transfer SQLi
  'CVE-2023-44487', // HTTP/2 rapid reset
  // Edge / VPN / appliance exploitation wave
  'CVE-2024-3400',  // Palo Alto PAN-OS command injection
  'CVE-2024-21887', 'CVE-2023-46805', // Ivanti Connect Secure
  'CVE-2025-0282',  // Ivanti Connect Secure stack overflow
  'CVE-2025-53770', // SharePoint ToolShell RCE
  'CVE-2025-61882', // Oracle E-Business Suite RCE
  // OS privilege escalation staples
  'CVE-2021-3156',  // sudo Baron Samedit
  'CVE-2022-0847',  // Dirty Pipe
  'CVE-2021-4034',  // PwnKit
]);

export function isKevListed(cve: string): boolean {
  return KEV_CVES.has(cve.trim().toUpperCase());
}

/** Sort priority: 0 = actively exploited (patch first), 1 = standard. */
export function kevPriority(cve: string): number {
  return isKevListed(cve) ? 0 : 1;
}

export const KEV_PATCH_FIRST_LABEL = 'Actively exploited (CISA KEV) — patch first';

function cleanVersion(raw: string): string {
  return raw.trim().replace(/^[\^~>=<v\s]+/i, '').split(/[,\s|]/)[0] ?? '';
}

function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map((x) => parseInt(x.replace(/\D.*$/, ''), 10) || 0);
  const pb = b.split('.').map((x) => parseInt(x.replace(/\D.*$/, ''), 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da < db) return -1;
    if (da > db) return 1;
  }
  return 0;
}

export function scanDependenciesAndSbom(files: LocalFile[]): SbomScanResult {
  const components: SbomComponent[] = [];
  const manifestsScanned: string[] = [];

  for (const file of files) {
    const lower = file.path.toLowerCase();

    // 1. npm package.json
    if (lower.endsWith('package.json')) {
      try {
        const pkg = JSON.parse(file.content) as Record<string, unknown>;
        const sections = [pkg.dependencies, pkg.devDependencies];
        let foundAny = false;
        for (const sec of sections) {
          if (!sec || typeof sec !== 'object' || Array.isArray(sec)) continue;
          for (const [name, ver] of Object.entries(sec as Record<string, unknown>)) {
            if (typeof ver !== 'string') continue;
            const cleaned = cleanVersion(ver);
            if (!cleaned || cleaned === '*' || cleaned === 'latest') continue;
            foundAny = true;
            components.push({
              ecosystem: 'npm',
              name,
              version: cleaned,
              manifestPath: file.path,
              purl: `pkg:npm/${encodeURIComponent(name)}@${cleaned}`,
            });
          }
        }
        if (foundAny) manifestsScanned.push(file.path);
      } catch {
        // Ignore malformed package.json
      }
    }

    // 2. Python requirements.txt
    if (/(?:^|\/)requirements(?:[-_][a-z0-9]+)?\.txt$/i.test(file.path)) {
      let foundAny = false;
      for (const line of file.content.split(/\r?\n/)) {
        const t = line.trim();
        if (!t || t.startsWith('#') || t.startsWith('-')) continue;
        const m = /^([A-Za-z0-9_.-]+)\s*(?:==|~=|<=|>=|<)\s*([0-9][A-Za-z0-9_.-]*)/.exec(t);
        if (!m) continue;
        foundAny = true;
        const name = m[1].toLowerCase();
        const ver = cleanVersion(m[2]);
        components.push({
          ecosystem: 'pypi',
          name,
          version: ver,
          manifestPath: file.path,
          purl: `pkg:pypi/${name}@${ver}`,
        });
      }
      if (foundAny) manifestsScanned.push(file.path);
    }

    // 3. Java Maven pom.xml
    if (lower.endsWith('pom.xml')) {
      let foundAny = false;
      const re = /<dependency>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<${]+)<\/version>[\s\S]*?<\/dependency>/gi;
      let m: RegExpExecArray | null;
      while ((m = re.exec(file.content)) !== null) {
        const name = m[1].trim();
        const ver = cleanVersion(m[2]);
        if (!name || !ver) continue;
        foundAny = true;
        components.push({
          ecosystem: 'maven',
          name,
          version: ver,
          manifestPath: file.path,
          purl: `pkg:maven/${name}@${ver}`,
        });
      }
      if (foundAny) manifestsScanned.push(file.path);
    }

    // 4. PHP composer.json
    if (lower.endsWith('composer.json')) {
      try {
        const comp = JSON.parse(file.content) as Record<string, unknown>;
        const sections = [comp.require, comp['require-dev']];
        let foundAny = false;
        for (const sec of sections) {
          if (!sec || typeof sec !== 'object' || Array.isArray(sec)) continue;
          for (const [name, ver] of Object.entries(sec as Record<string, unknown>)) {
            if (typeof ver !== 'string' || !name.includes('/')) continue;
            const cleaned = cleanVersion(ver);
            if (!cleaned || !/^\d/.test(cleaned)) continue;
            foundAny = true;
            components.push({
              ecosystem: 'packagist',
              name,
              version: cleaned,
              manifestPath: file.path,
              purl: `pkg:composer/${name}@${cleaned}`,
            });
          }
        }
        if (foundAny) manifestsScanned.push(file.path);
      } catch {
        // Ignore malformed composer.json
      }
    }

    // 5. .NET *.csproj
    if (lower.endsWith('.csproj')) {
      let foundAny = false;
      const re = /<PackageReference[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"/gi;
      let m: RegExpExecArray | null;
      while ((m = re.exec(file.content)) !== null) {
        const name = m[1].trim();
        const ver = cleanVersion(m[2]);
        if (!name || !ver) continue;
        foundAny = true;
        components.push({
          ecosystem: 'nuget',
          name,
          version: ver,
          manifestPath: file.path,
          purl: `pkg:nuget/${name}@${ver}`,
        });
      }
      if (foundAny) manifestsScanned.push(file.path);
    }
  }

  // Match against curated offline advisory database
  const findings: DependencyFinding[] = [];
  for (const comp of components) {
    for (const adv of OFFLINE_ADVISORIES) {
      if (comp.ecosystem !== adv.ecosystem) continue;
      if (comp.name.toLowerCase() !== adv.packageName.toLowerCase()) continue;
      if (compareVersions(comp.version, adv.affectedBelow) < 0) {
        findings.push({
          id: `${adv.ruleCode}-${comp.name}-${comp.manifestPath}`,
          ruleCode: adv.ruleCode,
          cve: adv.cve,
          ecosystem: comp.ecosystem,
          packageName: comp.name,
          installedVersion: comp.version,
          fixedIn: adv.fixedIn,
          severity: adv.severity,
          manifestPath: comp.manifestPath,
          kevListed: isKevListed(adv.cve),
          summary: isKevListed(adv.cve)
            ? `${KEV_PATCH_FIRST_LABEL}. ${adv.summary}`
            : adv.summary,
        });
      }
    }
  }

  const order: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort(
    (a, b) =>
      kevPriority(a.cve) - kevPriority(b.cve) ||
      order[a.severity] - order[b.severity] ||
      a.cve.localeCompare(b.cve)
  );

  return {
    components,
    findings,
    manifestsScanned,
    advisorySnapshotDate: OFFLINE_ADVISORY_SNAPSHOT_DATE,
    disclaimer:
      'Checked offline against a curated high-impact advisory snapshot (zero uploads). Pair with live OSV/Trivy/Dependabot in CI for complete zero-day CVE feeds.',
  };
}

export function exportCycloneDxSbomJson(scan: SbomScanResult, projectName: string): string {
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'Comply OS', name: 'Local SBOM & Advisory Scanner', version: '1.13.0' }],
        component: { type: 'application', name: projectName },
      },
      components: scan.components.map((c) => ({
        type: 'library',
        name: c.name,
        version: c.version,
        purl: c.purl,
        properties: [
          { name: 'complyos:ecosystem', value: c.ecosystem },
          { name: 'complyos:manifest', value: c.manifestPath },
        ],
      })),
      vulnerabilities: scan.findings.map((f) => ({
        id: f.cve,
        ratings: [{ severity: f.severity }],
        description: f.summary,
        recommendation: f.kevListed
          ? `${KEV_PATCH_FIRST_LABEL}: upgrade ${f.packageName} to >= ${f.fixedIn}`
          : `Upgrade ${f.packageName} to >= ${f.fixedIn}`,
        properties: [
          { name: 'complyos:ruleCode', value: f.ruleCode },
          { name: 'complyos:cisaKevListed', value: String(f.kevListed ?? isKevListed(f.cve)) },
          { name: 'complyos:dpdpRule6', value: mapRuleCodeToFrameworks(f.ruleCode).dpdpRule6 },
        ],
      })),
    },
    null,
    2
  );
}
