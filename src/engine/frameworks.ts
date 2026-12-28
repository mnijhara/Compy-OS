/**
 * Comply OS — Stable Control & Compliance Framework Mapping
 * Maps stable Comply OS rule codes to Indian (DPDP Rules Rule 6, CERT-In, RBI, SEBI)
 * and international (NIST, SOC 2, EU DORA) security frameworks for machine-readable exports.
 */

export interface FrameworkMapping {
  dpdpRule6: string;
  certIn: string;
  rbi: string;
  sebi: string;
  nist: string;
  soc2: string;
  dora: string;
}

const DEFAULT_MAPPING: FrameworkMapping = {
  dpdpRule6: 'Rule 6(1) — Reasonable security safeguards',
  certIn: 'CERT-In Cyber Security Directions (2022)',
  rbi: 'RBI Cyber Security Framework',
  sebi: 'SEBI CSCRF',
  nist: 'NIST CSF 2.0 PR.PS / SSDF',
  soc2: 'CC6.1 / CC7.1',
  dora: 'DORA Art. 9 (Protection & Prevention)',
};

export function mapRuleCodeToFrameworks(code?: string): FrameworkMapping {
  const c = (code ?? '').toUpperCase();

  if (c.startsWith('DNS-SPF') || c.startsWith('DNS-DMARC') || c.startsWith('DNS-DKIM')) {
    return {
      dpdpRule6: 'Rule 6(1)(d) — Prevent unauthorized access / phishing',
      certIn: 'CERT-In 2022 — Anti-phishing & domain hygiene',
      rbi: 'RBI CSF — Email authentication & anti-spoofing',
      sebi: 'SEBI CSCRF — DE.CM / Email gateway controls',
      nist: 'NIST CSF 2.0 PR.AA / DMARC',
      soc2: 'CC6.7 (Transmission & channel integrity)',
      dora: 'DORA Art. 9(4)(c) (Network & channel protection)',
    };
  }

  if (c.startsWith('DNS-CAA') || c.startsWith('WEB-TLS') || c.startsWith('WEB-HTTPS') || c.startsWith('HDR-HSTS')) {
    return {
      dpdpRule6: 'Rule 6(1)(a) — Encryption of data in transit',
      certIn: 'CERT-In 2022 — Secure transport & cert management',
      rbi: 'RBI CSF — Encryption in transit (TLS 1.2+)',
      sebi: 'SEBI CSCRF — PR.DS-02 (Data in transit)',
      nist: 'NIST CSF 2.0 PR.DS-02',
      soc2: 'CC6.7 (Encryption in transit)',
      dora: 'DORA Art. 9(2) (Cryptographic controls)',
    };
  }

  if (c.startsWith('HDR-COOKIE') || c.startsWith('HDR-CACHE')) {
    return {
      dpdpRule6: 'Rule 6(1)(b) — Access control & session protection',
      certIn: 'CERT-In 2022 — Session & web app hardening',
      rbi: 'RBI CSF — Web application session security',
      sebi: 'SEBI CSCRF — PR.AA / Session management',
      nist: 'NIST SSDF PW.5 / ASVS V3',
      soc2: 'CC6.1 (Logical access security)',
      dora: 'DORA Art. 9(4)(b) (Access control)',
    };
  }

  if (c.startsWith('HDR-')) {
    return {
      dpdpRule6: 'Rule 6(1)(c) — Preventive browser & app safeguards',
      certIn: 'CERT-In 2022 — Web application hardening',
      rbi: 'RBI CSF — Public-facing web security baseline',
      sebi: 'SEBI CSCRF — PR.PS (Platform security)',
      nist: 'NIST CSF 2.0 PR.PS-01',
      soc2: 'CC6.6 (Boundary protection)',
      dora: 'DORA Art. 9(4)(c) (Network & endpoint hardening)',
    };
  }

  if (c.startsWith('WEB-SECTXT') || c.startsWith('WEB-ROBOTS') || c.startsWith('WEB-REDIR')) {
    return {
      dpdpRule6: 'Rule 6(1)(e) — Vulnerability visibility & response readiness',
      certIn: 'CERT-In 2022 — Vulnerability disclosure & exposure control',
      rbi: 'RBI CSF — Cyber crisis & vulnerability disclosure',
      sebi: 'SEBI CSCRF — ID.RA / Disclosure hygiene',
      nist: 'NIST CSF 2.0 ID.RA / RFC 9116',
      soc2: 'CC7.2 (Anomaly & exposure monitoring)',
      dora: 'DORA Art. 10 (Detection & monitoring)',
    };
  }

  if (c.startsWith('GHA-') || c.startsWith('GH-')) {
    return {
      dpdpRule6: 'Rule 6(1)(f) — Secure development & supply chain backups',
      certIn: 'CERT-In 2022 — Supply chain & CI/CD governance',
      rbi: 'RBI CSF — Change management & source control',
      sebi: 'SEBI CSCRF — GV.SC / Secure SDLC',
      nist: 'NIST SSDF PO.3 / PW.4',
      soc2: 'CC8.1 (Change management)',
      dora: 'DORA Art. 28 (ICT third-party & supply chain risk)',
    };
  }

  if (c.startsWith('LOG-')) {
    return {
      dpdpRule6: 'Rule 6(1)(e) — Access logs, monitoring & breach detection',
      certIn: 'CERT-In 2022 — Mandatory 180-day ICT log retention',
      rbi: 'RBI CSF — Comprehensive audit trails & SIEM visibility',
      sebi: 'SEBI CSCRF — DE.AE / Logging & monitoring',
      nist: 'NIST CSF 2.0 DE.CM-03 / AU-2',
      soc2: 'CC7.2 (System monitoring & logging)',
      dora: 'DORA Art. 10 (Detection & ICT event logging)',
    };
  }

  if (c.startsWith('DEP-')) {
    return {
      dpdpRule6: 'Rule 6(1)(c/f) — Patched components & supply chain hygiene',
      certIn: 'CERT-In 2022 — Vulnerability management & patching',
      rbi: 'RBI CSF — Third-party library & patch governance',
      sebi: 'SEBI CSCRF — GV.SC / SBOM & dependency checks',
      nist: 'NIST SSDF PW.4 / RV.1 (SBOM)',
      soc2: 'CC7.1 / CC8.1 (Vulnerability & patch management)',
      dora: 'DORA Art. 9(4) & Art. 28 (ICT supply chain)',
    };
  }

  if (c.startsWith('CLD-') || c.startsWith('INF-')) {
    return {
      dpdpRule6: 'Rule 6(1)(a–c) — Infrastructure access control & encryption',
      certIn: 'CERT-In 2022 — Cloud & server hardening',
      rbi: 'RBI CSF — Cloud security & network segmentation',
      sebi: 'SEBI CSCRF — PR.AC / PR.DS (Cloud baseline)',
      nist: 'NIST CSF 2.0 PR.PS-01 / CIS Benchmarks',
      soc2: 'CC6.1 / CC6.6 (Infrastructure protection)',
      dora: 'DORA Art. 9 (Network & cloud protection)',
    };
  }

  if (c.startsWith('MOB-')) {
    return {
      dpdpRule6: 'Rule 6(1)(a–c) — Mobile endpoint data protection',
      certIn: 'CERT-In 2022 — Mobile application security',
      rbi: 'RBI CSF — Digital/mobile channel security',
      sebi: 'SEBI CSCRF — PR.DS-02 (Mobile transport)',
      nist: 'OWASP MASVS-STORAGE / MASVS-NETWORK',
      soc2: 'CC6.7 (Data protection in transit & at rest)',
      dora: 'DORA Art. 9(2) (End-user channel security)',
    };
  }

  if (c.startsWith('LANG-') || c.startsWith('SEC-')) {
    return {
      dpdpRule6: 'Rule 6(1)(a–c) — Prevent personal data breach',
      certIn: 'CERT-In 2022 — Secure coding & credential hygiene',
      rbi: 'RBI CSF — Application security & secret protection',
      sebi: 'SEBI CSCRF — PR.DS / Secure coding',
      nist: 'NIST SSDF PW.5 / PW.7',
      soc2: 'CC6.1 / CC7.1 (Vulnerability prevention)',
      dora: 'DORA Art. 9 (Protection & Prevention)',
    };
  }

  if (c.startsWith('WEB-EXP') || c.startsWith('WEB-SRV')) {
    return {
      dpdpRule6: 'Rule 6(1)(c/e) — Minimize exposed surface & patch servers',
      certIn: 'CERT-In 2022 — Patching & exposure reduction',
      rbi: 'RBI CSF — Perimeter hardening & vulnerability closure',
      sebi: 'SEBI CSCRF — ID.RA / PR.PS',
      nist: 'NIST CSF 2.0 ID.RA-01',
      soc2: 'CC6.6 / CC7.1',
      dora: 'DORA Art. 9(4)(c)',
    };
  }

  if (c.startsWith('REL-')) {
    return {
      dpdpRule6: 'Rule 6(1)(g) — Continuity, resilience & availability',
      certIn: 'CERT-In 2022 — Service continuity & incident readiness',
      rbi: 'RBI CSF — Availability & resilience controls',
      sebi: 'SEBI CSCRF — PR.IR / Business continuity',
      nist: 'NIST CSF 2.0 PR.IR-01',
      soc2: 'A1.2 (Availability & resilience)',
      dora: 'DORA Art. 11 (Response, Recovery & Resilience)',
    };
  }

  return DEFAULT_MAPPING;
}

export const FREE_WEBSITE_SCAN_SCOPE =
  'Covers public HTTP response headers, TLS certificate/protocol, and public email DNS (SPF, DMARC, CAA, common DKIM selectors).';

export const FREE_WEBSITE_SCAN_LIMITATIONS =
  'Does not test logins, authenticated flows, running application logic, APIs, databases, source code, or custom/unlisted DKIM selectors.';
