import type { Finding } from '../../findings/Finding.js';
import { shelfLifeOf, type ShelfLife } from '../config.js';
import { isActivePq } from '../score.js';
import { cell, type PqScanResult } from '../scanResult.js';
import { PQ_CLASSES } from '../types.js';

export interface PlaybookSource {
  /** File name of the scan JSON the playbook was built from. */
  scanFile: string;
  /** SHA-256 of that file's bytes. */
  scanSha256: string;
  /** The score stored in the file, when the playbook re-scored it with a different --pq-config. */
  fileScore?: number;
}

const RISK_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const PLAIN: Record<string, string> = {
  CLASSICAL_WEAK: 'weak today',
  QUANTUM_VULNERABLE: 'quantum-vulnerable',
  HYGIENE: 'hygiene',
};

interface TriageRow {
  name: string;
  kind: string;
  detail: string;
  shelf: ShelfLife;
  x: number;
  priority: 'Now' | 'Next' | 'Later';
}

/** The items the triage and integration map are built from, by the finding that lists them. */
const TRIAGE_SOURCES: Record<string, string> = {
  'pq-integration-inventory': 'Endpoint',
  'pq-credential-inventory': 'Credential',
  'pq-jwt-app-inventory': 'JWT app',
  'pq-sso-dependencies': 'SAML SSO',
};

function find(scan: PqScanResult, id: string): Finding | undefined {
  return scan.findings.find((f) => f.id === id);
}

/**
 * Mosca's inequality: if x (how long the data must stay secret) + y (how long migrating takes)
 * exceeds z (years until a cryptographically relevant quantum computer), data sent today is exposed.
 * Now: x + y ≥ z. Next: x + y ≥ z − y, so the migration has to start within y years. Later: otherwise.
 */
export function moscaPriority(x: number, y: number, z: number): TriageRow['priority'] {
  if (x + y >= z) return 'Now';
  if (x + y >= z - y) return 'Next';
  return 'Later';
}

function triageRows(scan: PqScanResult): TriageRow[] {
  const { config } = scan;
  const rows: TriageRow[] = [];
  for (const [id, kind] of Object.entries(TRIAGE_SOURCES)) {
    for (const item of find(scan, id)?.affectedItems ?? []) {
      const shelf = shelfLifeOf(config, item.label, item.note);
      const x = config.shelfLifeYears[shelf];
      rows.push({ name: item.label, kind, detail: item.note ?? '', shelf, x, priority: moscaPriority(x, config.migrationYears, config.quantumThreatYears) });
    }
  }
  const order = { Now: 0, Next: 1, Later: 2 };
  return rows.sort((a, b) => order[a.priority] - order[b.priority] || a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name));
}

function summary(scan: PqScanResult): string[] {
  const active = scan.findings.filter(isActivePq);
  const top = [...active]
    .sort((a, b) => RISK_ORDER.indexOf(a.riskLevel) - RISK_ORDER.indexOf(b.riskLevel) || PQ_CLASSES.indexOf(a.pq!.class) - PQ_CLASSES.indexOf(b.pq!.class))
    .slice(0, 5);
  return [
    '## 1. Executive summary',
    '',
    `PQ Readiness Score: **${scan.score.score}/100** (scan of ${scan.generatedAt}).`,
    '',
    '| Class | Meaning | Findings | Items |',
    '|---|---|---|---|',
    `| CLASSICAL_WEAK | Weak today. Fix now. | ${scan.score.byClass.CLASSICAL_WEAK.findings} | ${scan.score.byClass.CLASSICAL_WEAK.items} |`,
    `| QUANTUM_VULNERABLE | Sound today; exposed to "harvest now, decrypt later". Plan the migration. | ${scan.score.byClass.QUANTUM_VULNERABLE.findings} | ${scan.score.byClass.QUANTUM_VULNERABLE.items} |`,
    `| HYGIENE | Key and certificate housekeeping a migration depends on. | ${scan.score.byClass.HYGIENE.findings} | ${scan.score.byClass.HYGIENE.items} |`,
    '',
    'Top risks:',
    '',
    ...(top.length === 0 ? ['- None found.'] : top.map((f, i) => `${i + 1}. **${f.title}** (${f.riskLevel}, ${PLAIN[f.pq!.class]}). ${f.remediation}`)),
    '',
  ];
}

function ownership(scan: PqScanResult): string[] {
  const count = (id: string) => find(scan, id)?.affectedItems?.length ?? 0;
  const apexCalls = ['pq-apex-weak-digest', 'pq-apex-short-aes', 'pq-apex-weak-signature', 'pq-apex-signature-inventory', 'pq-apex-dynamic-algorithm']
    .reduce((n, id) => n + count(id), 0);
  const endpoints = new Set((find(scan, 'pq-integration-inventory')?.affectedItems ?? []).map((i) => i.label)).size;
  return [
    '## 2. What Salesforce handles and what you own',
    '',
    'Salesforce runs the platform\'s own TLS (browsers and API clients to Salesforce) and the AES-256 encryption behind Shield Platform Encryption. Their algorithms are Salesforce\'s to change and are not assessed here. AES-256 is generally considered adequate against known quantum attacks; for Shield, only key rotation is in your hands.',
    '',
    'You own the keys and algorithms you configure: certificates, SAML signing, connected-app and credential certificates, the crypto calls in your Apex, and the systems at the other end of each integration.',
    '',
    '| Surface you own in this org | Count |',
    '|---|---|',
    `| Certificates | ${count('pq-certificate-inventory')} |`,
    `| SAML SSO configurations | ${count('pq-sso-dependencies')} |`,
    `| Connected apps trusting an uploaded certificate | ${count('pq-jwt-app-inventory')} |`,
    `| Credentials authenticating with an org certificate | ${count('pq-credential-inventory')} |`,
    `| Apex crypto call sites flagged or needing review | ${apexCalls} |`,
    `| External endpoints | ${endpoints} |`,
    '',
  ];
}

function triage(scan: PqScanResult, rows: TriageRow[]): string[] {
  const { config } = scan;
  const y = config.migrationYears;
  const z = config.quantumThreatYears;
  const configured = Object.keys(config.shelfLife).length > 0;
  return [
    '## 3. Data shelf-life triage',
    '',
    'Priority follows Mosca\'s inequality: if **x** (years the data must stay confidential) plus **y** (years a migration takes) is at least **z** (years until a cryptographically relevant quantum computer), data sent today is already exposed to "harvest now, decrypt later".',
    '',
    `- y = ${y} years and z = ${z} years are planning assumptions from the scan's config, not forecasts. Published estimates for z vary widely; set it to what your risk owner accepts (\`quantumThreatYears\` in --pq-config).`,
    `- x comes from each item's shelf-life: short ${config.shelfLifeYears.short}, medium ${config.shelfLifeYears.medium}, long ${config.shelfLifeYears.long} years.${configured ? '' : ' No shelf-lives were configured, so every item uses the default (' + config.defaultShelfLife + '). Map long-lived data (health, financial, identity) to `long` in --pq-config.'}`,
    `- **Now**: x + y ≥ z. **Next**: x + y ≥ z − y, so the migration must start within ${y} years. **Later**: otherwise.`,
    '',
    ...(rows.length === 0
      ? ['No integrations or credentials were found.', '']
      : [
          '| Item | Type | Shelf-life | x + y vs z | Priority |',
          '|---|---|---|---|---|',
          ...rows.map((r) => `| ${cell(r.name)} | ${r.kind} | ${r.shelf} | ${r.x} + ${y} = ${r.x + y} vs ${z} | ${r.priority} |`),
          '',
        ]),
  ];
}

function integrationMap(scan: PqScanResult): string[] {
  const items = find(scan, 'pq-integration-inventory')?.affectedItems ?? [];
  const rows = items.map((i) => {
    const [source = '', scheme = '', name = ''] = (i.note ?? '').split('; ');
    const crypto = scheme === 'http' ? 'none (cleartext http)' : scheme === 'https' || scheme === 'wss' ? 'TLS; key exchange agreed between the client and the other end' : 'to confirm';
    // CSP trusted sites are loaded by the user's browser, not called by Salesforce.
    const client = source === 'CSP trusted site' ? 'User\'s browser' : 'Salesforce (TLS client)';
    return `| ${cell(i.label)} | ${cell(source)}${name ? ` (${cell(name)})` : ''} | ${client} | To confirm: you or a vendor | ${crypto} |`;
  });
  return [
    '## 4. Integration map',
    '',
    'Each flow from the integration inventory. For callouts, Salesforce is the TLS client and offers the key exchanges; the other end picks one from that offer. A post-quantum key exchange on these connections needs both Salesforce and the other end to support it. Fill in the owner of each far end.',
    '',
    ...(rows.length === 0 ? ['No endpoints were found.'] : ['| Endpoint | Found as | Client | Other end | Crypto in transit |', '|---|---|---|---|---|', ...rows]),
    '',
  ];
}

const ARCHITECTURE = [
  '## 5. Target architecture: crypto-agility',
  '',
  'Salesforce\'s public documentation, as of December 2026 (Winter \'27), lists no post-quantum algorithms (ML-KEM, FIPS 203; ML-DSA, FIPS 204) for certificates or Apex. Ask your Salesforce account team for the "Salesforce Post-Quantum Cryptography" document on the Trust site for platform TLS plans. Until then the path is architectural: make algorithms swappable, and put a post-quantum-capable hop in front of the flows that carry long-lived data.',
  '',
  '- **Route sensitive integrations through a gateway that can offer hybrid key exchange.** Hybrid TLS combines a classical key exchange with ML-KEM, so the session stays protected if either holds. Options include an integration platform such as MuleSoft, another API gateway, or a cloud edge or CDN service. Support is still arriving and differs by product and version: confirm it with the vendor and test it before relying on it. This protects only the connection from the gateway to the far end; the connection from Salesforce to the gateway stays classical, and open to harvest-now-decrypt-later, until Salesforce offers a hybrid key exchange.',
  '- **Centralise key and certificate management,** so a change of algorithm is a configuration change, not a code change. Keep keys out of Apex source and out of text fields.',
  '- **Prefer short-lived tokens and certificates,** and write down the rotation cadence for each. Short lifetimes shrink what a captured key or token is worth and make rotation routine.',
  '- **Keep an inventory current.** Re-run `sf audit pq scan` on a schedule and compare results.',
  '',
];

function phases(scan: PqScanResult): string[] {
  const active = scan.findings.filter(isActivePq);
  const phase0 = active.filter((f) => f.pq!.class !== 'QUANTUM_VULNERABLE');
  const list = (fs: Finding[]) => (fs.length === 0 ? ['  - None from this scan.'] : fs.map((f) => `  - ${f.title} (\`${f.id}\`, ${f.pq!.fixTier})`));
  return [
    '## 6. Phased plan',
    '',
    'Owners are placeholders to fill in. Fix tiers: AUTO, a reviewable metadata change can be prepared; ASSISTED, a person makes the change (a patch, a rotation, a vendor); PLAYBOOK, an architecture decision. sf-audit never deploys any of them.',
    '',
    '**Phase 0: classical hygiene.** Owner: _____',
    '- Entry: this playbook accepted.',
    ...list(phase0),
    '- Exit: a re-scan shows no CLASSICAL_WEAK findings and no certificate inside 90 days of expiry.',
    '',
    '**Phase 1: inventory and crypto-agility foundations.** Owner: _____',
    '- Entry: Phase 0 under way.',
    '  - Name an owner and a shelf-life for every row in sections 3 and 4, and record them in --pq-config.',
    '  - Move keys to managed storage; document a rotation cadence for each certificate and credential.',
    '  - Ask every vendor in section 7 for their post-quantum roadmap.',
    '- Exit: every integration has an owner, a shelf-life and a vendor answer; the score is re-run with the real config.',
    '',
    '**Phase 2: hybrid post-quantum transport for long-shelf-life flows.** Owner: _____',
    '- Entry: Phase 1 exit met; a gateway or edge option is chosen and tested.',
    '  - Move the flows marked **Now** in section 3 behind it.',
    '- Exit: the connection from the gateway to each of those endpoints negotiates a hybrid key exchange, verified by a test capture; the Salesforce-to-gateway connection is recorded as remaining exposure.',
    '',
    '**Phase 3: remaining flows and vendor-dependent items.** Owner: _____',
    '- Entry: Phase 2 exit met.',
    '  - Move **Next** and **Later** flows as vendors ship support; migrate SAML and JWT signing when the identity provider and Salesforce support post-quantum signatures.',
    '- Exit: no QUANTUM_VULNERABLE flow carries long-lived data without a documented exception.',
    '',
  ];
}

function vendors(scan: PqScanResult): string[] {
  const hosts = new Map<string, string>();
  for (const i of find(scan, 'pq-integration-inventory')?.affectedItems ?? []) {
    if (!hosts.has(i.label)) hosts.set(i.label, (i.note ?? '').split('; ')[0]);
  }
  for (const i of find(scan, 'pq-sso-dependencies')?.affectedItems ?? []) {
    const issuer = /issuer ([^;]+)/.exec(i.note ?? '')?.[1];
    hosts.set(issuer ?? i.label, 'SAML identity provider');
  }
  const names = [...hosts.keys()].sort();
  return [
    '## 7. Vendor engagement checklist',
    '',
    'Ask each party below:',
    '',
    '1. Do you support hybrid post-quantum key exchange in TLS (classical plus ML-KEM) today, and in which product versions?',
    '2. What is your roadmap and date for ML-DSA (or other post-quantum) signatures in tokens, SAML assertions or certificates?',
    '3. Can we choose or pin the algorithms used on our connection, and how are changes announced?',
    '4. How long do you keep data we send you, and is it encrypted at rest with AES-256 or equivalent?',
    '5. How do we test a change of algorithm with you before it goes live?',
    '',
    ...(names.length === 0 ? ['No vendors or endpoints were found.'] : ['| Party | Found as | Asked on | Answer |', '|---|---|---|---|', ...names.map((n) => `| ${cell(n)} | ${cell(hosts.get(n))} | | |`)]),
    '',
  ];
}

const CUTOVER = [
  '## 8. Testing and cutover',
  '',
  '- **Dual-run.** Bring the new path (gateway route, certificate, algorithm) up beside the old one, and switch a share of traffic first.',
  '- **Apex changes.** Never swap a hash or cipher in place for stored values: store an algorithm marker with each value, read by the marker, write with the new algorithm, and re-encrypt existing ciphertext with a backfill job. A stored hash can only be recomputed when its original input is presented again; until then, wrap it in the new algorithm. Deploy through your normal review and test pipeline.',
  '- **Rollback.** Keep the old certificate, key or route available until the new one has run cleanly for an agreed period, and write the rollback step down before each change.',
  '- **Monitor.** Watch integration error rates, failed SSO sign-ins and certificate expiry dates through the cutover.',
  '',
];

function evidence(scan: PqScanResult, source: PlaybookSource): string[] {
  return [
    '## 9. Audit evidence pack',
    '',
    'Keep these to show progress over time:',
    '',
    '| Item | Value |',
    '|---|---|',
    `| Scan file | ${cell(source.scanFile)} |`,
    `| Scan SHA-256 | \`${source.scanSha256}\` |`,
    `| Scan time | ${scan.generatedAt} |`,
    `| Tool | ${cell(scan.tool.name)} ${cell(scan.tool.version)} |`,
    `| Org | ${cell(scan.org.name)} (${scan.org.id}) |`,
    `| PQ Readiness Score | ${scan.score.score}/100${source.fileScore !== undefined ? ` (re-scored with --pq-config; the scan file says ${source.fileScore}/100)` : ''} |`,
    '',
    '- Each later scan JSON, with its hash, to show the trend.',
    '- Vendor answers from section 7, dated.',
    '- Change records and test evidence for each Phase 0 and Phase 2 change.',
    '- NZ government and health agencies can map this work to NZISM 3.9 section 2.4, "Preparation for Post-Quantum Cryptography". This playbook is evidence of planning, not a statement of compliance.',
    '',
  ];
}

/**
 * PQ-MIGRATION-PLAYBOOK.md for one org. Pure: the same scan and source give the same text, so the
 * output can be pinned by golden files. Nothing here claims that any product or configuration is
 * safe against quantum attack; it describes exposure and the steps that reduce it.
 */
export function renderPlaybook(scan: PqScanResult, source: PlaybookSource): string {
  const rows = triageRows(scan);
  return [
    `# Post-quantum migration playbook: ${scan.org.name}`,
    '',
    `Generated from ${source.scanFile} (${scan.generatedAt}). Standards and vendor support for post-quantum cryptography are still evolving; treat dates and options here as a starting point to confirm, not as settled.`,
    '',
    ...summary(scan),
    ...ownership(scan),
    ...triage(scan, rows),
    ...integrationMap(scan),
    ...ARCHITECTURE,
    ...phases(scan),
    ...vendors(scan),
    ...CUTOVER,
    ...evidence(scan, source),
  ].join('\n');
}
