// IST visible rule tests for spec/post-quantum-readiness.md RULE-128 … RULE-134 (INT-016).
import { describe, it, expect } from '@jest/globals';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { runPqScan } from '../../../src/pq/runScan.js';
import { DEFAULT_PQ_CONFIG, parsePqConfig, shelfLifeOf } from '../../../src/pq/config.js';
import { pqScore, MAX_ITEMS_SCORED } from '../../../src/pq/score.js';
import { toPqFindings } from '../../../src/pq/tags.js';
import { renderScanMarkdown, parseScanResult, cell, type PqScanResult } from '../../../src/pq/scanResult.js';
import { renderPlaybook, moscaPriority } from '../../../src/pq/playbook/render.js';
import type { Finding } from '../../../src/findings/Finding.js';
import { RSA1024, RSA2048 } from '../../fixtures/pq/certs.js';
import { mockCtx } from './support.js';
import { SarifRenderer } from '../../../src/renderers/SarifRenderer.js';
import { buildExpiryWatch } from '../../../src/pq/expiryWatch.js';
import { CHECKS } from '../../../src/checks/registry.js';
import { PQ_CHECKS } from '../../../src/pq/registry.js';

/** A small org with something in every class. Dates are fixed and far off, so output is stable. */
function demoOrg() {
  return mockCtx({
    rows: {
      Certificate: [
        { Id: '0P1000000000001', DeveloperName: 'Legacy_Signing', MasterLabel: 'Legacy Signing', KeySize: 1024, ExpirationDate: '2035-01-01T00:00:00.000Z', OptionsIsCaSigned: false, OptionsIsPrivateKeyExportable: true },
        { Id: '0P1000000000002', DeveloperName: 'SSO_Signing', MasterLabel: 'SSO Signing', KeySize: 2048, ExpirationDate: '2035-06-01T00:00:00.000Z', OptionsIsCaSigned: true, OptionsIsPrivateKeyExportable: false },
      ],
      SamlSsoConfig: [{ Id: 's1', DeveloperName: 'Okta', MasterLabel: 'Okta', Issuer: 'http://www.okta.com/exk1', RequestSignatureMethod: 'RSA-SHA1', ValidationCert: RSA2048 }],
      ConnectedApplication: [{ Id: 'c1', Name: 'Data Loader CI', DeveloperName: 'Data_Loader_CI' }],
      RemoteProxy: [
        { Id: 'r1', SiteName: 'Payments', EndpointUrl: 'https://payments.example.com', IsActive: true, ProtocolMismatch: false },
        { Id: 'r2', SiteName: 'Legacy', EndpointUrl: 'http://legacy.example.com', IsActive: true, ProtocolMismatch: false },
      ],
      NamedCredential: [
        { Id: 'n1', DeveloperName: 'Health_API', MasterLabel: 'Health API', Endpoint: 'https://fhir.health.example.org', PrincipalType: 'NamedUser', CertificateId: '0P1000000000002', JwtSigningCertificateId: null },
      ],
      ApexClass: [],
    },
    records: { '0P1000000000001': { CertificateChain: RSA1024 }, '0P1000000000002': { CertificateChain: RSA2048 } },
    metadata: { 'ConnectedApp:Data_Loader_CI': { oauthConfig: { certificate: RSA2048, consumerKey: '3MVG9NOTFORREPORT' } } },
  });
}

const FIXED = { generatedAt: '2026-12-07T00:00:00.000Z', tool: { name: '@cclabsnz/sf-audit', version: '0.0.0-test' } };

async function demoScan(config = DEFAULT_PQ_CONFIG) {
  const { ctx, calls } = demoOrg();
  const { scan, audit } = await runPqScan(ctx, ctx.orgInfo, config);
  return { scan: { ...scan, ...FIXED } as PqScanResult, audit, calls };
}

const READS = new Set(['query', 'queryAll', 'getRecord', 'getRaw', 'get', 'read']);

describe('sf audit pq scan', () => {
  // RULE-128: the scan is read-only. Every client call is a query or a read, and nothing else is reached.
  it('makes only read calls against the org', async () => {
    const { calls } = await demoScan();
    expect(calls.length).toBeGreaterThan(5);
    expect(calls.filter((c) => !READS.has(c.method))).toEqual([]);
  });

  it('tags reused findings and drops the reused checks\' unrelated findings', async () => {
    const { scan } = await demoScan();
    const checkIds = new Set(scan.findings.map((f) => f.checkId));
    expect(checkIds.has('hardcoded-credentials')).toBe(false);
    expect(scan.findings.find((f) => f.id === 'remote-sites-inventory')).toBeUndefined();
    expect(scan.findings.filter((f) => f.pq).length).toBeGreaterThan(5);
  });

  // RULE-131
  it('never writes a consumer key or a certificate body into the result', async () => {
    const text = JSON.stringify((await demoScan()).scan);
    expect(text).not.toContain('3MVG9NOTFORREPORT');
    expect(text).not.toContain('BEGIN CERTIFICATE');
  });

  it('renders as SARIF with a rule and a message for every PQ result', async () => {
    const { audit } = await demoScan();
    const sarif = JSON.parse(new SarifRenderer().render(audit));
    const run = sarif.runs[0];
    const ruleIds = new Set(run.tool.driver.rules.map((r: { id: string }) => r.id));
    expect(run.results.length).toBeGreaterThan(5);
    for (const r of run.results) {
      expect(ruleIds.has(r.ruleId)).toBe(true);
      expect(r.message.text).toBeTruthy();
    }
    expect(run.results.some((r: { ruleId: string }) => r.ruleId === 'pq-certificates')).toBe(true);
  });

  it('round-trips through its JSON file', async () => {
    const { scan } = await demoScan();
    expect(parseScanResult(JSON.parse(JSON.stringify(scan)))).toEqual(scan);
    expect(() => parseScanResult({ kind: 'something-else' })).toThrow(/Not an sf audit pq scan/);
  });
});

describe('toPqFindings', () => {
  const f = (checkId: string, id: string, extra: Partial<Finding> = {}): Finding => ({
    id, checkId, category: 'c', riskLevel: 'HIGH', title: id, detail: '', remediation: '', ...extra,
  });

  it('keeps PQ findings, tags reused ones, keeps reused inconclusive ones and drops the rest', () => {
    const out = toPqFindings([
      f('pq-certificates', 'pq-certificate-inventory'),
      f('certificate-expiry', 'certificate-expiring-soon'),
      f('certificate-expiry', 'certificate-ok', { passed: true }),
      f('remote-sites', 'remote-sites-inaccessible', { inconclusive: true }),
      f('hardcoded-credentials', 'hardcoded-credentials-found'),
    ]);
    expect(out.map((x) => x.id)).toEqual(['pq-certificate-inventory', 'certificate-expiring-soon', 'remote-sites-inaccessible']);
    expect(out[1].pq).toMatchObject({ class: 'HYGIENE', ref: 'PQ-003' });
  });
});

describe('pqScore (RULE-134)', () => {
  const finding = (cls: 'CLASSICAL_WEAK' | 'QUANTUM_VULNERABLE' | 'HYGIENE', riskLevel: Finding['riskLevel'], labels: string[], extra: Partial<Finding> = {}): Finding => ({
    id: 'x', category: 'c', riskLevel, title: '', detail: '', remediation: '',
    affectedItems: labels.map((label) => ({ label })),
    pq: { class: cls, fixTier: 'PLAYBOOK', ref: 'PQ-000', references: [] },
    ...extra,
  });

  it('is 100 with nothing to fix', () => {
    expect(pqScore([], DEFAULT_PQ_CONFIG).score).toBe(100);
  });

  it('weights each item by class, risk and, for QUANTUM_VULNERABLE only, shelf-life', () => {
    const config = parsePqConfig({ shelfLife: { 'health api': 'long' } });
    const s = pqScore([
      finding('CLASSICAL_WEAK', 'HIGH', ['a']),                        // 1 × 7 = 7
      finding('QUANTUM_VULNERABLE', 'LOW', ['Health API', 'other']), // 0.5 × 1 × 2 + 0.5 × 1 × 1 = 1.5
      finding('HYGIENE', 'MEDIUM', []),                               // 0.25 × 4 = 1
    ], config);
    expect(s.byClass).toEqual({
      CLASSICAL_WEAK: { findings: 1, items: 1, points: 7 },
      QUANTUM_VULNERABLE: { findings: 1, items: 2, points: 1.5 },
      HYGIENE: { findings: 1, items: 0, points: 1 },
    });
    expect(s.score).toBe(Math.round(100 - 9.5));
  });

  it('caps the items one finding can score, and never goes below 0', () => {
    const many = Array.from({ length: 500 }, (_, i) => `c${i}`);
    expect(pqScore([finding('CLASSICAL_WEAK', 'LOW', many)], DEFAULT_PQ_CONFIG).byClass.CLASSICAL_WEAK.points).toBe(MAX_ITEMS_SCORED);
    expect(pqScore(Array.from({ length: 20 }, () => finding('CLASSICAL_WEAK', 'CRITICAL', ['a'])), DEFAULT_PQ_CONFIG).score).toBe(0);
  });

  it('ignores passed, inconclusive, waived and untagged findings', () => {
    const s = pqScore([
      finding('CLASSICAL_WEAK', 'HIGH', ['a'], { passed: true }),
      finding('CLASSICAL_WEAK', 'HIGH', ['a'], { inconclusive: true }),
      finding('CLASSICAL_WEAK', 'HIGH', ['a'], { waived: true }),
      { ...finding('CLASSICAL_WEAK', 'HIGH', ['a']), pq: undefined },
    ], DEFAULT_PQ_CONFIG);
    expect(s.score).toBe(100);
  });
});

describe('PQ config', () => {
  it('accepts the shipped sample config', () => {
    const sample = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'config', 'pq-config.sample.json'), 'utf-8'));
    expect(parsePqConfig(sample).shelfLife['health api']).toBe('long');
  });

  it('rejects unknown keys and bad values', () => {
    expect(() => parsePqConfig({ shelfLife: { x: 'forever' } })).toThrow();
    expect(() => parsePqConfig({ nope: 1 })).toThrow();
  });

  it('matches shelf-life by exact name first, then by a name inside the item text', () => {
    const c = parsePqConfig({ shelfLife: { 'Health API': 'long', 'example.com': 'short' }, defaultShelfLife: 'medium' });
    expect(shelfLifeOf(c, 'health api')).toBe('long');
    expect(shelfLifeOf(c, 'payments.example.com')).toBe('short');
    expect(shelfLifeOf(c, 'Something', 'endpoint https://fhir.health api')).toBe('long');
    expect(shelfLifeOf(c, 'Unknown')).toBe('medium');
  });
});

describe('moscaPriority', () => {
  it.each([[20, 3, 10, 'Now'], [7, 3, 10, 'Now'], [5, 3, 10, 'Next'], [4, 3, 10, 'Next'], [1, 3, 10, 'Later']] as const)(
    'x=%d y=%d z=%d → %s', (x, y, z, p) => expect(moscaPriority(x, y, z)).toBe(p));
});

/**
 * Golden files for the scan report and the playbook. When one fails, read the diff: a wording or
 * structure change is intended only if you meant it. Regenerate with UPDATE_GOLDEN=1, then review
 * the new file before committing it.
 */
describe('report and playbook Markdown', () => {
  const dir = path.join(process.cwd(), 'test', 'fixtures', 'pq', 'golden');
  const golden = (name: string, actual: string) => {
    const file = path.join(dir, name);
    if (process.env.UPDATE_GOLDEN === '1') {
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(file, actual);
    }
    expect(actual).toBe(fs.readFileSync(file, 'utf-8'));
  };

  it('scan report', async () => {
    const config = parsePqConfig({ shelfLife: { 'fhir.health.example.org': 'long', 'Health API': 'long' } });
    golden('scan.md', renderScanMarkdown((await demoScan(config)).scan));
  });

  it('playbook', async () => {
    const config = parsePqConfig({ shelfLife: { 'fhir.health.example.org': 'long', 'Health API': 'long' } });
    golden('PQ-MIGRATION-PLAYBOOK.md', renderPlaybook((await demoScan(config)).scan, { scanFile: 'sf-audit-pq-00Dxx0000000001-1.json', scanSha256: '0'.repeat(64) }));
  });

  // RULE-130, applied to everything the tool writes.
  it('never calls anything quantum-proof or quantum-safe', async () => {
    const { scan } = await demoScan();
    const text = `${renderScanMarkdown(scan)}\n${renderPlaybook(scan, { scanFile: 'f', scanSha256: 'h' })}`;
    expect(text).not.toMatch(/quantum[- ](proof|safe|resistant)|PQ-safe/i);
  });
});

describe('RULE-133 PQ checks run only under sf audit pq', () => {
  it('registers no PQ check with sf audit security', () => {
    const security = new Set(CHECKS.map((c) => c.id));
    expect(PQ_CHECKS.filter((c) => security.has(c.id))).toEqual([]);
    expect(CHECKS.some((c) => c.id.startsWith('pq-'))).toBe(false);
  });
});

describe('expiry-watch export', () => {
  it('lists every certificate with an expiry, in OrgPulse\'s item shape and keys, soonest first', async () => {
    const watch = buildExpiryWatch((await demoScan()).scan);
    expect(watch).toMatchObject({ kind: 'sf-audit-expiry-watch', schemaVersion: 1, watch: { watch: 'expiry', thresholds: [30, 14, 7, 1] } });
    expect(watch.items.map((i) => i.key)).toEqual([
      'certificate:0P1000000000001', 'certificate:0P1000000000002', 'credential-cert:n1:cert', 'connected-app-cert:c1', 'saml-idp-cert:s1',
    ]);
    expect(watch.items[2]).toMatchObject({ label: 'Named credential "Health_API" uses certificate "SSO_Signing"', basis: 'field', expiresAt: '2035-06-01T00:00:00.000Z' });
    expect(watch.items.find((i) => i.kind === 'connected-app-cert')).toMatchObject({ basis: 'parsed', expiresAt: expect.stringMatching(/^\d{4}-/) });
  });

  // RULE-131: the export carries names and dates only.
  it('carries no consumer key or certificate body', async () => {
    const text = JSON.stringify(buildExpiryWatch((await demoScan()).scan));
    expect(text).not.toContain('3MVG9NOTFORREPORT');
    expect(text).not.toContain('BEGIN CERTIFICATE');
  });

  it('matches its published JSON Schema', async () => {
    const schema = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'schemas', 'expiry-watch.schema.json'), 'utf-8'));
    const watch = buildExpiryWatch((await demoScan()).scan, [7, 30, 7]);
    expect(watch.watch.thresholds).toEqual([30, 7]);
    // Every property the export writes is declared, and every required one is present.
    expect(Object.keys(watch).sort()).toEqual(Object.keys(schema.properties).sort());
    const itemSchema = schema.properties.items.items;
    for (const item of watch.items) {
      for (const k of Object.keys(item)) expect(Object.keys(itemSchema.properties)).toContain(k);
      for (const k of itemSchema.required) expect(item).toHaveProperty(k);
      expect(itemSchema.properties.kind.enum).toContain(item.kind);
    }
  });
});

describe('cell', () => {
  // A backslash before a pipe would otherwise un-escape it and split the table row.
  it('escapes backslashes, pipes and line breaks', () => {
    expect(cell('a\\|b\nc')).toBe('a\\\\\\|b c');
  });
});
