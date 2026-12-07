// Unit tests for the PQ checks; rule ids from spec/post-quantum-readiness.md are noted where a test proves one.
import { describe, it, expect } from '@jest/globals';
import { PqCertificateCheck } from '../../../src/pq/checks/PqCertificateCheck.js';
import { PqSamlCheck } from '../../../src/pq/checks/PqSamlCheck.js';
import { PqJwtAppsCheck } from '../../../src/pq/checks/PqJwtAppsCheck.js';
import { PqCredentialsCheck } from '../../../src/pq/checks/PqCredentialsCheck.js';
import { PqApexCryptoCheck } from '../../../src/pq/checks/PqApexCryptoCheck.js';
import { PqIntegrationInventoryCheck } from '../../../src/pq/checks/PqIntegrationInventoryCheck.js';
import type { Finding } from '../../../src/findings/Finding.js';
import { RSA1024, RSA2048, EC256 } from '../../fixtures/pq/certs.js';
import { mockCtx, inDays } from './support.js';

const ids = (fs: Finding[]) => fs.map((f) => f.id).sort();
const byId = (fs: Finding[], id: string) => fs.find((f) => f.id === id);
const denied = () => Object.assign(new Error('INSUFFICIENT_ACCESS: no'), { errorCode: 'INSUFFICIENT_ACCESS' });

const cert = (id: string, label: string, keySize: number, days = 400) => ({
  Id: id, DeveloperName: label, MasterLabel: label, KeySize: keySize, ExpirationDate: inDays(days),
  OptionsIsCaSigned: false, OptionsIsPrivateKeyExportable: true,
});

describe('PqCertificateCheck (PQ-001, PQ-002)', () => {
  const check = new PqCertificateCheck();

  it('reads the algorithm from the certificate, inline or by blob path', async () => {
    const { ctx, calls } = mockCtx({
      rows: { Certificate: [cert('0P1', 'Weak', 1024), cert('0P2', 'Std', 2048), cert('0P3', 'Curve', 256)] },
      records: {
        '0P1': { CertificateChain: RSA1024 },
        '0P2': { CertificateChain: '/services/data/v66.0/tooling/sobjects/Certificate/0P2/CertificateChain' },
        '0P3': { CertificateChain: Buffer.from(EC256).toString('base64') },
      },
      // getRaw adds /services/data/vNN itself, so it must be given the rest of the path.
      raw: { '/tooling/sobjects/Certificate/0P2/CertificateChain': RSA2048 },
    });
    const { findings } = await check.run(ctx);
    expect(ids(findings)).toEqual(['pq-certificate-inventory', 'pq-certificate-weak-key']);
    expect(byId(findings, 'pq-certificate-weak-key')).toMatchObject({ riskLevel: 'HIGH', pq: { class: 'CLASSICAL_WEAK', ref: 'PQ-002' } });
    expect(byId(findings, 'pq-certificate-weak-key')!.affectedItems!.map((i) => i.label)).toEqual(['Weak']);
    const inventory = byId(findings, 'pq-certificate-inventory')!;
    expect(inventory.pq).toMatchObject({ class: 'QUANTUM_VULNERABLE', fixTier: 'PLAYBOOK', ref: 'PQ-001' });
    expect(inventory.affectedItems!.map((i) => i.note)).toEqual([
      expect.stringContaining('RSA-1024'), expect.stringContaining('RSA-2048'), expect.stringContaining('EC prime256v1'),
    ]);
    expect(calls.filter((c) => c.method === 'getRaw')).toHaveLength(1);
  });

  // An EC key's KeySize (256) must not be read as a weak RSA key when the algorithm is unknown.
  it('falls back to key size when the certificate cannot be read, without calling a curve weak RSA', async () => {
    const { ctx } = mockCtx({ rows: { Certificate: [cert('0P1', 'Old', 1024), cert('0P3', 'Curve', 256)] } });
    const { findings } = await check.run(ctx);
    expect(byId(findings, 'pq-certificate-weak-key')!.affectedItems!.map((i) => i.label)).toEqual(['Old']);
    expect(byId(findings, 'pq-certificate-inventory')!.detail).toContain('could not be read');
  });

  it('is inconclusive, not clean, when certificates cannot be read', async () => {
    const { ctx } = mockCtx({ rows: { Certificate: denied() } });
    const { findings } = await check.run(ctx);
    expect(findings).toEqual([expect.objectContaining({ id: 'pq-certificates-inaccessible', inconclusive: true })]);
  });

  it('reports no certificates as information', async () => {
    const { findings } = await check.run(mockCtx().ctx);
    expect(findings).toEqual([expect.objectContaining({ id: 'pq-certificates-none', riskLevel: 'INFO' })]);
  });
});

describe('PqSamlCheck (PQ-004, PQ-005)', () => {
  const check = new PqSamlCheck();
  const saml = (name: string, method: string, validationCert: string | null = null) => ({
    Id: name, DeveloperName: name, MasterLabel: name, Issuer: `https://${name}.idp.example`, RequestSignatureMethod: method,
    OptionsUseSameDigestAlgoForSigning: true, OptionsUseConfigRequestMethod: true, ValidationCert: validationCert,
  });

  it('flags RSA-SHA1 request signing as weak today and lists every configuration as quantum-vulnerable', async () => {
    const { ctx } = mockCtx({ rows: { SamlSsoConfig: [saml('Okta', 'RSA-SHA1', RSA2048), saml('Entra', 'RSA-SHA256')] } });
    const { findings } = await check.run(ctx);
    expect(byId(findings, 'pq-saml-sha1')).toMatchObject({ riskLevel: 'MEDIUM', pq: { class: 'CLASSICAL_WEAK', fixTier: 'AUTO' } });
    expect(byId(findings, 'pq-saml-sha1')!.affectedItems!.map((i) => i.label)).toEqual(['Okta']);
    const deps = byId(findings, 'pq-sso-dependencies')!;
    expect(deps.pq!.class).toBe('QUANTUM_VULNERABLE');
    expect(deps.affectedItems![0].note).toContain('IdP certificate RSA-2048');
    expect(deps.affectedItems![1].note).toContain('IdP certificate not read');
  });

  // A legacy configuration can select RSA-SHA256 and still digest with SHA-1, or sign single logout with RSA-SHA1.
  it('flags SHA-1 kept by the legacy digest or single-logout options', async () => {
    const { ctx } = mockCtx({ rows: { SamlSsoConfig: [
      { ...saml('Legacy', 'RSA-SHA256'), OptionsUseSameDigestAlgoForSigning: false, OptionsUseConfigRequestMethod: true },
      { ...saml('Logout', 'RSA-SHA256'), OptionsUseSameDigestAlgoForSigning: true, OptionsUseConfigRequestMethod: false },
    ] } });
    const items = byId((await check.run(ctx)).findings, 'pq-saml-sha1')!.affectedItems!;
    expect(items.map((i) => i.note)).toEqual([expect.stringContaining('SHA-1 digest kept'), expect.stringContaining('single logout')]);
  });

  it('raises nothing weak when every configuration signs with SHA-256', async () => {
    const { ctx } = mockCtx({ rows: { SamlSsoConfig: [saml('Entra', 'RSA-SHA256')] } });
    expect(ids((await check.run(ctx)).findings)).toEqual(['pq-sso-dependencies']);
  });

  it('degrades to inconclusive on an access error', async () => {
    const { ctx } = mockCtx({ rows: { SamlSsoConfig: denied() } });
    expect((await check.run(ctx)).findings[0]).toMatchObject({ id: 'pq-saml-inaccessible', inconclusive: true });
  });
});

describe('PqJwtAppsCheck (PQ-006)', () => {
  const check = new PqJwtAppsCheck();
  const apps = [
    { Id: '1', Name: 'CI Deploy', DeveloperName: 'CI_Deploy' },
    { Id: '2', Name: 'Web Login', DeveloperName: 'Web_Login' },
    { Id: '3', Name: 'Legacy ETL', DeveloperName: 'Legacy_ETL' },
  ];

  // RULE-131
  it('lists apps with an uploaded certificate and never copies the consumer key or secret', async () => {
    const { ctx } = mockCtx({
      rows: { ConnectedApplication: apps },
      metadata: {
        'ConnectedApp:CI_Deploy': { oauthConfig: { certificate: RSA2048, consumerKey: '3MVG9SECRETKEY', consumerSecret: 'SHHH' } },
        'ConnectedApp:Web_Login': { oauthConfig: { consumerKey: '3MVG9OTHER' } },
        'ConnectedApp:Legacy_ETL': { oauthConfig: { certificate: RSA1024 } },
      },
    });
    const { findings } = await check.run(ctx);
    expect(ids(findings)).toEqual(['pq-jwt-app-inventory', 'pq-jwt-app-weak-key']);
    expect(byId(findings, 'pq-jwt-app-inventory')!.affectedItems!.map((i) => i.label)).toEqual(['CI Deploy', 'Legacy ETL']);
    const text = JSON.stringify(findings);
    for (const secret of ['3MVG9SECRETKEY', 'SHHH', '3MVG9OTHER', 'BEGIN CERTIFICATE']) expect(text).not.toContain(secret);
  });

  it('is inconclusive without the Metadata API', async () => {
    const { ctx } = mockCtx({ rows: { ConnectedApplication: apps } });
    expect((await check.run(ctx)).findings).toEqual([expect.objectContaining({ id: 'pq-jwt-apps-unread', inconclusive: true })]);
  });

  it('marks unread app definitions as unassessed', async () => {
    const { ctx } = mockCtx({ rows: { ConnectedApplication: apps }, metadata: {} });
    const { findings } = await check.run(ctx);
    expect(byId(findings, 'pq-jwt-apps-unread')!.affectedItems).toHaveLength(3);
  });
});

describe('PqCredentialsCheck (PQ-007)', () => {
  const check = new PqCredentialsCheck();

  it('lists credentials that use an org certificate and flags weak and expiring ones', async () => {
    const { ctx } = mockCtx({
      rows: {
        NamedCredential: [
          { Id: 'nc1', DeveloperName: 'Bank', MasterLabel: 'Bank', Endpoint: 'https://api.bank.example', CertificateId: '0P1000000000001AAA', JwtSigningCertificateId: null },
          { Id: 'nc2', DeveloperName: 'Plain', MasterLabel: 'Plain', Endpoint: 'https://plain.example', CertificateId: null, JwtSigningCertificateId: null },
          { Id: 'nc3', DeveloperName: 'Gov', MasterLabel: 'Gov', Endpoint: 'https://gov.example', CertificateId: null, JwtSigningCertificateId: '0P2000000000002' },
        ],
        Certificate: [cert('0P1000000000001', 'Old', 1024), cert('0P2000000000002AAA', 'Soon', 4096, 20)],
        ExternalCredential: [
          { Id: 'ec1', DeveloperName: 'Jwt', MasterLabel: 'Jwt EC', AuthenticationProtocol: 'Jwt' },
          { Id: 'ec2', DeveloperName: 'OAuth', MasterLabel: 'OAuth EC', AuthenticationProtocol: 'Oauth' },
        ],
      },
    });
    const { findings } = await check.run(ctx);
    expect(ids(findings)).toEqual(['pq-credential-cert-expiring', 'pq-credential-inventory', 'pq-credential-weak-key']);
    expect(byId(findings, 'pq-credential-inventory')!.affectedItems!.map((i) => i.label)).toEqual(['Bank', 'Gov', 'Jwt EC']);
    expect(byId(findings, 'pq-credential-weak-key')!.affectedItems!.map((i) => i.label)).toEqual(['Bank']);
    expect(byId(findings, 'pq-credential-cert-expiring')).toMatchObject({ pq: { class: 'HYGIENE' } });
  });

  it('keeps named credential results when external credentials are not readable', async () => {
    const { ctx } = mockCtx({ rows: { NamedCredential: [], Certificate: [], ExternalCredential: denied() } });
    expect(ids((await check.run(ctx)).findings)).toEqual(['pq-external-credentials-unread']);
  });
});

describe('PqApexCryptoCheck (PQ-009 … PQ-012)', () => {
  const check = new PqApexCryptoCheck();
  const body = [
    'public class Hashing {',
    "  static final String ALG = 'AES128';",
    "  Blob a = Crypto.generateDigest('MD5', b);",
    '  // Crypto.generateDigest(\'SHA1\', b) is commented out',
    '  Blob c = Crypto.encryptWithManagedIV(ALG, key, d);',
    "  Blob s = Crypto.sign('RSA-SHA256', d, pk);",
    "  Blob t = Crypto.sign('RSA', d, pk);",
    '  Blob u = Crypto.generateDigest(algo, d);',
    "  Blob k = Crypto.generateMac('hmacSHA256', d, Blob.valueOf('supersecretvalue'));",
    '}',
  ].join('\n');

  it('reports each class of call with class name and line', async () => {
    const { ctx } = mockCtx({ cache: { apexBodies: [{ name: 'Hashing', body }] } });
    const { findings } = await check.run(ctx);
    expect(ids(findings)).toEqual([
      'pq-apex-dynamic-algorithm', 'pq-apex-hardcoded-key', 'pq-apex-short-aes', 'pq-apex-signature-inventory', 'pq-apex-weak-digest', 'pq-apex-weak-signature',
    ]);
    expect(byId(findings, 'pq-apex-weak-digest')!.affectedItems).toEqual([expect.objectContaining({ label: 'Hashing.cls:3' })]);
    expect(byId(findings, 'pq-apex-short-aes')!.affectedItems![0].label).toBe('Hashing.cls:5');
    expect(byId(findings, 'pq-apex-weak-signature')!.affectedItems![0].label).toBe('Hashing.cls:7');
    expect(byId(findings, 'pq-apex-signature-inventory')).toMatchObject({ pq: { class: 'QUANTUM_VULNERABLE' } });
    expect(byId(findings, 'pq-apex-short-aes')).toMatchObject({ riskLevel: 'LOW', pq: { class: 'HYGIENE' } });
    expect(byId(findings, 'pq-apex-dynamic-algorithm')).toMatchObject({ riskLevel: 'INFO', affectedItems: [expect.objectContaining({ label: 'Hashing.cls:8' })] });
    expect(byId(findings, 'pq-apex-hardcoded-key')).toMatchObject({ riskLevel: 'CRITICAL', affectedItems: [expect.objectContaining({ label: 'Hashing.cls:9' })] });
  });

  it('never repeats a hardcoded key in the report', async () => {
    const { ctx } = mockCtx({ cache: { apexBodies: [{ name: 'Hashing', body }] } });
    expect(JSON.stringify((await check.run(ctx)).findings)).not.toContain('supersecretvalue');
  });

  // RULE-132: every fix for these is ASSISTED or PLAYBOOK; an Apex crypto change is never offered as automatic.
  it('never marks an Apex crypto finding as automatically fixable', async () => {
    const { ctx } = mockCtx({ cache: { apexBodies: [{ name: 'Hashing', body }] } });
    for (const f of (await check.run(ctx)).findings) expect(f.pq?.fixTier).not.toBe('AUTO');
  });

  it('passes classes with only strong algorithms', async () => {
    const { ctx } = mockCtx({ cache: { apexBodies: [{ name: 'Ok', body: "Crypto.generateDigest('SHA-512', b);" }] } });
    expect((await check.run(ctx)).findings).toEqual([expect.objectContaining({ id: 'pq-apex-crypto-ok', passed: true })]);
  });

  it('says so when there is no Apex of the org\'s own', async () => {
    expect((await check.run(mockCtx({ cache: { apexBodies: [] } }).ctx)).findings[0].id).toBe('pq-apex-none');
  });

  it('is inconclusive, not clean, when Apex source was never read', async () => {
    expect((await check.run(mockCtx().ctx)).findings).toEqual([expect.objectContaining({ id: 'pq-apex-unread', inconclusive: true })]);
  });
});

describe('PqIntegrationInventoryCheck (PQ-014, PQ-008 http remote sites)', () => {
  const check = new PqIntegrationInventoryCheck();

  it('lists endpoints from every source and flags http remote sites', async () => {
    const { ctx } = mockCtx({
      cache: {
        namedCredentialEndpoints: ['https://api.bank.example/v1'],
        remoteSiteUrls: ['http://legacy.example', 'https://api.bank.example'],
        cspTrustedSites: [
          { developerName: 'Cdn', endpointUrl: 'https://cdn.example', isActive: true },
          { developerName: 'Off', endpointUrl: 'https://off.example', isActive: false },
        ],
      },
      rows: { AuthProvider: [{ Id: 'a', DeveloperName: 'Google', FriendlyName: 'Google', ProviderType: 'Google', TokenUrl: null }] },
    });
    const { findings } = await check.run(ctx);
    const inventory = byId(findings, 'pq-integration-inventory')!;
    expect(inventory.affectedItems!.map((i) => i.label)).toEqual(['api.bank.example', 'legacy.example', 'api.bank.example', 'cdn.example', 'Google']);
    expect(inventory.title).toContain('4 external endpoint(s)');
    expect(byId(findings, 'pq-remote-site-cleartext')).toMatchObject({ riskLevel: 'HIGH', affectedItems: [expect.objectContaining({ label: 'http://legacy.example' })] });
  });

  it('notes missing auth providers instead of failing', async () => {
    const { ctx } = mockCtx({ rows: { AuthProvider: denied() } });
    expect(ids((await check.run(ctx)).findings)).toEqual(['pq-auth-providers-unread', 'pq-integration-inventory']);
  });
});
