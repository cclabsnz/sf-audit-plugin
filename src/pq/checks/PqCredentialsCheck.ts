import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS } from '../types.js';

interface CredentialRow {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  Endpoint: string | null;
  CertificateId: string | null;
  JwtSigningCertificateId: string | null;
}

interface ExternalCredentialRow {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  AuthenticationProtocol: string | null;
}

interface CertRow {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  KeySize: number | null;
  ExpirationDate: string | null;
}

const DAY = 86_400_000;
const id15 = (id: string | null) => (id ?? '').slice(0, 15);

/**
 * PQ-007: named credentials that present a client certificate (mutual TLS) or sign JWTs with an
 * org certificate, and external credentials that use JWT. Cleartext http endpoints are reported by
 * the named-credentials check, which `sf audit pq scan` also runs and tags.
 */
export class PqCredentialsCheck implements SecurityCheck {
  readonly id = 'pq-credentials';
  readonly name = 'Post-quantum: named and external credentials';
  readonly category = 'Cryptography';
  readonly description = 'Lists credentials that authenticate with an org certificate (mutual TLS or JWT signing), with each key\'s size and expiry';

  async run(ctx: AuditContext): Promise<CheckResult> {
    const ncUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/NamedCredential/home`;
    let named: CredentialRow[];
    let certs: CertRow[];
    try {
      named = await ctx.tooling.query<CredentialRow>(
        'SELECT Id, DeveloperName, MasterLabel, Endpoint, CertificateId, JwtSigningCertificateId FROM NamedCredential',
      );
      certs = await ctx.tooling.query<CertRow>('SELECT Id, DeveloperName, MasterLabel, KeySize, ExpirationDate FROM Certificate');
    } catch (err) {
      return {
        findings: [{
          id: 'pq-credentials-inaccessible',
          category: this.category,
          riskLevel: 'INFO',
          inconclusive: true,
          title: 'Named credentials could not be read for the post-quantum inventory',
          detail: `The Tooling API returned an error: ${err instanceof Error ? err.message : String(err)}. Credential certificates are unassessed, not clean.`,
          remediation: 'Review named credentials in Setup → Named Credentials.',
          affectedItems: [{ label: 'Named Credentials', url: ncUrl }],
        }],
      };
    }
    let external: ExternalCredentialRow[] = [];
    let externalError: string | undefined;
    try {
      external = await ctx.tooling.query<ExternalCredentialRow>(
        'SELECT Id, DeveloperName, MasterLabel, AuthenticationProtocol FROM ExternalCredential',
      );
    } catch (err) {
      externalError = err instanceof Error ? err.message : String(err);
    }

    const certById = new Map(certs.map((c) => [id15(c.Id), c]));
    const now = Date.now();
    const inventory: AffectedItem[] = [];
    const weak: AffectedItem[] = [];
    const expiring: AffectedItem[] = [];
    for (const nc of named) {
      const uses: Array<[string, string | null, 'cert' | 'jwt']> = [
        ['client certificate (mutual TLS)', nc.CertificateId, 'cert'],
        ['JWT signing certificate', nc.JwtSigningCertificateId, 'jwt'],
      ];
      for (const [role, certId, suffix] of uses) {
        if (!certId) continue;
        const cert = certById.get(id15(certId));
        const days = cert?.ExpirationDate ? Math.ceil((Date.parse(cert.ExpirationDate) - now) / DAY) : undefined;
        const certName = cert?.DeveloperName ?? 'unknown';
        const item: AffectedItem = {
          expiry: {
            kind: 'credential-cert',
            key: `credential-cert:${nc.Id}:${suffix}`,
            label: `Named credential "${nc.DeveloperName}" uses ${suffix === 'jwt' ? 'JWT signing certificate' : 'certificate'} "${certName}"`,
            expiresAt: cert?.ExpirationDate ?? null,
            basis: 'field',
            source: `Tooling: NamedCredential.${suffix === 'jwt' ? 'JwtSigningCertificateId' : 'CertificateId'}, Tooling: Certificate.ExpirationDate`,
          },
          label: nc.MasterLabel || nc.DeveloperName,
          url: ncUrl,
          note: [
            role,
            cert ? `certificate ${cert.MasterLabel || cert.DeveloperName}, key size ${cert.KeySize ?? 'unknown'}` : 'certificate not found',
            ...(cert?.ExpirationDate ? [`expires ${cert.ExpirationDate.slice(0, 10)}`] : []),
            ...(nc.Endpoint ? [`endpoint ${nc.Endpoint}`] : []),
          ].join('; '),
        };
        inventory.push(item);
        if (cert?.KeySize != null && cert.KeySize >= 1024 && cert.KeySize < 2048) weak.push(item);
        if (days !== undefined && days <= 90) expiring.push(item);
      }
    }
    for (const ec of external) {
      if (ec.AuthenticationProtocol !== 'Jwt' && ec.AuthenticationProtocol !== 'JwtExchange') continue;
      inventory.push({
        label: ec.MasterLabel || ec.DeveloperName,
        url: `${ctx.orgInfo.instanceUrl}/lightning/setup/NamedCredential/home`,
        note: `external credential, ${ec.AuthenticationProtocol} authentication`,
      });
    }

    const findings: Finding[] = [];
    if (weak.length > 0) {
      findings.push({
        id: 'pq-credential-weak-key',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${weak.length} credential(s) authenticate with an RSA key shorter than 2048 bits`,
        detail: 'These integrations prove the org\'s identity with a key that is weak today.',
        remediation: 'Create a 4096-bit replacement certificate, give the external system its public certificate, switch the credential, then retire the old certificate.',
        affectedItems: weak,
        pq: { class: 'CLASSICAL_WEAK', fixTier: 'ASSISTED', ref: 'PQ-007', references: [REFS.sp800131a] },
      });
    }
    if (expiring.length > 0) {
      findings.push({
        id: 'pq-credential-cert-expiring',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${expiring.length} credential certificate(s) expire within 90 days or have expired`,
        detail: 'The integration fails when the certificate it presents or signs with expires.',
        remediation: 'Renew the certificate, share the new public certificate with the external system, and switch the credential before the old one expires.',
        affectedItems: expiring,
        pq: { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-007', references: [] },
      });
    }
    if (inventory.length > 0) {
      findings.push({
        id: 'pq-credential-inventory',
        category: this.category,
        riskLevel: 'LOW',
        title: `${inventory.length} credential(s) authenticate with an org certificate`,
        detail: 'Mutual TLS and JWT signing use RSA or EC keys, which are quantum-vulnerable. Changing them needs the external system to accept the new key.',
        remediation: 'Record who runs the other end of each integration and include it in the playbook\'s vendor checklist.',
        affectedItems: inventory,
        pq: { class: 'QUANTUM_VULNERABLE', fixTier: 'ASSISTED', ref: 'PQ-007', references: [REFS.nistIr8547, REFS.nzism24] },
      });
    }
    if (externalError) {
      findings.push({
        id: 'pq-external-credentials-unread',
        category: this.category,
        riskLevel: 'INFO',
        inconclusive: true,
        title: 'External credentials could not be read',
        detail: `ExternalCredential returned an error: ${externalError}. JWT external credentials are unassessed, not clean.`,
        remediation: 'Review external credentials in Setup → Named Credentials → External Credentials.',
      });
    }
    if (findings.length === 0) {
      findings.push({
        id: 'pq-credentials-none',
        category: this.category,
        riskLevel: 'INFO',
        title: 'No credential authenticates with an org certificate',
        detail: 'No named credential presents a client certificate or signs JWTs with an org certificate, and no external credential uses JWT.',
        remediation: 'None.',
      });
    }
    return { findings };
  }
}
