import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS } from '../types.js';
import { readCertKey, describeKey, type CertKey } from '../x509.js';

interface CertRow {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  KeySize: number | null;
  ExpirationDate: string | null;
  OptionsIsCaSigned: boolean | null;
  OptionsIsPrivateKeyExportable: boolean | null;
}

/** Certificate bodies read one record at a time; past this many the algorithm is reported unread. */
const MAX_CHAIN_READS = 50;

/**
 * The key algorithm and size of a certificate. The Certificate object has KeySize but no algorithm
 * field, so the algorithm comes from parsing the certificate itself (CertificateChain), read one
 * record at a time. A base64 field can come back inline or as a blob path; both are handled.
 */
export async function certificateKey(ctx: AuditContext, id: string): Promise<CertKey | null> {
  try {
    const record = await ctx.tooling.getRecord<{ CertificateChain?: string | null }>('Certificate', id);
    const value = record?.CertificateChain;
    if (!value) return null;
    // A blob comes back as a path; getRaw adds /services/data/vNN itself, so that part is dropped.
    const body = value.startsWith('/services/') ? await ctx.rest.getRaw(value.replace(/^\/services\/data\/v[\d.]+/, '')) : value;
    return readCertKey(body);
  } catch {
    return null;
  }
}

/** PQ-001 certificate inventory and PQ-002 weak key size. */
export class PqCertificateCheck implements SecurityCheck {
  readonly id = 'pq-certificates';
  readonly name = 'Post-quantum: certificates';
  readonly category = 'Cryptography';
  readonly description = 'Inventories certificates by key algorithm and size: RSA under 2048 bits is weak today, and every RSA or EC key is quantum-vulnerable';

  async run(ctx: AuditContext): Promise<CheckResult> {
    const setupUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/CertificatesAndKeys/home`;
    let rows: CertRow[];
    try {
      rows = await ctx.tooling.query<CertRow>(
        'SELECT Id, DeveloperName, MasterLabel, KeySize, ExpirationDate, OptionsIsCaSigned, OptionsIsPrivateKeyExportable FROM Certificate',
      );
    } catch (err) {
      return {
        findings: [{
          id: 'pq-certificates-inaccessible',
          category: this.category,
          riskLevel: 'INFO',
          inconclusive: true,
          title: 'Certificates could not be read for the post-quantum inventory',
          detail: `The Tooling API Certificate object returned an error: ${err instanceof Error ? err.message : String(err)}. Certificate algorithms and key sizes are unassessed, not clean.`,
          remediation: 'Review certificates in Setup → Certificate and Key Management, or re-run as a user with View Setup and Configuration.',
          affectedItems: [{ label: 'Certificate and Key Management', url: setupUrl }],
        }],
      };
    }

    if (rows.length === 0) {
      return {
        findings: [{
          id: 'pq-certificates-none',
          category: this.category,
          riskLevel: 'INFO',
          title: 'No certificates in this org',
          detail: 'The org has no certificates of its own, so there are no certificate keys to migrate. Platform TLS certificates are Salesforce\'s and are not listed here.',
          remediation: 'None.',
        }],
      };
    }

    const weak: AffectedItem[] = [];
    const inventory: AffectedItem[] = [];
    let unread = 0;

    for (const [i, row] of rows.entries()) {
      const key = i < MAX_CHAIN_READS ? await certificateKey(ctx, row.Id) : null;
      if (!key) unread++;
      // Unread algorithm: a KeySize of 1024-2048 can only be RSA (curve sizes are 256, 384 and 521).
      const rsaBits = key ? (key.algorithm === 'RSA' ? key.bits : undefined)
        : row.KeySize !== null && row.KeySize >= 1024 ? row.KeySize : undefined;
      const label = row.MasterLabel || row.DeveloperName;
      const keyText = key ? describeKey(key) : `key size ${row.KeySize ?? 'unknown'}, algorithm not read`;
      const notes = [
        keyText,
        row.ExpirationDate ? `expires ${row.ExpirationDate.slice(0, 10)}` : 'no expiry date',
        row.OptionsIsCaSigned ? 'CA-signed' : 'self-signed',
        ...(row.OptionsIsPrivateKeyExportable ? ['private key exportable'] : []),
      ];
      const item: AffectedItem = {
        label, url: setupUrl, note: notes.join('; '),
        expiry: {
          kind: 'certificate', key: `certificate:${row.Id}`, label: `Certificate "${row.DeveloperName}"`,
          expiresAt: row.ExpirationDate, basis: 'field', source: 'Tooling: Certificate.ExpirationDate',
        },
      };
      inventory.push(item);
      if (rsaBits !== undefined && rsaBits < 2048) weak.push(item);
    }

    const findings: Finding[] = [];
    if (weak.length > 0) {
      findings.push({
        id: 'pq-certificate-weak-key',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${weak.length} certificate(s) use an RSA key shorter than 2048 bits`,
        detail: 'RSA keys under 2048 bits have been below NIST\'s minimum for generating signatures since the end of 2013, and are weak today, before any quantum computer. Salesforce generates 2048- or 4096-bit keys, so these were most likely imported in a keystore.',
        remediation: 'Create a replacement certificate, move every dependent (SSO, connected apps, named credentials) to it, then retire the old one. This fixes a classical weakness only: NIST IR 8547 deprecates RSA of every size after 2030 and disallows it after 2035.',
        affectedItems: weak,
        pq: { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-002', references: [REFS.sp800131a] },
      });
    }
    findings.push({
      id: 'pq-certificate-inventory',
      category: this.category,
      riskLevel: 'LOW',
      title: `${rows.length} certificate(s) use public-key algorithms a quantum computer could break`,
      detail:
        'RSA and elliptic-curve keys of any size fall to Shor\'s algorithm on a cryptographically relevant quantum computer. NIST IR 8547 deprecates them after 2030 and disallows them after 2035, and a longer RSA key does not change that timeline. Salesforce\'s public documentation, as of December 2026, offers no post-quantum certificate keys (ML-DSA, FIPS 204), so these are planned, not fixed: know which integrations each one protects.' +
        (unread > 0 ? ` The algorithm of ${unread} certificate(s) could not be read from the certificate itself (Salesforce exposes key size, not algorithm), so only their key size is shown.` : ''),
      remediation: 'Record which SSO, connected app and named credential each certificate serves, and include them in the migration playbook (sf audit pq playbook).',
      affectedItems: inventory,
      pq: { class: 'QUANTUM_VULNERABLE', fixTier: 'PLAYBOOK', ref: 'PQ-001', references: [REFS.nistIr8547, REFS.fips204, REFS.nzism24] },
    });
    return { findings };
  }
}
