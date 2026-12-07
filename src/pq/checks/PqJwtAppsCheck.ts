import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS } from '../types.js';
import { readCertKey, describeKey } from '../x509.js';

interface AppRow {
  Id: string;
  Name: string;
  DeveloperName: string;
}

/** Only the certificate is read from the definition; consumer keys and secrets are never copied. */
interface ConnectedAppMetadata {
  oauthConfig?: { certificate?: string };
}

const MAX_METADATA_READS = 100;
const DAY = 86_400_000;

/** PQ-006: connected apps that authenticate with an uploaded certificate (JWT bearer flow). */
export class PqJwtAppsCheck implements SecurityCheck {
  readonly id = 'pq-jwt-apps';
  readonly name = 'Post-quantum: JWT bearer apps';
  readonly category = 'Cryptography';
  readonly description = 'Lists connected apps that trust an uploaded certificate for the JWT bearer flow, with each key\'s algorithm, size and expiry';

  async run(ctx: AuditContext): Promise<CheckResult> {
    const setupUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/ConnectedApplication/home`;
    if (!ctx.metadata) {
      return { findings: [this.unassessed('The Metadata API is not available to this run, so connected app certificates were not read.')] };
    }
    let rows: AppRow[];
    try {
      rows = await ctx.tooling.query<AppRow>('SELECT Id, Name, DeveloperName FROM ConnectedApplication');
    } catch (err) {
      return { findings: [this.unassessed(`Connected apps could not be listed: ${err instanceof Error ? err.message : String(err)}.`)] };
    }

    const now = Date.now();
    const weak: AffectedItem[] = [];
    const expiring: AffectedItem[] = [];
    const inventory: AffectedItem[] = [];
    const unread: string[] = [];
    for (const [i, row] of rows.entries()) {
      let meta: ConnectedAppMetadata | null = null;
      if (i < MAX_METADATA_READS) {
        try {
          meta = await ctx.metadata.read<ConnectedAppMetadata>('ConnectedApp', row.DeveloperName);
        } catch {
          meta = null;
        }
      }
      if (!meta) {
        unread.push(row.Name);
        continue;
      }
      const pem = meta.oauthConfig?.certificate;
      if (!pem) continue;
      const key = readCertKey(pem);
      const days = key?.validTo ? Math.ceil((Date.parse(key.validTo) - now) / DAY) : undefined;
      const item: AffectedItem = {
        ...(key ? { expiry: {
          kind: 'connected-app-cert' as const, key: `connected-app-cert:${row.Id}`, label: `Connected app "${row.Name}" trusts an uploaded certificate`,
          expiresAt: key.validTo ?? null, basis: 'parsed' as const, source: 'Metadata: ConnectedApp.oauthConfig.certificate',
        } } : {}),
        label: row.Name,
        url: setupUrl,
        note: [
          key ? describeKey(key) : 'certificate present, key not read',
          ...(key?.validTo ? [`expires ${key.validTo.slice(0, 10)}`] : []),
        ].join('; '),
      };
      inventory.push(item);
      if (key?.algorithm === 'RSA' && key.bits !== undefined && key.bits < 2048) weak.push(item);
      if (days !== undefined && days <= 90) expiring.push(item);
    }

    const findings: Finding[] = [];
    if (weak.length > 0) {
      findings.push({
        id: 'pq-jwt-app-weak-key',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${weak.length} JWT bearer app(s) trust an RSA key shorter than 2048 bits`,
        detail: 'Whoever holds the matching private key can mint access tokens for the app\'s pre-authorised users. Keys under 2048 bits are weak today.',
        remediation: 'Generate a 4096-bit key pair on the integration side, upload the new certificate to the app, switch the integration, then remove the old certificate.',
        affectedItems: weak,
        pq: { class: 'CLASSICAL_WEAK', fixTier: 'ASSISTED', ref: 'PQ-006', references: [REFS.sp800131a] },
      });
    }
    if (expiring.length > 0) {
      findings.push({
        id: 'pq-jwt-app-cert-expiring',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${expiring.length} JWT bearer app certificate(s) expire within 90 days or have expired`,
        detail: 'Salesforce stops accepting a JWT signed with a certificate once it expires, and the integration fails.',
        remediation: 'Issue a new certificate on the integration side, upload it to the app before the old one expires, and confirm the integration still signs in.',
        affectedItems: expiring,
        pq: { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-006', references: [] },
      });
    }
    if (inventory.length > 0) {
      findings.push({
        id: 'pq-jwt-app-inventory',
        category: this.category,
        riskLevel: 'LOW',
        title: `${inventory.length} connected app(s) authenticate integrations with an uploaded certificate`,
        detail: 'The JWT bearer flow trusts the RSA or EC key in each certificate. These are quantum-vulnerable signatures that the integration owner, not Salesforce, controls.',
        remediation: 'Record the owner of each integration\'s private key and include these apps in the migration playbook.',
        affectedItems: inventory,
        pq: { class: 'QUANTUM_VULNERABLE', fixTier: 'ASSISTED', ref: 'PQ-006', references: [REFS.fips204, REFS.nzism24] },
      });
    }
    if (unread.length > 0) {
      findings.push({
        ...this.unassessed(`The definitions of ${unread.length} connected app(s) were not returned (reads stop after ${MAX_METADATA_READS} apps, and a managed-package app is read under its namespace).`),
        affectedItems: unread.map((label) => ({ label, url: setupUrl })),
      });
    }
    if (findings.length === 0) {
      findings.push({
        id: 'pq-jwt-apps-none',
        category: this.category,
        riskLevel: 'INFO',
        title: 'No connected app trusts an uploaded certificate',
        detail: 'No connected app in this org uses the JWT bearer flow with an uploaded certificate. External client apps are not read by this check.',
        remediation: 'None.',
      });
    }
    return { findings };
  }

  private unassessed(detail: string): Finding {
    return {
      id: 'pq-jwt-apps-unread',
      category: this.category,
      riskLevel: 'INFO',
      inconclusive: true,
      title: 'Some connected app certificates could not be read',
      detail: `${detail} Their JWT certificates are unassessed, not clean.`,
      remediation: 'Review each app\'s "Use digital signatures" certificate in Setup → App Manager.',
    };
  }
}
