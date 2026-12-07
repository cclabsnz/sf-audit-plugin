import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS } from '../types.js';

interface AuthProviderRow {
  Id: string;
  DeveloperName: string;
  FriendlyName: string | null;
  ProviderType: string | null;
  TokenUrl: string | null;
}

/** An outbound or federated connection the playbook maps. */
export interface Integration {
  /** Host name, or the raw value when it is not a URL. */
  host: string;
  /** Where Salesforce learned of it. */
  source: 'named credential' | 'remote site' | 'CSP trusted site' | 'auth provider';
  /** 'https', 'http', 'wss' … or 'unknown'. */
  scheme: string;
  name?: string;
}

function parse(url: string): { host: string; scheme: string } {
  try {
    const u = new URL(url);
    return { host: u.host, scheme: u.protocol.replace(':', '') };
  } catch {
    return { host: url, scheme: 'unknown' };
  }
}

/** The integration list carried in each item's note, read back by the playbook. */
export function integrationNote(i: Integration): string {
  return `${i.source}; ${i.scheme}${i.name ? `; ${i.name}` : ''}`;
}

/** PQ-014: every endpoint the org connects to, for the playbook's integration map and vendor list. */
export class PqIntegrationInventoryCheck implements SecurityCheck {
  readonly id = 'pq-integration-inventory';
  readonly name = 'Post-quantum: integration inventory';
  readonly category = 'Cryptography';
  readonly description = 'Lists every endpoint the org connects to through named credentials, remote sites, CSP trusted sites and auth providers';
  readonly dependsOnCache = ['namedCredentialEndpoints', 'remoteSiteUrls', 'cspTrustedSites'] as const;

  async run(ctx: AuditContext): Promise<CheckResult> {
    const found: Integration[] = [];
    for (const url of ctx.cache.namedCredentialEndpoints ?? []) found.push({ ...parse(url), source: 'named credential' });
    for (const url of ctx.cache.remoteSiteUrls ?? []) found.push({ ...parse(url), source: 'remote site' });
    for (const site of ctx.cache.cspTrustedSites ?? []) {
      if (site.isActive) found.push({ ...parse(site.endpointUrl), source: 'CSP trusted site', name: site.developerName });
    }
    let providerError: string | undefined;
    try {
      const providers = await ctx.soql.queryAll<AuthProviderRow>('SELECT Id, DeveloperName, FriendlyName, ProviderType, TokenUrl FROM AuthProvider');
      for (const p of providers) {
        const name = `${p.FriendlyName ?? p.DeveloperName}${p.ProviderType ? ` (${p.ProviderType})` : ''}`;
        found.push(p.TokenUrl ? { ...parse(p.TokenUrl), source: 'auth provider', name } : { host: p.ProviderType ?? p.DeveloperName, scheme: 'unknown', source: 'auth provider', name });
      }
    } catch (err) {
      providerError = err instanceof Error ? err.message : String(err);
    }

    const seen = new Set<string>();
    const items: AffectedItem[] = [];
    for (const i of found) {
      const key = `${i.source}|${i.host}|${i.name ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      items.push({ label: i.host, note: integrationNote(i) });
    }

    const findings: Finding[] = [{
      id: 'pq-integration-inventory',
      category: this.category,
      riskLevel: 'INFO',
      title: `The org connects to ${new Set(items.map((i) => i.label)).size} external endpoint(s)`,
      detail:
        'Each connection is protected by TLS and, often, a certificate or token whose key exchange and signatures use RSA or elliptic curves. Salesforce runs its side of TLS; the other end, and any gateway between, belong to you or a vendor. Data recorded in transit today could be decrypted later if it is still sensitive then.',
      remediation: 'Give each endpoint an owner and a data shelf-life in a --pq-config file, then generate the playbook (sf audit pq playbook).',
      affectedItems: items,
      pq: { class: 'QUANTUM_VULNERABLE', fixTier: 'PLAYBOOK', ref: 'PQ-014', references: [REFS.fips203, REFS.nzism24] },
    }];
    // Named credentials and CSP trusted sites on http are reported by their own checks; remote sites are not.
    const cleartext = [...new Set((ctx.cache.remoteSiteUrls ?? []).filter((u) => /^http:\/\//i.test(u)))];
    if (cleartext.length > 0) {
      findings.push({
        id: 'pq-remote-site-cleartext',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${cleartext.length} active remote site(s) use http://`,
        detail: 'Apex callouts to these endpoints can travel unencrypted, so anything sent or received, including tokens, can be read or changed on the way. This is a classical weakness.',
        remediation: 'Confirm each endpoint serves https, then change the remote site URL to https:// and retest the callouts that use it.',
        affectedItems: cleartext.map((url) => ({ label: url, url: `${ctx.orgInfo.instanceUrl}/lightning/setup/SecurityRemoteProxy/home` })),
        pq: { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-008', references: [] },
      });
    }
    if (providerError) {
      findings.push({
        id: 'pq-auth-providers-unread',
        category: this.category,
        riskLevel: 'INFO',
        inconclusive: true,
        title: 'Auth providers could not be read for the integration inventory',
        detail: `AuthProvider returned an error: ${providerError}. Federated sign-in endpoints are missing from the inventory.`,
        remediation: 'Review auth providers in Setup → Auth. Providers.',
      });
    }
    return { findings };
  }
}
