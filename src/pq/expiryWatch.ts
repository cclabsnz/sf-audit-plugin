import type { Finding } from '../findings/Finding.js';
import type { PqScanResult } from './scanResult.js';

/**
 * The expiry-watch JSON interface: a list of expiring certificates in the same shape as OrgPulse's
 * ExpiringItem, plus a watch setting in the shape of OrgPulse's configure_watch input. It is a data
 * contract only; nothing here imports or calls OrgPulse. Kinds, keys and labels follow OrgPulse's
 * own (certificate:<Id>, saml-idp-cert:<Id>, credential-cert:<Id>:cert|jwt), so the same item
 * dedupes on either side. connected-app-cert is an addition OrgPulse does not track yet.
 * Schema: schemas/expiry-watch.schema.json.
 */
export type ExpiryWatchKind = 'certificate' | 'saml-idp-cert' | 'credential-cert' | 'connected-app-cert';

export interface ExpiryWatchItem {
  kind: ExpiryWatchKind;
  key: string;
  label: string;
  /** ISO 8601, or null when the item has no readable expiry. */
  expiresAt: string | null;
  /** field: read from a Salesforce field; parsed: read from the certificate itself. */
  basis: 'field' | 'parsed';
  source: string;
  detail?: string;
}

export interface ExpiryWatch {
  kind: 'sf-audit-expiry-watch';
  schemaVersion: 1;
  generatedAt: string;
  org: { id: string; name: string; instanceUrl: string };
  /** Matches OrgPulse configure_watch: { watch: 'expiry', thresholds: days before expiry }. */
  watch: { watch: 'expiry'; thresholds: number[] };
  items: ExpiryWatchItem[];
}

/** OrgPulse's default expiry thresholds, in days. */
export const DEFAULT_THRESHOLDS = [30, 14, 7, 1];

/** Every item a PQ finding marked as expiring, deduped by key and sorted soonest first. */
export function buildExpiryWatch(scan: PqScanResult, thresholds: number[] = DEFAULT_THRESHOLDS): ExpiryWatch {
  const byKey = new Map<string, ExpiryWatchItem>();
  const all: Finding[] = scan.findings;
  for (const f of all) for (const i of f.affectedItems ?? []) if (i.expiry && !byKey.has(i.expiry.key)) byKey.set(i.expiry.key, i.expiry);
  const items = [...byKey.values()].sort((a, b) =>
    (a.expiresAt ?? '9999') .localeCompare(b.expiresAt ?? '9999') || a.key.localeCompare(b.key));
  return {
    kind: 'sf-audit-expiry-watch',
    schemaVersion: 1,
    generatedAt: scan.generatedAt,
    org: { id: scan.org.id, name: scan.org.name, instanceUrl: scan.org.instanceUrl },
    watch: { watch: 'expiry', thresholds: [...new Set(thresholds)].sort((a, b) => b - a) },
    items,
  };
}
