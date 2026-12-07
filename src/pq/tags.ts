import type { Finding } from '../findings/Finding.js';
import { REFS, type PqTag } from './types.js';

/**
 * Findings from existing checks that `sf audit pq scan` reuses rather than re-querying, and the
 * class each one carries in the post-quantum report. Their ids, risk levels and wording are those
 * of `sf audit security`; only the tag is added.
 */
export const REUSED_FINDING_TAGS: Readonly<Record<string, PqTag>> = {
  // PQ-003 certificate expiry
  'certificate-expiring-critical': { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-003', references: [] },
  'certificate-expiring-soon': { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-003', references: [] },
  'certificate-expiring-medium': { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-003', references: [] },
  // PQ-007 cleartext named credential endpoints
  'named-credentials-http-endpoint': { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-007', references: [] },
  // PQ-008 remote sites and CSP trusted sites
  'remote-sites-protocol-security-disabled': { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-008', references: [] },
  'csp-trusted-sites-insecure': { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-008', references: [] },
  // PQ-013 Shield tenant secrets
  'shield-tenant-secret-unrotated': { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-013', references: [REFS.nzism24] },
};

/** The check ids whose findings the PQ report keeps only when tagged above. */
export const REUSED_CHECK_IDS = new Set([
  'remote-sites', 'csp-trusted-sites', 'named-credentials', 'hardcoded-credentials', 'certificate-expiry', 'shield-tenant-secret-lifecycle',
]);

/**
 * The PQ view of a scan: findings of the PQ checks as they are, reused findings with their tag,
 * and nothing else (a reused check's other findings belong to `sf audit security`). Inconclusive
 * findings of a reused check are kept, since they mean part of the PQ scan is unassessed.
 */
export function toPqFindings(findings: readonly Finding[]): Finding[] {
  return findings.flatMap((f) => {
    if (!REUSED_CHECK_IDS.has(f.checkId ?? '')) return [f];
    const tag = REUSED_FINDING_TAGS[f.id];
    if (tag) return [{ ...f, pq: tag }];
    if (f.inconclusive || f.notAssessed) return f.checkId === 'hardcoded-credentials' ? [] : [f];
    return [];
  });
}
