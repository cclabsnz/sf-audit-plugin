import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS, type PqTag } from '../types.js';
import { classify, findCryptoCalls, privateKeyLines } from '../apexCrypto.js';

/** Hard cap on listed call sites per finding; the title still counts all of them. */
const MAX_ITEMS = 200;

/**
 * PQ-009 weak digests and MACs, PQ-010 short AES keys, PQ-011 signatures, PQ-012 hardcoded key
 * material, all from a static read of the org's own Apex classes. Managed-package source is
 * withheld by the platform and is not read. Nothing here proposes an automatic change: changing a
 * hash or cipher breaks comparisons with stored hashes and existing ciphertext.
 */
export class PqApexCryptoCheck implements SecurityCheck {
  readonly id = 'pq-apex-crypto';
  readonly name = 'Post-quantum: Apex cryptography';
  readonly category = 'Cryptography';
  readonly description = 'Scans Apex classes for weak digests, short AES keys, RSA-SHA1 and quantum-vulnerable signatures, and hardcoded keys';
  readonly dependsOnCache = ['apexBodies'] as const;

  async run(ctx: AuditContext): Promise<CheckResult> {
    const classesUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/ApexClasses/home`;
    const bodies = ctx.cache.apexBodies;
    if (bodies === undefined) {
      // The class reader (hardcoded-credentials) failed, so nothing was read: unassessed, not clean.
      return {
        findings: [{
          id: 'pq-apex-unread',
          category: this.category,
          riskLevel: 'INFO',
          inconclusive: true,
          title: 'Apex source could not be read for the crypto scan',
          detail: 'Apex class bodies were not available to this run, so Crypto calls and hardcoded keys are unassessed, not clean.',
          remediation: 'Re-run as a user with Author Apex, which this tool uses only to read Apex source (see PERMISSIONS.md), or review Crypto usage in the classes by hand.',
        }],
      };
    }
    if (bodies.length === 0) {
      return {
        findings: [{
          id: 'pq-apex-none',
          category: this.category,
          riskLevel: 'INFO',
          title: 'No Apex classes of the org\'s own to scan',
          detail: 'The org has no non-test Apex classes outside managed packages, or their source could not be read. Managed-package source is withheld by the platform and is never scanned.',
          remediation: 'None.',
        }],
      };
    }

    const hits = {
      'weak-digest': [] as AffectedItem[],
      'short-aes': [] as AffectedItem[],
      'weak-signature': [] as AffectedItem[],
      'pq-signature': [] as AffectedItem[],
      dynamic: [] as AffectedItem[],
      'literal-key': [] as AffectedItem[],
    };
    let callCount = 0;
    for (const { name, body } of bodies) {
      const at = (line: number) => `${name}.cls:${line}`;
      for (const call of findCryptoCalls(body)) {
        callCount++;
        if (call.literalKey) {
          hits['literal-key'].push({ label: at(call.line), url: classesUrl, note: `Crypto.${call.method} is given a key written in the source` });
        }
        if (call.algorithm === undefined) {
          hits.dynamic.push({ label: at(call.line), url: classesUrl, note: `Crypto.${call.method}: algorithm not a literal in this class` });
          continue;
        }
        const verdict = classify(call.family, call.algorithm);
        if (verdict.kind === 'ok') continue;
        hits[verdict.kind].push({ label: at(call.line), url: classesUrl, note: `Crypto.${call.method}('${call.algorithm}')` });
      }
      for (const line of privateKeyLines(body)) {
        hits['literal-key'].push({ label: at(line), url: classesUrl, note: 'a PEM private key is written in the source' });
      }
    }

    const findings: Finding[] = [];
    const add = (
      id: string,
      key: keyof typeof hits,
      riskLevel: Finding['riskLevel'],
      title: (n: number) => string,
      detail: string,
      remediation: string,
      pq?: PqTag,
    ) => {
      const items = hits[key];
      if (items.length === 0) return;
      findings.push({
        id,
        category: this.category,
        riskLevel,
        title: title(items.length),
        detail,
        remediation,
        affectedItems: items.slice(0, MAX_ITEMS),
        ...(pq ? { pq } : {}),
      });
    };

    const migration =
      ' Do not swap the algorithm in place for stored values. Store an algorithm or version marker with each value, read according to the marker, and write new values with the new algorithm. Re-encrypt existing ciphertext with a backfill job. A stored hash can be recomputed only when its original input is presented again (for example at the next sign-in); until then, wrap the old hash in the new algorithm. Values that are not stored, such as request signatures and HMACs sent to an API, change together with the other side.';
    add('pq-apex-hardcoded-key', 'literal-key', 'CRITICAL', (n) => `${n} place(s) in Apex hold key material written in the source`,
      'A key written into a class is visible to anyone who can read the code or a deployment package, and cannot be rotated without a release. The value is not repeated in this report.',
      'Move the key to a protected custom setting, a named credential, or Shield Platform Encryption-managed storage, rotate it (the old one has been exposed), and generate keys with Crypto.generateAesKey rather than from text.',
      { class: 'CLASSICAL_WEAK', fixTier: 'PLAYBOOK', ref: 'PQ-012', references: [REFS.sp800131a] });
    add('pq-apex-weak-digest', 'weak-digest', 'MEDIUM', (n) => `${n} Apex call(s) use MD5 or SHA-1`,
      'MD5 and SHA-1 digests are not collision-resistant today, and NIST IR 8547 says SHA-1 is deprecated for all remaining uses and disallowed in FIPS-validated modules after 2030. HMAC with SHA-1 is not broken. This is a classical weakness, not a quantum one.',
      `Use SHA-256 or SHA-512 (generateDigest) and hmacSHA256 or hmacSHA512 (generateMac).${migration}`,
      { class: 'CLASSICAL_WEAK', fixTier: 'ASSISTED', ref: 'PQ-009', references: [REFS.sp800131a, REFS.nistIr8547] });
    add('pq-apex-short-aes', 'short-aes', 'LOW', (n) => `${n} Apex call(s) encrypt with AES-128 or AES-192`,
      'AES-128 and AES-192 are approved today, and NIST IR 8547 considers them adequate against known quantum attacks. AES-256 gives the widest margin for data that must stay secret for decades.',
      `Consider AES256 for new encryption of long-lived data.${migration}`,
      { class: 'HYGIENE', fixTier: 'ASSISTED', ref: 'PQ-010', references: [REFS.nistIr8547] });
    add('pq-apex-weak-signature', 'weak-signature', 'HIGH', (n) => `${n} Apex call(s) sign or verify with RSA-SHA1`,
      'In Apex, \'RSA\' and \'RSA-SHA1\' use SHA-1. NIST disallows SHA-1 for generating digital signatures and allows verification only for legacy use. The other side of each call must change at the same time.',
      'Agree RSA-SHA256 or stronger with the system that verifies (or produces) the signature, then change both ends together.',
      { class: 'CLASSICAL_WEAK', fixTier: 'ASSISTED', ref: 'PQ-011', references: [REFS.sp800131a] });
    add('pq-apex-signature-inventory', 'pq-signature', 'LOW', (n) => `${n} Apex call(s) sign, verify or agree keys with RSA or elliptic curves`,
      'These are sound today but rely on RSA or elliptic-curve keys, which are quantum-vulnerable. Salesforce\'s public Apex documentation, as of December 2026, lists no post-quantum algorithm (ML-DSA, ML-KEM).',
      'List the systems on the other end of each call for the migration playbook.',
      { class: 'QUANTUM_VULNERABLE', fixTier: 'PLAYBOOK', ref: 'PQ-011', references: [REFS.fips204] });
    add('pq-apex-dynamic-algorithm', 'dynamic', 'INFO', (n) => `${n} Apex crypto call(s) choose their algorithm at run time`,
      'The algorithm is a parameter, a concatenation or a value set outside the class, so this scan cannot tell which one is used.',
      'Review each call by hand and record which algorithm it uses in practice.');

    if (findings.length === 0) {
      findings.push({
        id: 'pq-apex-crypto-ok',
        category: this.category,
        riskLevel: 'LOW',
        passed: true,
        title: `No weak or quantum-vulnerable crypto calls in ${bodies.length} Apex class(es)`,
        detail: `${callCount} Crypto call(s) were found, all with algorithms this scan does not flag. Managed-package source is not scanned.`,
        remediation: 'None.',
      });
    }
    return { findings };
  }
}
