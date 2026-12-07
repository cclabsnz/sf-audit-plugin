import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../../checks/SecurityCheck.js';
import type { AffectedItem, Finding } from '../../findings/Finding.js';
import { REFS } from '../types.js';
import { readCertKey, describeKey } from '../x509.js';

interface SamlRow {
  Id: string;
  DeveloperName: string;
  MasterLabel: string;
  Issuer: string | null;
  RequestSignatureMethod: string | null;
  OptionsUseSameDigestAlgoForSigning: boolean | null;
  OptionsUseConfigRequestMethod: boolean | null;
  ValidationCert: string | null;
}

/** PQ-004 SAML request signing and PQ-005 the certificates SSO depends on. */
export class PqSamlCheck implements SecurityCheck {
  readonly id = 'pq-saml-sso';
  readonly name = 'Post-quantum: SAML single sign-on';
  readonly category = 'Cryptography';
  readonly description = 'Flags SAML configurations that sign requests with RSA-SHA1 and lists the certificates single sign-on depends on';

  async run(ctx: AuditContext): Promise<CheckResult> {
    const setupUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/SingleSignOn/home`;
    let rows: SamlRow[];
    try {
      rows = await ctx.soql.queryAll<SamlRow>(
        'SELECT Id, DeveloperName, MasterLabel, Issuer, RequestSignatureMethod, OptionsUseSameDigestAlgoForSigning, OptionsUseConfigRequestMethod, ValidationCert FROM SamlSsoConfig',
      );
    } catch (err) {
      return {
        findings: [{
          id: 'pq-saml-inaccessible',
          category: this.category,
          riskLevel: 'INFO',
          inconclusive: true,
          title: 'SAML single sign-on settings could not be read',
          detail: `SamlSsoConfig returned an error: ${err instanceof Error ? err.message : String(err)}. SAML signing is unassessed, not clean.`,
          remediation: 'Review SAML settings in Setup → Single Sign-On Settings.',
          affectedItems: [{ label: 'Single Sign-On Settings', url: setupUrl }],
        }],
      };
    }
    if (rows.length === 0) {
      return {
        findings: [{
          id: 'pq-saml-none',
          category: this.category,
          riskLevel: 'INFO',
          title: 'No SAML single sign-on configurations',
          detail: 'The org has no SAML configurations, so SSO adds no certificates to migrate.',
          remediation: 'None.',
        }],
      };
    }

    const findings: Finding[] = [];
    // SHA-1 is used when the method is RSA-SHA1, when a legacy configuration keeps the SHA-1 digest
    // (OptionsUseSameDigestAlgoForSigning false), or for single logout (OptionsUseConfigRequestMethod false).
    const sha1Reasons = (r: SamlRow) => [
      ...(r.RequestSignatureMethod === 'RSA-SHA1' ? ['request signature method RSA-SHA1'] : []),
      ...(r.OptionsUseSameDigestAlgoForSigning === false ? ['SHA-1 digest kept (legacy setting)'] : []),
      ...(r.OptionsUseConfigRequestMethod === false ? ['single logout signed with RSA-SHA1'] : []),
    ];
    const sha1 = rows.filter((r) => sha1Reasons(r).length > 0);
    if (sha1.length > 0) {
      findings.push({
        id: 'pq-saml-sha1',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${sha1.length} SAML configuration(s) still use SHA-1 when Salesforce signs requests`,
        detail: 'SHA-1 is no longer collision-resistant, and NIST disallows it for generating digital signatures. These signatures cover the requests Salesforce sends to the identity provider; the assertions that sign users in are signed by the identity provider. This is a classical weakness; moving to SHA-256 fixes it but is not a post-quantum change.',
        remediation: 'Set Request Signature Method to RSA-SHA256, and turn on "use the same digest algorithm for signing" (OptionsUseSameDigestAlgoForSigning) and the configured method for single logout (OptionsUseConfigRequestMethod), after confirming the identity provider accepts SHA-256 signed requests. Test sign-in with a second admin session open before saving.',
        affectedItems: sha1.map((r) => ({ label: r.MasterLabel || r.DeveloperName, url: setupUrl, note: [...sha1Reasons(r), ...(r.Issuer ? [`issuer ${r.Issuer}`] : [])].join('; ') })),
        pq: { class: 'CLASSICAL_WEAK', fixTier: 'AUTO', ref: 'PQ-004', references: [REFS.sp800131a] },
      });
    }
    findings.push({
      id: 'pq-sso-dependencies',
      category: this.category,
      riskLevel: 'LOW',
      title: `Single sign-on depends on ${rows.length} SAML configuration(s) signed with quantum-vulnerable keys`,
      detail: 'SAML assertions and requests are signed with RSA keys today. A forged signature would let someone sign in as any user, so these are high-value keys in a migration. Post-quantum SAML signing depends on the identity provider and Salesforce both supporting it.',
      remediation: 'Ask the identity provider about its post-quantum signing roadmap (see the playbook\'s vendor checklist), and keep its certificate expiry on a watch.',
      affectedItems: rows.map((r): AffectedItem => {
        const idp = readCertKey(r.ValidationCert);
        const notes = [
          `request signing ${r.RequestSignatureMethod ?? 'not set'}`,
          idp ? `IdP certificate ${describeKey(idp)}${idp.validTo ? `, expires ${idp.validTo.slice(0, 10)}` : ''}` : 'IdP certificate not read',
          ...(r.Issuer ? [`issuer ${r.Issuer}`] : []),
        ];
        return {
          label: r.MasterLabel || r.DeveloperName, url: setupUrl, note: notes.join('; '),
          ...(idp ? { expiry: {
            kind: 'saml-idp-cert' as const, key: `saml-idp-cert:${r.Id}`, label: `SAML IdP signing cert for "${r.DeveloperName}"`,
            expiresAt: idp.validTo ?? null, basis: 'parsed' as const, source: 'SamlSsoConfig.ValidationCert',
          } } : {}),
        };
      }),
      pq: { class: 'QUANTUM_VULNERABLE', fixTier: 'PLAYBOOK', ref: 'PQ-005', references: [REFS.fips204, REFS.nzism24] },
    });
    return { findings };
  }
}
