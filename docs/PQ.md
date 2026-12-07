# Post-quantum checks (`sf audit pq scan`)

These run only under `sf audit pq scan`, not `sf audit security`, and carry a `pq` tag with their
class (CLASSICAL_WEAK, QUANTUM_VULNERABLE or HYGIENE), fix tier and references. The PQ-0xx numbers
are labels from the original design; finding ids are kebab-case like every other check.

Inventory items with a certificate carry an `expiry` record (OrgPulse kind, key, label, date), which
`--format expiry-watch` exports. Kinds and keys match OrgPulse's expiry extractors, so an item
both tools see has the same key; `connected-app-cert` is not tracked by OrgPulse yet.

| PQ | Check id | Finding ids | Source |
|---|---|---|---|
| PQ-001, PQ-002 | `pq-certificates` | `pq-certificate-inventory`, `pq-certificate-weak-key` | Tooling `Certificate` (`KeySize`, `ExpirationDate`, `OptionsIsCaSigned`, `OptionsIsPrivateKeyExportable`); the algorithm is parsed locally from `CertificateChain`, which is in the Tooling WSDL but not in the documented field list. Whether it comes back inline or as a blob path is not yet confirmed against a live org; either way an unreadable value falls back to `KeySize` |
| PQ-003 | `certificate-expiry` (reused) | `certificate-expiring-*`, tagged HYGIENE | Tooling `Certificate` |
| PQ-004, PQ-005 | `pq-saml-sso` | `pq-saml-sha1`, `pq-sso-dependencies` | SOQL `SamlSsoConfig` (`RequestSignatureMethod`: `RSA-SHA1` / `RSA-SHA256`; `OptionsUseSameDigestAlgoForSigning` and `OptionsUseConfigRequestMethod`, either false means SHA-1 is still used; `ValidationCert`) |
| PQ-006 | `pq-jwt-apps` | `pq-jwt-app-inventory`, `pq-jwt-app-weak-key`, `pq-jwt-app-cert-expiring` | Metadata `ConnectedApp` `oauthConfig.certificate` (external client apps not yet read) |
| PQ-007 | `pq-credentials`; `named-credentials` (reused) | `pq-credential-inventory`, `pq-credential-weak-key`, `pq-credential-cert-expiring`; `named-credentials-http-endpoint` | Tooling `NamedCredential` (`CertificateId`, `JwtSigningCertificateId`), `ExternalCredential` (`AuthenticationProtocol` `Jwt`, `JwtExchange`) |
| PQ-008 | `pq-integration-inventory`; `remote-sites`, `csp-trusted-sites` (reused) | `pq-remote-site-cleartext`; `remote-sites-protocol-security-disabled`, `csp-trusted-sites-insecure` | Tooling `RemoteProxy`, `CspTrustedSite` |
| PQ-009 … PQ-012 | `pq-apex-crypto` | `pq-apex-weak-digest`, `pq-apex-short-aes`, `pq-apex-weak-signature`, `pq-apex-signature-inventory`, `pq-apex-hardcoded-key`, `pq-apex-dynamic-algorithm` | Non-test Apex classes outside managed packages (shared `apexBodies` cache). Triggers and custom metadata values are not yet scanned |
| PQ-013 | `shield-tenant-secret-lifecycle` (reused) | `shield-tenant-secret-unrotated`, tagged HYGIENE | SOQL `TenantSecret` (fixed 365-day threshold) |
| PQ-014 | `pq-integration-inventory` | `pq-integration-inventory` | Cached named credential, remote site and CSP endpoints; SOQL `AuthProvider` |
