# Post-quantum readiness scan: Test Org

Org 00Dxx0000000001 · 2026-12-07T00:00:00.000Z · @cclabsnz/sf-audit 0.0.0-test

## PQ Readiness Score: 79/100

| Class | Findings | Items | Points |
|---|---|---|---|
| CLASSICAL_WEAK | 3 | 3 | 18 |
| QUANTUM_VULNERABLE | 5 | 8 | 3 |
| HYGIENE | 0 | 0 | 0 |

Formula: 100 − Σ classWeight × riskScore × shelfLifeMultiplier, per affected item (up to 10 per finding). Weights: CLASSICAL_WEAK 1, QUANTUM_VULNERABLE 0.5, HYGIENE 0.25. Shelf-life multipliers (QUANTUM_VULNERABLE only): short 0.5, medium 1, long 2.

CLASSICAL_WEAK findings are weak today, whatever happens with quantum computing. QUANTUM_VULNERABLE findings are sound today but use RSA or elliptic-curve keys that a large quantum computer could break, so data recorded now could be read later. Moving to a longer RSA key or to SHA-256 fixes a classical weakness; it is not a post-quantum fix. Salesforce runs platform TLS and Shield Platform Encryption, and neither is assessed here.

Fix tiers: AUTO, a reviewable metadata change can be prepared; ASSISTED, a person makes the change (a patch, a rotation, a vendor); PLAYBOOK, an architecture decision. sf-audit never deploys any of them.

## Weak today (CLASSICAL_WEAK): fix now

### [HIGH] 1 certificate(s) use an RSA key shorter than 2048 bits

`pq-certificate-weak-key` · PQ-002 · fix tier AUTO

RSA keys under 2048 bits have been below NIST's minimum for generating signatures since the end of 2013, and are weak today, before any quantum computer. Salesforce generates 2048- or 4096-bit keys, so these were most likely imported in a keystore.

**What to do:** Create a replacement certificate, move every dependent (SSO, connected apps, named credentials) to it, then retire the old one. This fixes a classical weakness only: NIST IR 8547 deprecates RSA of every size after 2030 and disallows it after 2035.

| Item | Detail |
|---|---|
| Legacy Signing | RSA-1024; expires 2035-01-01; self-signed; private key exportable |

References: NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths

### [HIGH] 1 active remote site(s) use http://

`pq-remote-site-cleartext` · PQ-008 · fix tier AUTO

Apex callouts to these endpoints can travel unencrypted, so anything sent or received, including tokens, can be read or changed on the way. This is a classical weakness.

**What to do:** Confirm each endpoint serves https, then change the remote site URL to https:// and retest the callouts that use it.

| Item | Detail |
|---|---|
| http://legacy.example.com |  |

### [MEDIUM] 1 SAML configuration(s) still use SHA-1 when Salesforce signs requests

`pq-saml-sha1` · PQ-004 · fix tier AUTO

SHA-1 is no longer collision-resistant, and NIST disallows it for generating digital signatures. These signatures cover the requests Salesforce sends to the identity provider; the assertions that sign users in are signed by the identity provider. This is a classical weakness; moving to SHA-256 fixes it but is not a post-quantum change.

**What to do:** Set Request Signature Method to RSA-SHA256, and turn on "use the same digest algorithm for signing" (OptionsUseSameDigestAlgoForSigning) and the configured method for single logout (OptionsUseConfigRequestMethod), after confirming the identity provider accepts SHA-256 signed requests. Test sign-in with a second admin session open before saving.

| Item | Detail |
|---|---|
| Okta | request signature method RSA-SHA1; issuer http://www.okta.com/exk1 |

References: NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths

## Quantum-vulnerable (QUANTUM_VULNERABLE): plan the migration

### [LOW] 2 certificate(s) use public-key algorithms a quantum computer could break

`pq-certificate-inventory` · PQ-001 · fix tier PLAYBOOK

RSA and elliptic-curve keys of any size fall to Shor's algorithm on a cryptographically relevant quantum computer. NIST IR 8547 deprecates them after 2030 and disallows them after 2035, and a longer RSA key does not change that timeline. Salesforce's public documentation, as of December 2026, offers no post-quantum certificate keys (ML-DSA, FIPS 204), so these are planned, not fixed: know which integrations each one protects.

**What to do:** Record which SSO, connected app and named credential each certificate serves, and include them in the migration playbook (sf audit pq playbook).

| Item | Detail |
|---|---|
| Legacy Signing | RSA-1024; expires 2035-01-01; self-signed; private key exportable |
| SSO Signing | RSA-2048; expires 2035-06-01; CA-signed |

References: NIST IR 8547 (October 2026): Transition to Post-Quantum Cryptography Standards; FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA); NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography

### [LOW] Single sign-on depends on 1 SAML configuration(s) signed with quantum-vulnerable keys

`pq-sso-dependencies` · PQ-005 · fix tier PLAYBOOK

SAML assertions and requests are signed with RSA keys today. A forged signature would let someone sign in as any user, so these are high-value keys in a migration. Post-quantum SAML signing depends on the identity provider and Salesforce both supporting it.

**What to do:** Ask the identity provider about its post-quantum signing roadmap (see the playbook's vendor checklist), and keep its certificate expiry on a watch.

| Item | Detail |
|---|---|
| Okta | request signing RSA-SHA1; IdP certificate RSA-2048, expires 2036-12-04; issuer http://www.okta.com/exk1 |

References: FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA); NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography

### [LOW] 1 connected app(s) authenticate integrations with an uploaded certificate

`pq-jwt-app-inventory` · PQ-006 · fix tier ASSISTED

The JWT bearer flow trusts the RSA or EC key in each certificate. These are quantum-vulnerable signatures that the integration owner, not Salesforce, controls.

**What to do:** Record the owner of each integration's private key and include these apps in the migration playbook.

| Item | Detail |
|---|---|
| Data Loader CI | RSA-2048; expires 2036-12-04 |

References: FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA); NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography

### [LOW] 1 credential(s) authenticate with an org certificate

`pq-credential-inventory` · PQ-007 · fix tier ASSISTED

Mutual TLS and JWT signing use RSA or EC keys, which are quantum-vulnerable. Changing them needs the external system to accept the new key.

**What to do:** Record who runs the other end of each integration and include it in the playbook's vendor checklist.

| Item | Detail |
|---|---|
| Health API | client certificate (mutual TLS); certificate SSO Signing, key size 2048; expires 2035-06-01; endpoint https://fhir.health.example.org |

References: NIST IR 8547 (October 2026): Transition to Post-Quantum Cryptography Standards; NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography

### [INFO] The org connects to 3 external endpoint(s)

`pq-integration-inventory` · PQ-014 · fix tier PLAYBOOK

Each connection is protected by TLS and, often, a certificate or token whose key exchange and signatures use RSA or elliptic curves. Salesforce runs its side of TLS; the other end, and any gateway between, belong to you or a vendor. Data recorded in transit today could be decrypted later if it is still sensitive then.

**What to do:** Give each endpoint an owner and a data shelf-life in a --pq-config file, then generate the playbook (sf audit pq playbook).

| Item | Detail |
|---|---|
| fhir.health.example.org | named credential; https |
| payments.example.com | remote site; https |
| legacy.example.com | remote site; http |

References: FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM); NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography

## Key and certificate hygiene (HYGIENE)

None found.

## Notes

- No Apex classes of the org's own to scan. The org has no non-test Apex classes outside managed packages, or their source could not be read. Managed-package source is withheld by the platform and is never scanned.
