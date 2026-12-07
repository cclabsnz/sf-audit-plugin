# Post-quantum migration playbook: Test Org

Generated from sf-audit-pq-00Dxx0000000001-1.json (2026-12-07T00:00:00.000Z). Standards and vendor support for post-quantum cryptography are still evolving; treat dates and options here as a starting point to confirm, not as settled.

## 1. Executive summary

PQ Readiness Score: **79/100** (scan of 2026-12-07T00:00:00.000Z).

| Class | Meaning | Findings | Items |
|---|---|---|---|
| CLASSICAL_WEAK | Weak today. Fix now. | 3 | 3 |
| QUANTUM_VULNERABLE | Sound today; exposed to "harvest now, decrypt later". Plan the migration. | 5 | 8 |
| HYGIENE | Key and certificate housekeeping a migration depends on. | 0 | 0 |

Top risks:

1. **1 certificate(s) use an RSA key shorter than 2048 bits** (HIGH, weak today). Create a replacement certificate, move every dependent (SSO, connected apps, named credentials) to it, then retire the old one. This fixes a classical weakness only: NIST IR 8547 deprecates RSA of every size after 2030 and disallows it after 2035.
2. **1 active remote site(s) use http://** (HIGH, weak today). Confirm each endpoint serves https, then change the remote site URL to https:// and retest the callouts that use it.
3. **1 SAML configuration(s) still use SHA-1 when Salesforce signs requests** (MEDIUM, weak today). Set Request Signature Method to RSA-SHA256, and turn on "use the same digest algorithm for signing" (OptionsUseSameDigestAlgoForSigning) and the configured method for single logout (OptionsUseConfigRequestMethod), after confirming the identity provider accepts SHA-256 signed requests. Test sign-in with a second admin session open before saving.
4. **2 certificate(s) use public-key algorithms a quantum computer could break** (LOW, quantum-vulnerable). Record which SSO, connected app and named credential each certificate serves, and include them in the migration playbook (sf audit pq playbook).
5. **Single sign-on depends on 1 SAML configuration(s) signed with quantum-vulnerable keys** (LOW, quantum-vulnerable). Ask the identity provider about its post-quantum signing roadmap (see the playbook's vendor checklist), and keep its certificate expiry on a watch.

## 2. What Salesforce handles and what you own

Salesforce runs the platform's own TLS (browsers and API clients to Salesforce) and the AES-256 encryption behind Shield Platform Encryption. Their algorithms are Salesforce's to change and are not assessed here. AES-256 is generally considered adequate against known quantum attacks; for Shield, only key rotation is in your hands.

You own the keys and algorithms you configure: certificates, SAML signing, connected-app and credential certificates, the crypto calls in your Apex, and the systems at the other end of each integration.

| Surface you own in this org | Count |
|---|---|
| Certificates | 2 |
| SAML SSO configurations | 1 |
| Connected apps trusting an uploaded certificate | 1 |
| Credentials authenticating with an org certificate | 1 |
| Apex crypto call sites flagged or needing review | 0 |
| External endpoints | 3 |

## 3. Data shelf-life triage

Priority follows Mosca's inequality: if **x** (years the data must stay confidential) plus **y** (years a migration takes) is at least **z** (years until a cryptographically relevant quantum computer), data sent today is already exposed to "harvest now, decrypt later".

- y = 3 years and z = 10 years are planning assumptions from the scan's config, not forecasts. Published estimates for z vary widely; set it to what your risk owner accepts (`quantumThreatYears` in --pq-config).
- x comes from each item's shelf-life: short 1, medium 5, long 20 years.
- **Now**: x + y ≥ z. **Next**: x + y ≥ z − y, so the migration must start within 3 years. **Later**: otherwise.

| Item | Type | Shelf-life | x + y vs z | Priority |
|---|---|---|---|---|
| Health API | Credential | long | 20 + 3 = 23 vs 10 | Now |
| fhir.health.example.org | Endpoint | long | 20 + 3 = 23 vs 10 | Now |
| legacy.example.com | Endpoint | medium | 5 + 3 = 8 vs 10 | Next |
| payments.example.com | Endpoint | medium | 5 + 3 = 8 vs 10 | Next |
| Data Loader CI | JWT app | medium | 5 + 3 = 8 vs 10 | Next |
| Okta | SAML SSO | medium | 5 + 3 = 8 vs 10 | Next |

## 4. Integration map

Each flow from the integration inventory. For callouts, Salesforce is the TLS client and offers the key exchanges; the other end picks one from that offer. A post-quantum key exchange on these connections needs both Salesforce and the other end to support it. Fill in the owner of each far end.

| Endpoint | Found as | Client | Other end | Crypto in transit |
|---|---|---|---|---|
| fhir.health.example.org | named credential | Salesforce (TLS client) | To confirm: you or a vendor | TLS; key exchange agreed between the client and the other end |
| payments.example.com | remote site | Salesforce (TLS client) | To confirm: you or a vendor | TLS; key exchange agreed between the client and the other end |
| legacy.example.com | remote site | Salesforce (TLS client) | To confirm: you or a vendor | none (cleartext http) |

## 5. Target architecture: crypto-agility

Salesforce's public documentation, as of December 2026 (Winter '27), lists no post-quantum algorithms (ML-KEM, FIPS 203; ML-DSA, FIPS 204) for certificates or Apex. Ask your Salesforce account team for the "Salesforce Post-Quantum Cryptography" document on the Trust site for platform TLS plans. Until then the path is architectural: make algorithms swappable, and put a post-quantum-capable hop in front of the flows that carry long-lived data.

- **Route sensitive integrations through a gateway that can offer hybrid key exchange.** Hybrid TLS combines a classical key exchange with ML-KEM, so the session stays protected if either holds. Options include an integration platform such as MuleSoft, another API gateway, or a cloud edge or CDN service. Support is still arriving and differs by product and version: confirm it with the vendor and test it before relying on it. This protects only the connection from the gateway to the far end; the connection from Salesforce to the gateway stays classical, and open to harvest-now-decrypt-later, until Salesforce offers a hybrid key exchange.
- **Centralise key and certificate management,** so a change of algorithm is a configuration change, not a code change. Keep keys out of Apex source and out of text fields.
- **Prefer short-lived tokens and certificates,** and write down the rotation cadence for each. Short lifetimes shrink what a captured key or token is worth and make rotation routine.
- **Keep an inventory current.** Re-run `sf audit pq scan` on a schedule and compare results.

## 6. Phased plan

Owners are placeholders to fill in. Fix tiers: AUTO, a reviewable metadata change can be prepared; ASSISTED, a person makes the change (a patch, a rotation, a vendor); PLAYBOOK, an architecture decision. sf-audit never deploys any of them.

**Phase 0: classical hygiene.** Owner: _____
- Entry: this playbook accepted.
  - 1 certificate(s) use an RSA key shorter than 2048 bits (`pq-certificate-weak-key`, AUTO)
  - 1 SAML configuration(s) still use SHA-1 when Salesforce signs requests (`pq-saml-sha1`, AUTO)
  - 1 active remote site(s) use http:// (`pq-remote-site-cleartext`, AUTO)
- Exit: a re-scan shows no CLASSICAL_WEAK findings and no certificate inside 90 days of expiry.

**Phase 1: inventory and crypto-agility foundations.** Owner: _____
- Entry: Phase 0 under way.
  - Name an owner and a shelf-life for every row in sections 3 and 4, and record them in --pq-config.
  - Move keys to managed storage; document a rotation cadence for each certificate and credential.
  - Ask every vendor in section 7 for their post-quantum roadmap.
- Exit: every integration has an owner, a shelf-life and a vendor answer; the score is re-run with the real config.

**Phase 2: hybrid post-quantum transport for long-shelf-life flows.** Owner: _____
- Entry: Phase 1 exit met; a gateway or edge option is chosen and tested.
  - Move the flows marked **Now** in section 3 behind it.
- Exit: the connection from the gateway to each of those endpoints negotiates a hybrid key exchange, verified by a test capture; the Salesforce-to-gateway connection is recorded as remaining exposure.

**Phase 3: remaining flows and vendor-dependent items.** Owner: _____
- Entry: Phase 2 exit met.
  - Move **Next** and **Later** flows as vendors ship support; migrate SAML and JWT signing when the identity provider and Salesforce support post-quantum signatures.
- Exit: no QUANTUM_VULNERABLE flow carries long-lived data without a documented exception.

## 7. Vendor engagement checklist

Ask each party below:

1. Do you support hybrid post-quantum key exchange in TLS (classical plus ML-KEM) today, and in which product versions?
2. What is your roadmap and date for ML-DSA (or other post-quantum) signatures in tokens, SAML assertions or certificates?
3. Can we choose or pin the algorithms used on our connection, and how are changes announced?
4. How long do you keep data we send you, and is it encrypted at rest with AES-256 or equivalent?
5. How do we test a change of algorithm with you before it goes live?

| Party | Found as | Asked on | Answer |
|---|---|---|---|
| fhir.health.example.org | named credential | | |
| http://www.okta.com/exk1 | SAML identity provider | | |
| legacy.example.com | remote site | | |
| payments.example.com | remote site | | |

## 8. Testing and cutover

- **Dual-run.** Bring the new path (gateway route, certificate, algorithm) up beside the old one, and switch a share of traffic first.
- **Apex changes.** Never swap a hash or cipher in place for stored values: store an algorithm marker with each value, read by the marker, write with the new algorithm, and re-encrypt existing ciphertext with a backfill job. A stored hash can only be recomputed when its original input is presented again; until then, wrap it in the new algorithm. Deploy through your normal review and test pipeline.
- **Rollback.** Keep the old certificate, key or route available until the new one has run cleanly for an agreed period, and write the rollback step down before each change.
- **Monitor.** Watch integration error rates, failed SSO sign-ins and certificate expiry dates through the cutover.

## 9. Audit evidence pack

Keep these to show progress over time:

| Item | Value |
|---|---|
| Scan file | sf-audit-pq-00Dxx0000000001-1.json |
| Scan SHA-256 | `0000000000000000000000000000000000000000000000000000000000000000` |
| Scan time | 2026-12-07T00:00:00.000Z |
| Tool | @cclabsnz/sf-audit 0.0.0-test |
| Org | Test Org (00Dxx0000000001) |
| PQ Readiness Score | 79/100 |

- Each later scan JSON, with its hash, to show the trend.
- Vendor answers from section 7, dated.
- Change records and test evidence for each Phase 0 and Phase 2 change.
- NZ government and health agencies can map this work to NZISM 3.9 section 2.4, "Preparation for Post-Quantum Cryptography". This playbook is evidence of planning, not a statement of compliance.
