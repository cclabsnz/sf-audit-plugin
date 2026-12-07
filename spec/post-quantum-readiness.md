# Post-quantum readiness

## RULE-128 The PQ scan only reads
cites: INT-016, MN-067
- When `sf audit pq scan` or `sf audit pq playbook` runs
- then every org call is a SOQL or Tooling query, a Tooling record read, a REST GET or a Metadata read
- and the checks run through `CheckEngine`, so an access error yields an inconclusive finding, not a crash

## RULE-129 Every PQ finding carries one class
cites: INT-016, MN-068
- When a PQ check reports a weakness or an inventory
- then the finding's `pq.class` is CLASSICAL_WEAK (weak today), QUANTUM_VULNERABLE (RSA or elliptic-curve, sound today) or HYGIENE (expiry, rotation)
- and RSA under 2048 bits, SHA-1 and MD5 digests, SHA-1 in SAML request signing, RSA-SHA1 signatures, http endpoints and hardcoded keys are CLASSICAL_WEAK
- and AES-128/192 is HYGIENE, since NIST IR 8547 (October 2026) considers it adequate against known quantum attacks
- and RSA-2048 is not CLASSICAL_WEAK: NIST IR 8547 puts RSA of every size on one timeline (deprecated after 2030, disallowed after 2035)
- and every RSA or EC key of any size is also listed as QUANTUM_VULNERABLE, so a longer key never leaves the quantum inventory
- and an algorithm the scan cannot resolve is reported for manual review, without a class

## RULE-130 Report text never overstates
cites: INT-016, MN-068
- When the scan report or playbook is written
- then it does not call anything quantum-proof, quantum-safe or quantum-resistant
- and wherever a longer RSA key or SHA-256 is recommended, it says this is a classical fix
- and the quantum threat horizon is printed as a configurable planning assumption, not a forecast

## RULE-131 Secrets stay out of reports
cites: INT-016, MN-069
- When a check reads a connected app definition, a certificate or Apex source
- then the finding holds the key's algorithm, size and expiry, and a class name and line, never the certificate body, consumer key, consumer secret or a key literal

## RULE-132 Apex crypto changes are never automatic
cites: INT-016, MN-070
- When an Apex crypto finding is reported
- then its fix tier is ASSISTED or PLAYBOOK, and its remediation describes reading with both algorithms and writing with the new one

## RULE-133 PQ checks run only under `sf audit pq`
cites: INT-016, MN-071
- When `sf audit security` runs
- then no PQ check runs, and the registered check count is unchanged
- and `sf audit pq scan` reuses the certificate-expiry, named-credential, remote-site, CSP and Shield tenant secret findings with a PQ tag, without changing their id, risk level or wording

## RULE-134 The PQ Readiness Score is reproducible
cites: INT-016
- When the score is computed
- then it is 100 minus, per affected item (at most 10 per finding), class weight × risk score × shelf-life multiplier, floored at 0
- and the shelf-life multiplier applies to QUANTUM_VULNERABLE items only
- and the scan JSON holds the config used, so the score can be recomputed from the file
