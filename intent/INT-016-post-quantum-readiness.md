# INT-016 Post-quantum readiness separates what is weak today from what a quantum computer would break

An admin or auditor asks how exposed an org is to "harvest now, decrypt later". Salesforce runs
platform TLS and Shield's AES-256; the org's owner controls certificates, SAML signing, JWT apps,
credentials, Apex crypto calls and the far end of each integration. `sf audit pq scan` inventories
what the owner controls and scores it; `sf audit pq playbook` turns the scan into a migration plan.
Generating fixes (`sf audit pq fix`) is deferred to a separate change.

The report is only useful if it keeps two things apart: a weakness that exists today
(CLASSICAL_WEAK, e.g. RSA-1024, SHA-1) and a sound algorithm that a cryptographically relevant
quantum computer would break (QUANTUM_VULNERABLE, any RSA or elliptic-curve key). Fixing the first
is hygiene, not a post-quantum migration.

- MN-067: never write to the org during a PQ scan or playbook run
- MN-068: never present a longer RSA key or SHA-256 as a post-quantum fix, and never call any product or setting quantum-proof or quantum-safe
- MN-069: never copy key material, consumer keys or secrets, or certificate bodies into a report
- MN-070: never offer a change to Apex cryptography as automatic
- MN-071: never let the PQ checks change `sf audit security`'s findings, score, grade or check count
