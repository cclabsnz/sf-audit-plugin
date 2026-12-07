/**
 * Post-quantum classification carried on a finding (`Finding.pq`).
 *
 * - CLASSICAL_WEAK: weak or broken today, whatever happens with quantum computing. Fix now.
 * - QUANTUM_VULNERABLE: sound today, but RSA and elliptic-curve keys fall to Shor's algorithm on a
 *   cryptographically relevant quantum computer, so data captured now can be read later
 *   ("harvest now, decrypt later"). Plan the migration.
 * - HYGIENE: key and certificate housekeeping (expiry, rotation) that a migration depends on.
 *
 * A longer RSA key, or SHA-1 to SHA-256, is classical hygiene, never a post-quantum fix: NIST IR 8547
 * deprecates RSA and EC keys of every size after 2030.
 */
export type PqClass = 'CLASSICAL_WEAK' | 'QUANTUM_VULNERABLE' | 'HYGIENE';

/**
 * How the finding gets fixed. AUTO: a reviewable metadata change can be generated. ASSISTED: a
 * change needs a person (a patch, a rotation, a vendor). PLAYBOOK: an architecture decision.
 * sf-audit never deploys any of them; `sf audit pq scan` only reports the tier.
 */
export type PqFixTier = 'AUTO' | 'ASSISTED' | 'PLAYBOOK';

export interface PqTag {
  class: PqClass;
  fixTier: PqFixTier;
  /** The brief's check number (PQ-001 … PQ-014), kept as a label alongside the kebab-case id. */
  ref: string;
  references: string[];
}

export const PQ_CLASSES: readonly PqClass[] = ['CLASSICAL_WEAK', 'QUANTUM_VULNERABLE', 'HYGIENE'];

/** Sources the findings cite. Each is a published document; none is a claim of compliance. */
export const REFS = {
  nistIr8547: 'NIST IR 8547 (October 2026): Transition to Post-Quantum Cryptography Standards',
  fips203: 'FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)',
  fips204: 'FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)',
  nzism24: 'NZISM 3.9 section 2.4: Preparation for Post-Quantum Cryptography',
  sp800131a: 'NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths',
} as const;
