import { X509Certificate } from 'node:crypto';

/** The public-key algorithm of a certificate, read locally from its bytes. */
export interface CertKey {
  /** 'RSA', 'EC', 'Ed25519', 'Ed448', 'DSA' or the platform's own name for anything else. */
  algorithm: string;
  /** RSA modulus length in bits. */
  bits?: number;
  /** Elliptic-curve name, e.g. 'prime256v1'. */
  curve?: string;
  /** Certificate end date, ISO 8601. */
  validTo?: string;
}

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/;
const NAMES: Record<string, string> = { rsa: 'RSA', 'rsa-pss': 'RSA', ec: 'EC', ed25519: 'Ed25519', ed448: 'Ed448', dsa: 'DSA' };

/**
 * Parses the first certificate in a PEM string, a base64 PEM string, or base64 DER, and returns its
 * key algorithm and size. Parsing is local (node:crypto); nothing is fetched. Returns null when the
 * value is not a certificate it can read, so the caller reports the algorithm as not exposed rather
 * than guessing.
 */
export function readCertKey(value: string | null | undefined): CertKey | null {
  if (!value) return null;
  const trimmed = value.trim();
  let input: string | Buffer | null = null;
  const pem = PEM_BLOCK.exec(trimmed);
  if (pem) {
    input = pem[0];
  } else if (/^[A-Za-z0-9+/=\s]+$/.test(trimmed)) {
    const bytes = Buffer.from(trimmed.replace(/\s+/g, ''), 'base64');
    const inner = PEM_BLOCK.exec(bytes.toString('latin1'));
    input = inner ? inner[0] : bytes;
  }
  if (!input) return null;
  try {
    const cert = new X509Certificate(input);
    const key = cert.publicKey;
    const type = key.asymmetricKeyType ?? 'unknown';
    const details = key.asymmetricKeyDetails ?? {};
    const validTo = Number.isNaN(Date.parse(cert.validTo)) ? undefined : new Date(cert.validTo).toISOString();
    return {
      algorithm: NAMES[type] ?? type,
      ...(details.modulusLength ? { bits: details.modulusLength } : {}),
      ...(details.namedCurve ? { curve: details.namedCurve } : {}),
      ...(validTo ? { validTo } : {}),
    };
  } catch {
    return null;
  }
}

/** 'RSA-2048', 'EC prime256v1', or the bare algorithm name. */
export function describeKey(key: CertKey): string {
  if (key.bits) return `${key.algorithm}-${key.bits}`;
  if (key.curve) return `${key.algorithm} ${key.curve}`;
  return key.algorithm;
}

/** True for every public-key algorithm Shor's algorithm breaks: RSA, DSA and all elliptic curves. */
export function isQuantumVulnerable(key: CertKey): boolean {
  return ['RSA', 'EC', 'Ed25519', 'Ed448', 'DSA'].includes(key.algorithm);
}
