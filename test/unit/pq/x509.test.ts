import { describe, it, expect } from '@jest/globals';
import { readCertKey, describeKey, isQuantumVulnerable } from '../../../src/pq/x509.js';
import { RSA1024, RSA2048, EC256 } from '../../fixtures/pq/certs.js';

const b64 = (s: string) => Buffer.from(s, 'utf-8').toString('base64');
const derB64 = (pem: string) => pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');

describe('readCertKey', () => {
  it('reads RSA key size from PEM', () => {
    expect(readCertKey(RSA2048)).toMatchObject({ algorithm: 'RSA', bits: 2048 });
    expect(readCertKey(RSA1024)).toMatchObject({ algorithm: 'RSA', bits: 1024 });
  });

  it('reads an elliptic-curve key and its curve', () => {
    expect(readCertKey(EC256)).toMatchObject({ algorithm: 'EC', curve: 'prime256v1' });
  });

  // A base64 field can hold PEM text or DER bytes; both must parse.
  it('reads base64-encoded PEM and base64 DER', () => {
    expect(readCertKey(b64(RSA2048))).toMatchObject({ algorithm: 'RSA', bits: 2048 });
    expect(readCertKey(derB64(EC256))).toMatchObject({ algorithm: 'EC' });
  });

  it('takes the first certificate of a chain', () => {
    expect(readCertKey(`${RSA1024}\n${RSA2048}`)).toMatchObject({ bits: 1024 });
  });

  it('returns the end date as ISO 8601', () => {
    expect(readCertKey(RSA2048)?.validTo).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it.each([[null], [undefined], [''], ['not a certificate'], ['QUJD']])('returns null for %p', (value) => {
    expect(readCertKey(value as string | null | undefined)).toBeNull();
  });
});

describe('describeKey and isQuantumVulnerable', () => {
  it('names keys the way the report prints them', () => {
    expect(describeKey({ algorithm: 'RSA', bits: 4096 })).toBe('RSA-4096');
    expect(describeKey({ algorithm: 'EC', curve: 'secp384r1' })).toBe('EC secp384r1');
  });

  // RSA-4096 is still quantum-vulnerable: a longer key is never reported as a post-quantum fix.
  it('treats every RSA and EC key as quantum-vulnerable, whatever its size', () => {
    expect(isQuantumVulnerable({ algorithm: 'RSA', bits: 4096 })).toBe(true);
    expect(isQuantumVulnerable({ algorithm: 'EC', curve: 'secp521r1' })).toBe(true);
  });
});
