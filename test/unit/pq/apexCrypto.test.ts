import { describe, it, expect } from '@jest/globals';
import { blankComments, callArgs, classify, findCryptoCalls, privateKeyLines } from '../../../src/pq/apexCrypto.js';

describe('blankComments', () => {
  it('keeps line breaks and strings, blanks comments', () => {
    const src = "a = 1; // Crypto.generateDigest('MD5', b)\n/* x\n y */ s = '// not a comment';";
    const out = blankComments(src);
    expect(out.split('\n')).toHaveLength(src.split('\n').length);
    expect(out).not.toContain('MD5');
    expect(out).toContain("'// not a comment'");
  });
});

describe('callArgs', () => {
  it('splits top-level arguments, ignoring commas in strings and nested calls', () => {
    const code = "Crypto.sign('RSA-SHA256', Blob.valueOf('a,b'), f(x, y))";
    expect(callArgs(code, code.indexOf('('))).toEqual(["'RSA-SHA256'", "Blob.valueOf('a,b')", 'f(x, y)']);
  });
});

describe('findCryptoCalls', () => {
  it('finds literal algorithms with their line', () => {
    const calls = findCryptoCalls("public class A {\n  Blob h = Crypto.generateDigest('MD5', b);\n}");
    expect(calls).toEqual([expect.objectContaining({ line: 2, method: 'generateDigest', family: 'digest', algorithm: 'MD5' })]);
  });

  it('ignores calls inside comments, and keeps later line numbers right', () => {
    const calls = findCryptoCalls("/* Crypto.generateDigest('MD5', b)\n */\n// Crypto.sign('RSA', b, k)\nCrypto.generateDigest('SHA1', b);");
    expect(calls).toEqual([expect.objectContaining({ line: 4, algorithm: 'SHA1' })]);
  });

  it('is case-insensitive, like Apex', () => {
    expect(findCryptoCalls("crypto.GENERATEDIGEST('md5', b);")[0]).toMatchObject({ family: 'digest', algorithm: 'md5' });
  });

  it('resolves a constant assigned one literal in the class', () => {
    const src = "static final String ALG = 'AES128';\nvoid f() { Crypto.encryptWithManagedIV(ALG, k, d); }";
    expect(findCryptoCalls(src)[0]).toMatchObject({ family: 'cipher', algorithm: 'AES128' });
  });

  it('treats a variable assigned twice, a parameter, or a concatenation as dynamic', () => {
    const twice = "String a = 'MD5';\nvoid f() { a = 'SHA-256'; Crypto.generateDigest(a, b); }";
    const param = 'void f(String alg) { Crypto.generateDigest(alg, b); }';
    const concat = "Crypto.generateDigest('SHA' + '1', b);";
    for (const src of [twice, param, concat]) expect(findCryptoCalls(src)[0].algorithm).toBeUndefined();
  });

  it('flags a key written in the source, directly or through a variable', () => {
    expect(findCryptoCalls("Crypto.encryptWithManagedIV('AES256', Blob.valueOf('0123456789abcdef'), d);")[0].literalKey).toBe(true);
    expect(findCryptoCalls("Blob k = EncodingUtil.base64Decode('AAAA');\nCrypto.generateMac('hmacSHA256', d, k);")[0].literalKey).toBe(true);
    expect(findCryptoCalls("Crypto.encryptWithManagedIV('AES256', Crypto.generateAesKey(256), d);")[0].literalKey).toBe(false);
    // generateDigest takes no key, so a literal input is not key material.
    expect(findCryptoCalls("Crypto.generateDigest('SHA-256', Blob.valueOf('x'));")[0].literalKey).toBe(false);
  });

  it('ignores methods that are not Crypto calls', () => {
    expect(findCryptoCalls("MyCrypto.sign('RSA', b, k); Crypto.getRandomInteger();")).toEqual([]);
  });
});

describe('privateKeyLines', () => {
  it('finds PEM private-key headers in code but not in comments', () => {
    const src = "String k = '-----BEGIN PRIVATE KEY-----';\n// '-----BEGIN RSA PRIVATE KEY-----'";
    expect(privateKeyLines(src)).toEqual([1]);
  });
});

describe('classify', () => {
  it.each([
    ['digest', 'MD5', 'weak-digest'], ['digest', 'SHA1', 'weak-digest'], ['digest', 'SHA-256', 'ok'],
    ['mac', 'hmacSHA1', 'weak-digest'], ['mac', 'hmacSHA256', 'ok'],
    ['cipher', 'AES128', 'short-aes'], ['cipher', 'AES128-CBC', 'short-aes'], ['cipher', 'AES192-CBC', 'short-aes'],
    ['cipher', 'AES256', 'ok'], ['cipher', 'AES256-GCM', 'ok'], ['cipher', 'ECDH-ES', 'pq-signature'],
    ['signature', 'ES256', 'pq-signature'],
    ['signature', 'RSA', 'weak-signature'], ['signature', 'RSA-SHA1', 'weak-signature'],
    ['signature', 'RSA-SHA256', 'pq-signature'], ['signature', 'ECDSA-SHA256', 'pq-signature'],
  ] as const)('%s %s → %s', (family, alg, kind) => {
    expect(classify(family, alg).kind).toBe(kind);
  });
});
