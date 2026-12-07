/**
 * Finds System.Crypto calls in Apex source and the algorithm each one names. A regex pass, as the
 * repo has no Apex parser: comments are blanked first (keeping line breaks, so line numbers hold),
 * and only a quoted literal, or a variable assigned exactly one literal in the same class, counts as
 * a resolved algorithm. Anything else (concatenation, parameters, values read at run time) is
 * reported as dynamic for manual review.
 */

export type CryptoFamily = 'digest' | 'mac' | 'cipher' | 'signature';

export interface CryptoCall {
  /** 1-based line in the class body. */
  line: number;
  /** The Crypto method as written in the source, e.g. 'generateDigest'. */
  method: string;
  family: CryptoFamily;
  /** The resolved algorithm name, or undefined when it is not a literal resolvable in the class. */
  algorithm?: string;
  /** True when the key argument is a literal (Blob.valueOf('…') or EncodingUtil.base64Decode('…')). */
  literalKey: boolean;
}

/** Method → family and the 0-based position of its key argument, when it takes one. */
const METHODS: Record<string, { family: CryptoFamily; keyArg?: number }> = {
  generatedigest: { family: 'digest' },
  generatemac: { family: 'mac', keyArg: 2 },
  verifyhmac: { family: 'mac', keyArg: 2 },
  encrypt: { family: 'cipher', keyArg: 1 },
  decrypt: { family: 'cipher', keyArg: 1 },
  encryptwithmanagediv: { family: 'cipher', keyArg: 1 },
  decryptwithmanagediv: { family: 'cipher', keyArg: 1 },
  sign: { family: 'signature', keyArg: 2 },
  signwithcertificate: { family: 'signature' },
  signxml: { family: 'signature' },
  verify: { family: 'signature' },
  generatekeypair: { family: 'signature' },
};

const CALL = /\bCrypto\s*\.\s*([A-Za-z]+)\s*\(/gi;
const LITERAL = /^'((?:[^'\\]|\\.)*)'$/;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const KEY_LITERAL = /^(?:EncodingUtil\s*\.\s*base64Decode|Blob\s*\.\s*valueOf)\s*\(\s*'/i;
const PRIVATE_KEY_PEM = /-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----/;

/** The body with every comment blanked to spaces. Strings and line breaks are kept. */
export function blankComments(body: string): string {
  let out = '';
  let i = 0;
  while (i < body.length) {
    const c = body[i];
    const next = body[i + 1];
    if (c === "'") {
      let j = i + 1;
      while (j < body.length && body[j] !== "'" && body[j] !== '\n') j += body[j] === '\\' ? 2 : 1;
      out += body.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && next === '/') {
      while (i < body.length && body[i] !== '\n') {
        out += ' ';
        i++;
      }
    } else if (c === '/' && next === '*') {
      const end = body.indexOf('*/', i + 2);
      const stop = end === -1 ? body.length : end + 2;
      out += body.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** The top-level arguments of the call whose '(' is at `open`, as trimmed source text. */
export function callArgs(code: string, open: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open; i < code.length; i++) {
    const c = code[i];
    if (c === "'") {
      i++;
      while (i < code.length && code[i] !== "'" && code[i] !== '\n') i += code[i] === '\\' ? 2 : 1;
    } else if (c === '(') {
      depth++;
    } else if (c === ')') {
      depth--;
      if (depth === 0) {
        args.push(code.slice(start, i).trim());
        return args.filter((a, n) => a !== '' || n > 0);
      }
    } else if (c === ',' && depth === 1) {
      args.push(code.slice(start, i).trim());
      start = i + 1;
    }
  }
  return args;
}

/** Every `name = value` in the class, keyed by lower-cased name (Apex names are case-insensitive). */
const ASSIGNMENT = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*([^;]*);/g;

function assignments(code: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const m of code.matchAll(ASSIGNMENT)) {
    const name = m[1].toLowerCase();
    out.set(name, [...(out.get(name) ?? []), m[2].trim()]);
  }
  return out;
}

/** The single literal a variable is assigned in the class; undefined if any assignment is not that literal. */
function resolveConstant(assigned: Map<string, string[]>, name: string): string | undefined {
  const values = assigned.get(name.toLowerCase()) ?? [];
  const literals = new Set(values.map((v) => LITERAL.exec(v)?.[1]));
  // A parameter, a method result or two different literals make it dynamic.
  if (values.length === 0 || literals.size !== 1 || literals.has(undefined)) return undefined;
  return [...literals][0];
}

function isLiteralKey(assigned: Map<string, string[]>, arg: string | undefined): boolean {
  if (!arg) return false;
  if (KEY_LITERAL.test(arg)) return true;
  if (!IDENT.test(arg)) return false;
  return (assigned.get(arg.toLowerCase()) ?? []).some((v) => KEY_LITERAL.test(v));
}

/** Every Crypto call in a class body, with its line, family and algorithm where it is resolvable. */
export function findCryptoCalls(body: string): CryptoCall[] {
  const code = blankComments(body);
  const assigned = assignments(code);
  const calls: CryptoCall[] = [];
  for (const m of code.matchAll(CALL)) {
    const spec = METHODS[m[1].toLowerCase()];
    if (!spec) continue;
    const open = (m.index ?? 0) + m[0].length - 1;
    const args = callArgs(code, open);
    const first = args[0] ?? '';
    const literal = LITERAL.exec(first);
    const algorithm = literal ? literal[1] : IDENT.test(first) ? resolveConstant(assigned, first) : undefined;
    calls.push({
      line: code.slice(0, m.index).split('\n').length,
      method: m[1],
      family: spec.family,
      algorithm,
      literalKey: spec.keyArg !== undefined && isLiteralKey(assigned, args[spec.keyArg]),
    });
  }
  return calls;
}

/** 1-based lines holding a PEM private-key header in code (comments excluded). */
export function privateKeyLines(body: string): number[] {
  const code = blankComments(body);
  return code.split('\n').flatMap((text, i) => (PRIVATE_KEY_PEM.test(text) ? [i + 1] : []));
}

export type Verdict =
  | { kind: 'weak-digest' | 'short-aes' | 'weak-signature' | 'pq-signature' }
  | { kind: 'ok' };

/** How an algorithm name is classed. Apex algorithm names are case-insensitive. */
export function classify(family: CryptoFamily, algorithm: string): Verdict {
  const a = algorithm.toUpperCase();
  if (family === 'digest' && (a === 'MD5' || a === 'SHA1')) return { kind: 'weak-digest' };
  if (family === 'mac' && (a === 'HMACMD5' || a === 'HMACSHA1')) return { kind: 'weak-digest' };
  if (family === 'cipher' && /^AES(128|192)(-CBC)?$/.test(a)) return { kind: 'short-aes' };
  // Elliptic-curve key agreement (JWE ECDH-ES) is quantum-vulnerable like an EC signature.
  if (family === 'cipher' && a.startsWith('ECDH')) return { kind: 'pq-signature' };
  if (family === 'signature') {
    // In Apex, 'RSA' is RSA with SHA-1.
    if (a === 'RSA' || a === 'RSA-SHA1') return { kind: 'weak-signature' };
    if (a.startsWith('RSA') || a.startsWith('ECDSA') || /^(ES|PS|RS)(256|384|512)$/.test(a) || a === 'EC') return { kind: 'pq-signature' };
  }
  return { kind: 'ok' };
}
