import type { AuditContext } from '@cclabsnz/sf-core';

export interface MockOrg {
  /** Rows by object name, for SOQL and Tooling queries alike. An Error makes that query reject. */
  rows?: Record<string, unknown[] | Error>;
  /** Tooling getRecord results by id. */
  records?: Record<string, Record<string, unknown>>;
  /** REST getRaw bodies by path. */
  raw?: Record<string, string>;
  /** Metadata read results by `${type}:${fullName}`; omit `metadata` entirely for no Metadata API. */
  metadata?: Record<string, unknown>;
  cache?: AuditContext['cache'];
}

/** Every client call, in order, so a test can assert what was (and was not) called. */
export type Call = { client: string; method: string; arg: string };

function objectOf(query: string): string {
  return /\bFROM\s+([A-Za-z0-9_]+)/i.exec(query)?.[1] ?? '';
}

/**
 * A context whose clients answer only reads. Any other property accessed on a client (create,
 * update, deploy …) is recorded and throws, so a test can prove a run made no write.
 */
export function mockCtx(org: MockOrg = {}): { ctx: AuditContext; calls: Call[] } {
  const calls: Call[] = [];
  const query = (client: string) => async (q: string) => {
    calls.push({ client, method: 'query', arg: q });
    const rows = org.rows?.[objectOf(q)];
    if (rows instanceof Error) throw rows;
    return rows ?? [];
  };
  const guard = <T extends object>(client: string, impl: T): T =>
    new Proxy(impl, {
      get(target, prop) {
        if (prop in target) return (target as Record<string | symbol, unknown>)[prop];
        if (typeof prop === 'symbol' || prop === 'then') return undefined;
        return () => {
          calls.push({ client, method: String(prop), arg: '' });
          throw new Error(`unexpected ${client}.${String(prop)}`);
        };
      },
    });
  const ctx = {
    soql: guard('soql', { query: query('soql'), queryAll: query('soql') }),
    tooling: guard('tooling', {
      query: query('tooling'),
      getRecord: async (type: string, id: string) => {
        calls.push({ client: 'tooling', method: 'getRecord', arg: `${type}:${id}` });
        return org.records?.[id] ?? {};
      },
    }),
    rest: guard('rest', {
      get: async () => ({}),
      getRaw: async (p: string) => {
        calls.push({ client: 'rest', method: 'getRaw', arg: p });
        return org.raw?.[p] ?? '';
      },
    }),
    ...(org.metadata
      ? {
          metadata: guard('metadata', {
            read: async (type: string, fullName: string) => {
              calls.push({ client: 'metadata', method: 'read', arg: `${type}:${fullName}` });
              return (org.metadata as Record<string, unknown>)[`${type}:${fullName}`] ?? null;
            },
          }),
        }
      : {}),
    orgInfo: { id: '00Dxx0000000001', name: 'Test Org', type: 'Developer Edition', isSandbox: false, instance: 'NA1', instanceUrl: 'https://test.my.salesforce.com' },
    cache: org.cache ?? {},
  } as unknown as AuditContext;
  return { ctx, calls };
}

export const DAY = 86_400_000;
export const inDays = (days: number) => new Date(Date.now() + days * DAY).toISOString();
