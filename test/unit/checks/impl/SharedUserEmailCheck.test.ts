import { jest } from '@jest/globals';
import { SharedUserEmailCheck } from '../../../../src/checks/impl/SharedUserEmailCheck.js';
import type { AuditContext } from '@cclabsnz/sf-core';
import type { CheckResult } from '../../../../src/checks/SecurityCheck.js';

interface Data { groups?: unknown[]; members?: unknown[]; placeholders?: unknown[]; isSandbox?: boolean }

function makeCtx({ groups = [], members = [], placeholders = [], isSandbox = false }: Data): { ctx: AuditContext; query: jest.Mock } {
  const query = (jest.fn() as any).mockImplementation((soql: string) => {
    if (/GROUP BY Email/.test(soql)) return Promise.resolve({ records: groups });
    if (/Email IN \(/.test(soql)) return Promise.resolve({ records: members });
    if (/LIKE/.test(soql)) return Promise.resolve({ records: placeholders });
    return Promise.reject(new Error(`unexpected query: ${soql}`));
  });
  const ctx = {
    soql: { query, queryAll: (soql: string) => query(soql).then((r: any) => r.records) } as any,
    tooling: {} as any,
    rest: {} as any,
    orgInfo: { id: 'o', name: 'n', type: 'DE', isSandbox, instance: 'NA1', instanceUrl: 'https://x.my.salesforce.com' },
    cache: {} as any,
  } as any;
  return { ctx, query };
}

const find = (r: CheckResult, id: string) => r.findings.find((f) => f.id === id);

describe('SharedUserEmailCheck', () => {
  const check = new SharedUserEmailCheck();

  it('passes when nobody shares an address and none is a placeholder', async () => {
    const { ctx } = makeCtx({});
    const r = await check.run(ctx);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].id).toBe('shared-user-email-ok');
    expect(r.findings[0].passed).toBe(true);
  });

  it('orders the grouped query by size, and reports each shared address with its usernames', async () => {
    const { ctx } = makeCtx({
      groups: [{ Email: 'ops@acme.test', users: 3 }, { Email: 'jo@acme.test', users: 2 }],
      members: [
        { Username: 'ops@acme.test', Email: 'ops@acme.test' },
        { Username: 'int-erp@acme.test', Email: 'OPS@acme.test' },
        { Username: 'int-crm@acme.test', Email: 'ops@acme.test' },
        { Username: 'jo@acme.test', Email: 'jo@acme.test' },
        { Username: 'jo.admin@acme.test', Email: 'jo@acme.test' },
      ],
    });
    const r = await check.run(ctx);
    const f = find(r, 'shared-user-email-found')!;
    expect(f.detail).toContain('Where MFA or SSO is not enforced');
    expect(f.riskLevel).toBe('MEDIUM');
    expect(f.title).toBe('2 email address(es) are shared by 5 active internal users');
    expect(f.affectedItems![0]).toMatchObject({ label: 'ops@acme.test' });
    expect(f.affectedItems![0].note).toBe('3 users: ops@acme.test, int-erp@acme.test, int-crm@acme.test');
  });

  it('escapes quotes and backslashes in the follow-up IN list', async () => {
    const { ctx, query } = makeCtx({ groups: [{ Email: "o'brien\\x@acme.test", users: 2 }] });
    await check.run(ctx);
    const inQuery = query.mock.calls.map((c) => String(c[0])).find((q) => /Email IN \(/.test(q))!;
    expect(inQuery).toContain("'o\\'brien\\\\x@acme.test'");
  });

  it('flags placeholder addresses at LOW in production', async () => {
    const { ctx } = makeCtx({ placeholders: [{ Username: 'old@acme.test', Email: 'old@acme.test.invalid' }] });
    const r = await check.run(ctx);
    const f = find(r, 'shared-user-email-placeholder')!;
    expect(f.riskLevel).toBe('LOW');
    expect(f.affectedItems![0]).toMatchObject({ label: 'old@acme.test', note: 'old@acme.test.invalid' });
  });

  it('skips placeholders in a sandbox, where every address ends in .invalid', async () => {
    const { ctx, query } = makeCtx({ isSandbox: true, placeholders: [{ Username: 'a', Email: 'a.invalid' }] });
    const r = await check.run(ctx);
    expect(query.mock.calls.some((c) => /LIKE/.test(String(c[0])))).toBe(false);
    expect(find(r, 'shared-user-email-ok')!.detail).toContain('sandbox');
  });

  it('counts only active standard users', async () => {
    const { ctx, query } = makeCtx({});
    await check.run(ctx);
    for (const [soql] of query.mock.calls) expect(String(soql)).toContain("IsActive = true AND UserType = 'Standard'");
  });
});
