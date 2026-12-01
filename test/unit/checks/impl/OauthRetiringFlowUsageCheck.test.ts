import { jest } from '@jest/globals';
import { OauthRetiringFlowUsageCheck } from '../../../../src/checks/impl/OauthRetiringFlowUsageCheck.js';
import type { AuditContext } from '@cclabsnz/sf-core';
import type { CheckResult } from '../../../../src/checks/SecurityCheck.js';

function makeCtx(rows: unknown[] | Error, connectedAppNames: string[] = []): { ctx: AuditContext; query: jest.Mock } {
  const query = (jest.fn() as any).mockImplementation(() =>
    rows instanceof Error ? Promise.reject(rows) : Promise.resolve({ records: rows }),
  );
  const ctx = {
    soql: { query } as any,
    tooling: {} as any,
    rest: {} as any,
    orgInfo: { id: 'o', name: 'n', type: 'DE', isSandbox: false, instance: 'NA1', instanceUrl: 'https://x.my.salesforce.com' },
    cache: { connectedAppNames } as any,
  } as any;
  return { ctx, query };
}

const row = (Application: string | null, LoginSubType: string, Status = 'Success', logins = 3, users = 1, lastLogin = '2026-11-20T01:00:00.000+0000') =>
  ({ Application, LoginSubType, Status, logins, users, lastLogin });
const find = (r: CheckResult, id: string) => r.findings.find((f) => f.id === id);

describe('OauthRetiringFlowUsageCheck', () => {
  const check = new OauthRetiringFlowUsageCheck();

  it('filters on LoginSubType only, and groups by Application and Status', async () => {
    const { ctx, query } = makeCtx([]);
    await check.run(ctx);
    const soql = String(query.mock.calls[0][0]);
    expect(soql).toMatch(/LoginSubType IN \(/);
    expect(soql).toMatch(/GROUP BY Application, LoginSubType, Status/);
    const where = soql.split('WHERE')[1].split('GROUP BY')[0];
    expect(where).not.toMatch(/Application|Status/);
    for (const flow of ['OAuth Username-Password', 'OAuth User-Agent', 'OAuth User-Agent for Hybrid Apps', 'OAuth Device']) {
      expect(soql).toContain(`'${flow}'`);
    }
  });

  it('passes when no retiring flow was used', async () => {
    const { ctx } = makeCtx([]);
    const r = await check.run(ctx);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].id).toBe('oauth-retiring-flow-none');
    expect(r.findings[0].passed).toBe(true);
  });

  it('reports successful username-password and user-agent sign-ins as separate HIGH findings', async () => {
    const { ctx } = makeCtx([
      row('Nightly Loader', 'OAuth Username-Password', 'Success', 40, 1),
      row('Nightly Loader', 'OAuth Username-Password', 'Invalid Password', 2, 1),
      row('Portal SPA', 'OAuth User-Agent', 'Success', 12, 9),
      row('Portal SPA', 'OAuth User-Agent for Hybrid Apps', 'Success', 2, 2),
    ]);
    const r = await check.run(ctx);
    const up = find(r, 'oauth-username-password-in-use')!;
    expect(up.riskLevel).toBe('HIGH');
    expect(up.affectedItems!.map((a) => a.label)).toEqual(['Nightly Loader']);
    expect(up.affectedItems![0].note).toBe('OAuth Username-Password: 40 successful and 2 failed login(s) by 1 user(s), last success 2026-11-20');
    expect(up.detail).toContain('20 February 2027');
    const ua = find(r, 'oauth-user-agent-in-use')!;
    expect(ua.affectedItems!.map((a) => a.label)).toEqual(['Portal SPA']);
    expect(ua.affectedItems![0].note).toContain('OAuth User-Agent for Hybrid Apps');
    expect(find(r, 'oauth-retiring-flow-failing')).toBeUndefined();
  });

  it('reports an app whose attempts all failed as already failing, not as signing in', async () => {
    const { ctx } = makeCtx([row('Old Sync', 'OAuth Username-Password', 'Failed: OAuth Username-Password Flow Blocked', 30, 1, '2026-11-01T00:00:00.000+0000')]);
    const r = await check.run(ctx);
    expect(find(r, 'oauth-username-password-in-use')).toBeUndefined();
    const f = find(r, 'oauth-retiring-flow-failing')!;
    expect(f.riskLevel).toBe('MEDIUM');
    expect(f.affectedItems![0].note).toBe('OAuth Username-Password: 0 successful and 30 failed login(s) by 1 user(s)');
  });

  it('flags device flow on a connected app as HIGH, matching names case-insensitively', async () => {
    const { ctx } = makeCtx([row('Kiosk App', 'OAuth Device')], ['kiosk app']);
    const r = await check.run(ctx);
    const f = find(r, 'oauth-device-flow-connected-app')!;
    expect(f.riskLevel).toBe('HIGH');
    expect(f.detail).toContain('Since 30 November 2026');
    expect(find(r, 'oauth-device-flow-unmatched')).toBeUndefined();
  });

  it('asks for confirmation, at LOW, when a device-flow app is not a known connected app', async () => {
    const { ctx } = makeCtx([row('TV Dashboard', 'OAuth Device')], ['Something Else']);
    const r = await check.run(ctx);
    const f = find(r, 'oauth-device-flow-unmatched')!;
    expect(f.riskLevel).toBe('LOW');
    expect(f.affectedItems![0].label).toBe('TV Dashboard');
  });

  it('is inconclusive about device-flow apps when the connected app inventory is missing', async () => {
    const { ctx } = makeCtx([row('TV Dashboard', 'OAuth Device')]);
    delete (ctx.cache as any).connectedAppNames;
    const r = await check.run(ctx);
    const f = find(r, 'oauth-device-flow-unclassified')!;
    expect(f.inconclusive).toBe(true);
    expect(find(r, 'oauth-device-flow-unmatched')).toBeUndefined();
  });

  it('names logins with no application rather than dropping them', async () => {
    const { ctx } = makeCtx([row(null, 'OAuth Username-Password')]);
    const r = await check.run(ctx);
    expect(find(r, 'oauth-username-password-in-use')!.affectedItems![0].label).toBe('(no application name)');
  });

  it('lets a query error reach CheckEngine, which labels it', async () => {
    const { ctx } = makeCtx(new Error('INSUFFICIENT_ACCESS_OR_READONLY'));
    await expect(check.run(ctx)).rejects.toThrow('INSUFFICIENT_ACCESS_OR_READONLY');
  });
});
