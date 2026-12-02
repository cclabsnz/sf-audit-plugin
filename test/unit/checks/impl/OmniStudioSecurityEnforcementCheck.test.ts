import { jest } from '@jest/globals';
import { OmniStudioSecurityEnforcementCheck } from '../../../../src/checks/impl/OmniStudioSecurityEnforcementCheck.js';
import type { AuditContext } from '@cclabsnz/sf-core';
import type { CheckResult } from '../../../../src/checks/SecurityCheck.js';

const missing = (): Error => Object.assign(new Error("sObject type 'X' is not supported."), { errorCode: 'INVALID_TYPE' });

interface Data {
  oic?: unknown[] | Error;
  components?: boolean;
  namespaces?: string[];
  general?: Record<string, unknown[] | Error>;
  networks?: unknown[] | Error;
}

function makeCtx({ oic = missing(), components = false, namespaces = [], general = {}, networks = [] }: Data): { ctx: AuditContext; query: jest.Mock } {
  const answer = (v: unknown[] | Error) => (v instanceof Error ? Promise.reject(v) : Promise.resolve({ records: v }));
  const query = (jest.fn() as any).mockImplementation((soql: string) => {
    if (/FROM OmniInteractionConfig/.test(soql)) return answer(oic);
    if (/FROM Omni(Process|UiCard) LIMIT 1/.test(soql)) return answer(components ? [{ Id: '0x' }] : []);
    if (/FROM PackageLicense/.test(soql)) return answer(namespaces.map((n) => ({ NamespacePrefix: n })));
    const gs = /FROM (\w+)__GeneralSettings__c/.exec(soql);
    if (gs) return answer(general[gs[1]] ?? missing());
    if (/FROM Network/.test(soql)) return answer(networks);
    return Promise.reject(new Error(`unexpected query: ${soql}`));
  });
  const ctx = {
    soql: { query, queryAll: (soql: string) => query(soql).then((r: any) => r.records) } as any,
    tooling: {} as any,
    rest: {} as any,
    orgInfo: { id: 'o', name: 'n', type: 'DE', isSandbox: false, instance: 'NA1', instanceUrl: 'https://x.my.salesforce.com' },
    cache: {} as any,
  } as any;
  return { ctx, query };
}

const oic = (pairs: Record<string, string>) => Object.entries(pairs).map(([DeveloperName, Value]) => ({ DeveloperName, Value }));
const gs = (ns: string, pairs: Record<string, string>) =>
  Object.entries(pairs).map(([Name, v]) => ({ Name, [`${ns}__Value__c`]: v }));
const ids = (r: CheckResult) => r.findings.map((f) => f.id).sort();
const find = (r: CheckResult, id: string) => r.findings.find((f) => f.id === id);

describe('OmniStudioSecurityEnforcementCheck', () => {
  const check = new OmniStudioSecurityEnforcementCheck();

  it('passes as not in use when there is no OmniStudio at all', async () => {
    const { ctx } = makeCtx({});
    const r = await check.run(ctx);
    expect(ids(r)).toEqual(['omnistudio-not-in-use']);
    expect(r.findings[0].passed).toBe(true);
  });

  it('treats an empty OmniInteractionConfig with no components as not in use', async () => {
    const { ctx } = makeCtx({ oic: [] });
    expect(ids(await check.run(ctx))).toEqual(['omnistudio-not-in-use']);
  });

  it('flags strict and enhanced as not on for a standard runtime org with no settings', async () => {
    const { ctx } = makeCtx({ oic: [], components: true });
    const r = await check.run(ctx);
    expect(ids(r)).toEqual(['omnistudio-enhanced-security-off', 'omnistudio-strict-security-off']);
    const strict = find(r, 'omnistudio-strict-security-off')!;
    expect(strict.riskLevel).toBe('MEDIUM');
    expect(strict.title).toBe('RuntimeStrictSecurity is not turned on');
    expect(strict.detail).toContain("from Spring '27 Salesforce turns it on by default");
    expect(strict.remediation).toContain("OmniStudioAccessGapReportController.generateReport('ALL', null);");
    expect(find(r, 'omnistudio-enhanced-security-off')!.riskLevel).toBe('LOW');
  });

  it('passes with an inventory when both runtime flags are true, whatever their case', async () => {
    const { ctx } = makeCtx({
      oic: oic({ RuntimeStrictSecurity: 'TRUE', RuntimeEnhancedSecurity: ' true ', NamedCredentialCalloutAllowlist: 'Billing_API, Shipping_API' }),
    });
    const r = await check.run(ctx);
    expect(ids(r)).toEqual(['omnistudio-security-enforcement-ok', 'omnistudio-security-settings-inventory']);
    const inv = find(r, 'omnistudio-security-settings-inventory')!;
    expect(inv.detail).toContain('Named Credential callout allowlist: Billing_API, Shipping_API.');
    expect(inv.affectedItems![0]).toMatchObject({ note: 'Omni Interaction Configuration' });
  });

  it('says "set to false" when a runtime flag is explicitly off, and lists where', async () => {
    const { ctx } = makeCtx({ oic: oic({ RuntimeStrictSecurity: 'false', RuntimeEnhancedSecurity: 'true' }) });
    const f = find(await check.run(ctx), 'omnistudio-strict-security-off')!;
    expect(f.title).toBe('RuntimeStrictSecurity is set to false');
    expect(f.affectedItems).toEqual([{ label: 'RuntimeStrictSecurity = false', note: 'Omni Interaction Configuration' }]);
  });

  it('reads the managed package General Settings and flags card data source enforcement turned off as HIGH', async () => {
    const { ctx, query } = makeCtx({
      namespaces: ['vlocity_ins'],
      general: { vlocity_ins: gs('vlocity_ins', { EnforceCardDatasourceSecurity: 'False', RuntimeStrictSecurity: 'true', RuntimeEnhancedSecurity: 'true' }) },
      networks: [{ Id: '0DB', Name: 'Customer Portal' }],
    });
    const r = await check.run(ctx);
    const f = find(r, 'omnistudio-card-datasource-security-off')!;
    expect(f.riskLevel).toBe('HIGH');
    expect(f.affectedItems![0]).toMatchObject({ note: 'vlocity_ins__GeneralSettings__c (General Settings)' });
    // Enforcement is off, so an empty allowlist does not block anything.
    expect(find(r, 'omnistudio-guest-allowlist-empty')).toBeUndefined();
    expect(query.mock.calls.map((c) => c[0] as string).some((q) => /SELECT Name, vlocity_ins__Value__c FROM vlocity_ins__GeneralSettings__c/.test(q))).toBe(true);
  });

  it('flags an empty guest allowlist only when a managed package and a live site are present', async () => {
    const base = { namespaces: ['vlocity_cmt'], general: { vlocity_cmt: gs('vlocity_cmt', { RuntimeStrictSecurity: 'true', RuntimeEnhancedSecurity: 'true' }) } };
    const withSite = await check.run(makeCtx({ ...base, networks: [{ Id: '0DB', Name: 'Partners' }] }).ctx);
    const f = find(withSite, 'omnistudio-guest-allowlist-empty')!;
    expect(f.riskLevel).toBe('LOW');
    expect(f.title).toBe('OmniStudioGuestAllowedObjects is empty while 1 Experience Cloud site(s) are live');
    expect(f.detail).toContain('availability issue, not an exposure');
    expect(find(withSite, 'omnistudio-strict-security-off')).toBeUndefined();

    const noSite = await check.run(makeCtx({ ...base, networks: [] }).ctx);
    expect(find(noSite, 'omnistudio-guest-allowlist-empty')).toBeUndefined();
    const unreadable = await check.run(makeCtx({ ...base, networks: new Error('boom') }).ctx);
    expect(find(unreadable, 'omnistudio-guest-allowlist-empty')).toBeUndefined();
  });

  it('does not flag the allowlist on a standard runtime org with no managed package', async () => {
    const r = await check.run(makeCtx({ oic: [], components: true, networks: [{ Id: '0DB', Name: 'Site' }] }).ctx);
    expect(find(r, 'omnistudio-guest-allowlist-empty')).toBeUndefined();
  });

  it('notes allowlisted objects that are always blocked', async () => {
    const { ctx } = makeCtx({
      namespaces: ['vlocity_cmt'],
      general: { vlocity_cmt: gs('vlocity_cmt', { OmniStudioGuestAllowedObjects: 'Account, profile,Case,ApexClass', RuntimeStrictSecurity: 'true', RuntimeEnhancedSecurity: 'true' }) },
      networks: [{ Id: '0DB', Name: 'Site' }],
    });
    const r = await check.run(ctx);
    const f = find(r, 'omnistudio-guest-allowlist-blocked-entry')!;
    expect(f.riskLevel).toBe('INFO');
    expect(f.affectedItems!.map((i) => i.label)).toEqual(['profile', 'ApexClass']);
    expect(find(r, 'omnistudio-guest-allowlist-empty')).toBeUndefined();
    expect(find(r, 'omnistudio-security-enforcement-ok')!.passed).toBe(true);
  });

  it('flags February 2026 security settings set to false', async () => {
    const { ctx } = makeCtx({
      oic: oic({ RuntimeStrictSecurity: 'true', RuntimeEnhancedSecurity: 'true', ApexClassCheck: 'false', EnableQueryWithFLS: 'FALSE', EnforceDMFLSAndDataEncryption: 'true' }),
    });
    const f = find(await check.run(ctx), 'omnistudio-security-flag-disabled')!;
    expect(f.riskLevel).toBe('MEDIUM');
    expect(f.title).toBe('2 OmniStudio security setting(s) are set to false');
  });

  it('gives the managed package assessment command for each licensed namespace', async () => {
    const { ctx } = makeCtx({ namespaces: ['vlocity_ins'], general: { vlocity_ins: [] } });
    const f = find(await check.run(ctx), 'omnistudio-strict-security-off')!;
    expect(f.remediation).toContain("omnistudiocore.PkgAccessGapReportController.generateReport('vlocity_ins', true, 'ALL', null)");
    expect(f.remediation).toContain("generateReport(null, false, 'ALL', null) on the standard data model");
  });

  it('escapes the setting names it filters on', async () => {
    const { ctx, query } = makeCtx({});
    await check.run(ctx);
    const q = query.mock.calls.map((c) => c[0] as string).find((s) => /OmniInteractionConfig/.test(s))!;
    expect(q).toContain("DeveloperName IN ('RuntimeStrictSecurity', 'RuntimeEnhancedSecurity'");
  });

  it('reports unreadable locations as inconclusive and still evaluates what it read', async () => {
    const denied = Object.assign(new Error('insufficient access'), { errorCode: 'INSUFFICIENT_ACCESS' });
    const { ctx } = makeCtx({ oic: denied, namespaces: ['vlocity_cmt'], general: { vlocity_cmt: [] } });
    const r = await check.run(ctx);
    const inc = find(r, 'omnistudio-security-settings-unreadable')!;
    expect(inc.inconclusive).toBe(true);
    expect(inc.detail).toContain('Omni Interaction Configuration: insufficient access');
    expect(find(r, 'omnistudio-strict-security-off')).toBeDefined();
  });

  it('returns only the inconclusive finding when nothing could be read', async () => {
    const denied = Object.assign(new Error('insufficient access'), { errorCode: 'INSUFFICIENT_ACCESS' });
    const { ctx } = makeCtx({ oic: denied });
    expect(ids(await check.run(ctx))).toEqual(['omnistudio-security-settings-unreadable']);
  });
});
