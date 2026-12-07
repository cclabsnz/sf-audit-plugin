// IST visible rule test for spec/live-org-queries.md RULE-063 (INT-010, MN-050, MN-051).
// Runs every registered check, in registry order, against a context that rejects any query the
// captured Developer Edition schema would reject. Mocked responses alone never fail a bad query.
import { CHECKS as SECURITY_CHECKS } from '../../../src/checks/registry.js';
import { PQ_CHECKS } from '../../../src/pq/registry.js';
import { schemaCtx, validate, type Violation } from './support/schemaCtx.js';

// The post-quantum checks query the same org and are held to the same schema.
const CHECKS = [...SECURITY_CHECKS, ...PQ_CHECKS];
const byCheck = new Map<string, Violation[]>();

beforeAll(async () => {
  const { ctx, violations } = schemaCtx();
  for (const check of CHECKS) {
    const before = violations.length;
    try {
      await check.run(ctx);
    } catch {
      // A thrown error is the engine's to report; the recorded violations are what matter here.
    }
    byCheck.set(check.id, violations.slice(before));
  }
}, 60_000);

describe('RULE-063 checks query only what the org schema has, through the API that serves it', () => {
  it.each(CHECKS.map((c) => [c.id]))('%s', (id) => {
    const found = (byCheck.get(id) ?? []).map((v) => `${v.api}: ${v.error}  <-  ${v.query.slice(0, 160)}`);
    expect(found).toEqual([]);
  });
});

describe('the schema validator itself', () => {
  const rejects = (api: 'soql' | 'tooling', q: string, msg: RegExp) => expect(() => validate(api, q)).toThrow(msg);

  it('rejects an object on the wrong API', () => rejects('soql', 'SELECT Id FROM TraceFlag', /not supported/));
  it('rejects a missing field', () => rejects('soql', 'SELECT Id, Username FROM LoginHistory', /No such column 'Username'/));
  it('rejects an unfilterable filter', () => rejects('soql', "SELECT Id FROM LoginHistory WHERE Status = 'Success'", /can not be filtered/));
  it('rejects the reserved alias expr0', () => rejects('soql', 'SELECT COUNT(Id) expr0 FROM User', /alias is reserved/));
  it('rejects aliasing a plain field', () =>
    rejects('tooling', 'SELECT QualifiedApiName field FROM FieldDefinition', /only aggregate expressions/));
  it('rejects aggregating a non-aggregatable field', () =>
    rejects('tooling', 'SELECT COUNT(Id) c FROM FieldDefinition', /does not support aggregate/));
  it('rejects a bad field inside a semi-join', () =>
    rejects('soql', 'SELECT Id FROM User WHERE Id IN (SELECT UserId FROM UserLogin WHERE Nope = true)', /No such column 'Nope'/));
  it('rejects a bad field behind a relationship', () =>
    rejects('soql', 'SELECT Assignee.Username, PermissionSet.PermissionsNope FROM PermissionSetAssignment', /No such column 'PermissionsNope' on entity 'PermissionSet'/));
  it('rejects a bad relationship filter', () =>
    rejects('soql', 'SELECT Id FROM PermissionSetAssignment WHERE PermissionSet.PermissionsNope = true', /PermissionsNope/));
  it('rejects an unknown relationship', () =>
    rejects('soql', 'SELECT Nobody.Name FROM PermissionSetAssignment', /Didn't understand relationship 'Nobody'/));
  it('rejects a picklist value the platform never writes', () =>
    rejects('soql', "SELECT COUNT() FROM AccountShare WHERE RowCause = 'SharingRule'", /'SharingRule' is not a value of picklist AccountShare.RowCause/));
  it('rejects one inside an IN list', () =>
    rejects('soql', "SELECT Id FROM CaseShare WHERE RowCause IN ('Rule', 'SharingRule')", /'SharingRule'/));
  // LIKE on a picklist is accepted by the org too; a pattern no value fits matches nothing.
  it('rejects a LIKE pattern no picklist value fits', () =>
    rejects('soql', "SELECT Application FROM LoginHistory WHERE LoginType LIKE 'OAuth%'", /'OAuth%' matches no value of picklist LoginHistory.LoginType/));
  it('accepts a LIKE pattern some picklist value fits, in any case, with % and _', () => {
    expect(() => validate('soql', "SELECT Id FROM LoginHistory WHERE LoginSubType LIKE 'oauth%'")).not.toThrow();
    expect(() => validate('soql', "SELECT Id FROM LoginHistory WHERE LoginType LIKE 'Remote Access _.0'")).not.toThrow();
  });
  it('treats an escaped % or _ in a LIKE pattern as a literal character', () => {
    expect(() => validate('soql', "SELECT Id FROM LoginHistory WHERE LoginSubType LIKE 'OAuth Web%'")).not.toThrow();
    rejects('soql', "SELECT Id FROM LoginHistory WHERE LoginSubType LIKE 'OAuth\\_Web%'", /matches no value/);
    rejects('soql', "SELECT Id FROM LoginHistory WHERE LoginType LIKE 'Remote Access 2\\%'", /matches no value/);
  });
  it('accepts picklist values in any case, and values seen live that describe omits, through a path', () => {
    expect(() => validate('soql', "SELECT Id FROM AccountShare WHERE RowCause = 'guestrule'")).not.toThrow();
    expect(() => validate('soql', "SELECT Id FROM GroupMember WHERE Group.Type = 'GuestUserGroup'")).not.toThrow();
  });
  it('rejects an unknown value behind a relationship path', () =>
    rejects('soql', "SELECT Id FROM GroupMember WHERE Group.Type = 'AllInternal'", /'AllInternal' is not a value/));
  // Custom and namespaced values are not in the snapshot, so they are not judged.
  it('does not judge a custom or namespaced value, and does judge a standard one, on the same picklist', () => {
    expect(() => validate('soql', "SELECT Id FROM ObjectPermissions WHERE SobjectType = 'Application__c'")).not.toThrow();
    rejects('soql', "SELECT Id FROM ObjectPermissions WHERE SobjectType = 'User'", /'User' is not a value of picklist ObjectPermissions.SobjectType/);
  });
  it('accepts real picklist values', () =>
    expect(() => validate('soql', "SELECT COUNT() FROM AccountShare WHERE RowCause IN ('Rule', 'GuestRule', 'GuestParentImplicit') AND RowCause != 'Owner'")).not.toThrow());
  it('accepts a valid multi-hop path', () =>
    expect(() => validate('soql', "SELECT Assignee.Profile.Name FROM PermissionSetAssignment WHERE Assignee.IsActive = true")).not.toThrow());
  it('accepts a valid query', () =>
    expect(() =>
      validate('soql', "SELECT Id, UserId, LoginTime FROM LoginHistory WHERE LoginTime > LAST_N_DAYS:30 AND LoginType = 'Application' LIMIT 5"),
    ).not.toThrow());
});
