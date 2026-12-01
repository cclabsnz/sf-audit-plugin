import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../SecurityCheck.js';
import type { Finding } from '../../findings/Finding.js';

/**
 * Who still signs in through an OAuth flow Salesforce is retiring or has restricted.
 *
 * `oauth-device-and-asset-token-flows` reads the org setting that blocks the username-password
 * flow; it cannot say which integrations use it, and Device Flow is set per app where no metadata
 * exposes it. Usage is in LoginHistory: the flow is recorded in LoginSubType, which is filterable,
 * while Application and Status are groupable only, so both are grouped and never filtered.
 *
 * Status is grouped because a blocked or broken flow still writes a row for every attempt. An app
 * whose attempts all failed is already failing, not at risk, and an org that has blocked the
 * username-password flow must not be told to block it.
 *
 * - On 20 February 2027 Salesforce retires the username-password flow for connected apps and the
 *   user-agent and hybrid user-agent flows. 'OAuth User-Agent with ID Token' is treated as a
 *   user-agent flow (it returns tokens in the URL fragment); the release note does not name it.
 * - Since 30 November 2026 the device flow works only for local external client apps with a
 *   qualifying callback URL. A device login by an app that is also a connected app is the case
 *   that broke; any other app is reported for confirmation, since LoginHistory does not say which
 *   kind of app signed in.
 */

interface FlowUsageRecord {
  Application: string | null;
  LoginSubType: string | null;
  Status: string | null;
  logins: number;
  users: number;
  lastLogin: string | null;
}

interface AppFlow {
  subtype: string;
  ok: number;
  failed: number;
  users: number;
  lastOk: string | null;
}

/** LoginHistory keeps six months; ninety days catches monthly and quarterly jobs. */
const LOOKBACK_DAYS = 90;

const USERNAME_PASSWORD = ['OAuth Username-Password'];
const USER_AGENT = ['OAuth User-Agent', 'OAuth User-Agent for Hybrid Apps', 'OAuth User-Agent with ID Token'];
const DEVICE = ['OAuth Device'];

const RETIREMENT_DATE = '20 February 2027';
const DEVICE_DATE = '30 November 2026';
const NO_APP = '(no application name)';

function describe(f: AppFlow): string {
  const last = f.lastOk ? `, last success ${f.lastOk.slice(0, 10)}` : '';
  return `${f.subtype}: ${f.ok} successful and ${f.failed} failed login(s) by ${f.users} user(s)${last}`;
}

export class OauthRetiringFlowUsageCheck implements SecurityCheck {
  readonly id = 'oauth-retiring-flow-usage';
  readonly name = 'Retiring OAuth Flows in Use';
  readonly category = 'App Security';
  readonly description =
    'Lists the apps that signed in through the OAuth username-password, user-agent or device flows in the last 90 days, from LoginHistory';

  readonly dependsOnCache = ['connectedAppNames'] as const;

  async run(ctx: AuditContext): Promise<CheckResult> {
    const findings: Finding[] = [];
    const usageUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/ConnectedAppsUsage/home`;
    const flows = [...USERNAME_PASSWORD, ...USER_AGENT, ...DEVICE].map((f) => `'${f}'`).join(', ');

    // Errors propagate: CheckEngine labels a rejected query and an access error differently.
    const result = await ctx.soql.query<FlowUsageRecord>(
      `SELECT Application, LoginSubType, Status, COUNT(Id) logins, COUNT_DISTINCT(UserId) users, MAX(LoginTime) lastLogin
       FROM LoginHistory
       WHERE LoginTime = LAST_N_DAYS:${LOOKBACK_DAYS}
         AND LoginSubType IN (${flows})
       GROUP BY Application, LoginSubType, Status`
    );

    // app -> subtype -> success and failure tallies
    const usage = new Map<string, Map<string, AppFlow>>();
    for (const r of result.records) {
      if (!r.LoginSubType) continue;
      const app = r.Application || NO_APP;
      const perApp = usage.get(app) ?? new Map<string, AppFlow>();
      const f = perApp.get(r.LoginSubType) ?? { subtype: r.LoginSubType, ok: 0, failed: 0, users: 0, lastOk: null };
      if (r.Status === 'Success') {
        f.ok += r.logins;
        if (r.lastLogin && (!f.lastOk || r.lastLogin > f.lastOk)) f.lastOk = r.lastLogin;
      } else {
        f.failed += r.logins;
      }
      f.users = Math.max(f.users, r.users);
      perApp.set(r.LoginSubType, f);
      usage.set(app, perApp);
    }

    /** Apps with any login in these flows, and that app's tallies for them. */
    const appsUsing = (subtypes: string[]): Array<[string, AppFlow[]]> =>
      [...usage]
        .map(([app, m]): [string, AppFlow[]] => [app, [...m.values()].filter((f) => subtypes.includes(f.subtype))])
        .filter(([, fs]) => fs.length > 0);
    const succeeded = (fs: AppFlow[]): boolean => fs.some((f) => f.ok > 0);
    const items = (apps: Array<[string, AppFlow[]]>) =>
      apps.map(([app, fs]) => ({ label: app, url: usageUrl, note: fs.map(describe).join('; ') }));

    const up = appsUsing(USERNAME_PASSWORD);
    const ua = appsUsing(USER_AGENT);

    const upOk = up.filter(([, fs]) => succeeded(fs));
    if (upOk.length > 0) {
      findings.push({
        id: 'oauth-username-password-in-use',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${upOk.length} app(s) signed in with the OAuth username-password flow in the last ${LOOKBACK_DAYS} days`,
        detail:
          `Salesforce retires the username-password flow for connected apps on ${RETIREMENT_DATE}, and these apps stop getting tokens then. ` +
          'The flow also sends a raw username and password to the token endpoint, so browser MFA and SSO never apply to it.',
        remediation:
          'Move each integration to the client credentials or JWT bearer flow, then turn on "Block OAuth Username-Password Flows" in OAuth and OpenID Connect Settings.',
        affectedItems: items(upOk),
      });
    }

    const uaOk = ua.filter(([, fs]) => succeeded(fs));
    if (uaOk.length > 0) {
      findings.push({
        id: 'oauth-user-agent-in-use',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${uaOk.length} app(s) signed in with an OAuth user-agent flow in the last ${LOOKBACK_DAYS} days`,
        detail:
          `Salesforce retires the user-agent and hybrid user-agent flows on ${RETIREMENT_DATE}, and these clients stop getting tokens then. ` +
          'They receive the access token in the redirect URL, where browser history, logs and referrers can capture it.',
        remediation: 'Move each client to the web-server flow, or the hybrid web-server flow, with PKCE.',
        affectedItems: items(uaOk),
      });
    }

    const failing = [...up, ...ua].filter(([, fs]) => !succeeded(fs));
    if (failing.length > 0) {
      findings.push({
        id: 'oauth-retiring-flow-failing',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${failing.length} app(s) tried a retiring OAuth flow in the last ${LOOKBACK_DAYS} days and every attempt failed`,
        detail:
          'Something is still calling the username-password or user-agent flow, and none of the attempts succeeded. ' +
          'If the flow is already blocked in your org, this is an integration that broke when it was blocked; otherwise it has failed for another reason.',
        remediation: 'Find the owner of each app and move it to a supported flow, or retire it if nothing needs it.',
        affectedItems: items(failing),
      });
    }

    const device = appsUsing(DEVICE);
    if (device.length > 0) {
      const names = ctx.cache.connectedAppNames;
      if (names === undefined) {
        findings.push({
          id: 'oauth-device-flow-unclassified',
          category: this.category,
          riskLevel: 'INFO',
          inconclusive: true,
          title: `${device.length} app(s) used the OAuth device flow, but the connected app inventory could not be read`,
          detail:
            `Since ${DEVICE_DATE} the device flow works only for local external client apps with a qualifying callback URL. Without the connected app inventory, these apps cannot be told apart.`,
          remediation: 'Re-run with a user that can read connected apps, or check each app in App Manager.',
          affectedItems: items(device),
        });
      } else {
        const connected = new Set(names.map((n) => n.toLowerCase()));
        const onConnectedApp = device.filter(([app]) => connected.has(app.toLowerCase()));
        const other = device.filter(([app]) => !connected.has(app.toLowerCase()));

        if (onConnectedApp.length > 0) {
          findings.push({
            id: 'oauth-device-flow-connected-app',
            category: this.category,
            riskLevel: 'HIGH',
            title: `${onConnectedApp.length} connected app(s) used the OAuth device flow in the last ${LOOKBACK_DAYS} days`,
            detail:
              `Since ${DEVICE_DATE} the device flow works only for local external client apps with a qualifying callback URL, so a connected app can no longer use it. ` +
              'These logins came through apps whose names match connected apps. A local external client app with the same name as a connected app would also match.',
            remediation:
              'Migrate each app to a local external client app (App Manager, Migrate to External Client App) with a qualifying callback URL, then have its devices sign in again.',
            affectedItems: items(onConnectedApp),
          });
        }
        if (other.length > 0) {
          findings.push({
            id: 'oauth-device-flow-unmatched',
            category: this.category,
            riskLevel: 'LOW',
            title: `${other.length} app(s) used the OAuth device flow and are not in the connected app inventory`,
            detail:
              `These apps did not match a connected app by name, so they may be external client apps. Since ${DEVICE_DATE} only a local external client app with a qualifying callback URL can still use the device flow; packaged ones cannot. LoginHistory does not record which kind of app signed in.`,
            remediation:
              'Confirm in App Manager that each is a local external client app with a localhost, custom scheme, My Domain or other qualifying callback URL.',
            affectedItems: items(other),
          });
        }
      }
    }

    if (findings.length === 0) {
      findings.push({
        id: 'oauth-retiring-flow-none',
        category: this.category,
        riskLevel: 'LOW',
        passed: true,
        title: `No sign-ins through retiring OAuth flows in the last ${LOOKBACK_DAYS} days`,
        detail:
          `LoginHistory shows no username-password, user-agent or device flow logins in the last ${LOOKBACK_DAYS} days. A job that runs less often than that would not appear.`,
        remediation:
          'Turn on "Block OAuth Username-Password Flows" in OAuth and OpenID Connect Settings, if it is not on already, so a forgotten integration cannot start using it.',
      });
    }

    return { findings };
  }
}
