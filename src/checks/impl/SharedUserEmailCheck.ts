import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../SecurityCheck.js';
import type { Finding } from '../../findings/Finding.js';

/**
 * Active internal users who share an email address, and users whose address is a placeholder.
 *
 * Password resets and verification codes go to the user's email, so one mailbox behind several
 * accounts can reset the password of each of them. Where MFA or SSO is not enforced on those
 * accounts, that is a takeover; where it is, a reset alone does not complete a login. An
 * integration user registered to a person's address is the usual case.
 *
 * Placeholders are skipped in sandboxes, where a refresh appends ".invalid" to every address.
 */

interface EmailGroupRecord {
  Email: string | null;
  users: number;
}

interface UserRecord {
  Username: string;
  Email: string | null;
}

/** Caps the follow-up query's IN list and the affected lists; titles still give the full count. */
const MAX_GROUPS = 100;
const MAX_PLACEHOLDERS = 200;

const soqlString = (s: string): string => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;

export class SharedUserEmailCheck implements SecurityCheck {
  readonly id = 'shared-user-email';
  readonly name = 'Shared and Placeholder User Emails';
  readonly category = 'Identity & Access';
  readonly description =
    'Flags active internal users who share an email address, where one mailbox receives every password reset, and placeholder addresses';

  async run(ctx: AuditContext): Promise<CheckResult> {
    const findings: Finding[] = [];
    const usersUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/ManageUsers/home`;
    const active = "IsActive = true AND UserType = 'Standard'";

    // Errors propagate: CheckEngine labels a rejected query and an access error differently.
    const groups = await ctx.soql.query<EmailGroupRecord>(
      `SELECT Email, COUNT(Id) users
       FROM User
       WHERE ${active}
       GROUP BY Email
       HAVING COUNT(Id) > 1
       ORDER BY COUNT(Id) DESC`
    );
    const allShared = groups.records.filter((g): g is EmailGroupRecord & { Email: string } => Boolean(g.Email));
    const shared = allShared.slice(0, MAX_GROUPS);

    if (shared.length > 0) {
      const members = await ctx.soql.queryAll<UserRecord>(
        `SELECT Username, Email FROM User
         WHERE ${active} AND Email IN (${shared.map((g) => soqlString(g.Email)).join(', ')})`
      );
      const byEmail = new Map<string, string[]>();
      for (const u of members) {
        const key = (u.Email ?? '').toLowerCase();
        byEmail.set(key, [...(byEmail.get(key) ?? []), u.Username]);
      }
      const accounts = allShared.reduce((n, g) => n + g.users, 0);
      const listed = allShared.length > shared.length ? ` The ${shared.length} largest are listed.` : '';
      findings.push({
        id: 'shared-user-email-found',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${allShared.length} email address(es) are shared by ${accounts} active internal users`,
        detail:
          'Password resets and verification codes for each of these accounts go to the same mailbox, so whoever reads it can reset the password of every account behind it. ' +
          `Where MFA or SSO is not enforced on those accounts, that is a takeover.${listed}`,
        remediation:
          'Give each person their own address. Register integration and service users to a monitored team mailbox owned by the integration, not a person, and avoid sharing one address across several of them.',
        affectedItems: shared.map((g) => ({
          label: g.Email,
          url: usersUrl,
          note: `${g.users} users: ${(byEmail.get(g.Email.toLowerCase()) ?? []).join(', ')}`,
        })),
      });
    }

    if (!ctx.orgInfo.isSandbox) {
      const placeholders = await ctx.soql.query<UserRecord>(
        `SELECT Username, Email FROM User
         WHERE ${active} AND (Email LIKE '%.invalid' OR Email LIKE '%@example.com')
         LIMIT ${MAX_PLACEHOLDERS}`
      );
      if (placeholders.records.length > 0) {
        findings.push({
          id: 'shared-user-email-placeholder',
          category: this.category,
          riskLevel: 'LOW',
          title: `${placeholders.records.length >= MAX_PLACEHOLDERS ? 'At least ' : ''}${placeholders.records.length} active internal user(s) have a placeholder email address`,
          detail:
            'An address ending in .invalid or at example.com cannot receive a password reset or a verification code.',
          remediation: 'Set a real, monitored address for each user, or deactivate the account if nobody uses it.',
          affectedItems: placeholders.records.map((u) => ({ label: u.Username, url: usersUrl, note: u.Email ?? '' })),
        });
      }
    }

    if (findings.length === 0) {
      findings.push({
        id: 'shared-user-email-ok',
        category: this.category,
        riskLevel: 'LOW',
        passed: true,
        title: 'Every active internal user has their own email address',
        detail: ctx.orgInfo.isSandbox
          ? 'No two active internal users share an email address. Placeholder addresses were not checked, because a sandbox refresh makes every address end in .invalid.'
          : 'No two active internal users share an email address, and none uses a placeholder address.',
        remediation: 'Keep integration users on their own monitored mailboxes as they are added.',
      });
    }

    return { findings };
  }
}
