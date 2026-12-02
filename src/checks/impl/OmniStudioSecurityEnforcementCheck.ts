import type { AuditContext } from '@cclabsnz/sf-core';
import type { SecurityCheck, CheckResult } from '../SecurityCheck.js';
import type { Finding, AffectedItem } from '../../findings/Finding.js';
import { isMissingObjectError } from '../support/missingObject.js';

/**
 * OmniStudio runtime security settings, read from where Salesforce stores them.
 *
 * Standard runtime, and managed package orgs with an OmniStudio licence on the standard data model,
 * keep them as Omni Interaction Configuration records (DeveloperName, Value). Managed package orgs
 * on the custom data model, or without an OmniStudio licence, keep them in the package's General
 * Settings custom setting (Name, <ns>__Value__c). Both are read and merged; which one a runtime
 * honours depends on licence and data model, so a flag counts as on when any location sets it true.
 *
 * RuntimeStrictSecurity and RuntimeEnhancedSecurity are off by default in Winter '27, and Salesforce
 * turns them on by default in Spring '27. EnforceCardDatasourceSecurity is on when absent; Salesforce
 * says not to turn it off, as that makes setup objects queryable by external users. With it on, an
 * empty OmniStudioGuestAllowedObjects list stops guest and community users querying any object
 * through HandleData() and HandleDataCards().
 *
 * The check reads configuration only. Component-level issues are what Salesforce's Component
 * Assessment tool reports, so the remediation points at it rather than re-implementing it.
 */

const MANAGED_NAMESPACES = ['vlocity_cmt', 'vlocity_ins', 'vlocity_ps', 'omnistudio'] as const;

const STRICT = 'RuntimeStrictSecurity';
const ENHANCED = 'RuntimeEnhancedSecurity';
const CARD_DATASOURCE = 'EnforceCardDatasourceSecurity';
const GUEST_ALLOWLIST = 'OmniStudioGuestAllowedObjects';
const NAMED_CREDENTIAL_ALLOWLIST = 'NamedCredentialCalloutAllowlist';
const WEB_ENDPOINT_ALLOWLIST = 'OmnistudioWebEndpointsAllowlist';
/** Turned on by default the week of 2 February 2026. */
const FEB_2026_FLAGS = [
  'ApexClassCheck',
  'EnforceDMFLSAndDataEncryption',
  'EnableQueryWithFLS',
  'AdvancedOmnistudioAccessCheck',
  'ApexClassCheckForIP',
] as const;

const SETTINGS = [
  STRICT, ENHANCED, CARD_DATASOURCE, GUEST_ALLOWLIST, NAMED_CREDENTIAL_ALLOWLIST, WEB_ENDPOINT_ALLOWLIST,
  ...FEB_2026_FLAGS,
] as const;

/** Blocked for external users even when allowlisted. */
const ALWAYS_BLOCKED = [
  'ApexClass', 'ApexTrigger', 'ApexPage', 'ApexComponent', 'AuthProvider', 'ConnectedApplication',
  'Certificate', 'NamedCredential', 'PermissionSet', 'PermissionSetAssignment', 'Profile', 'SetupEntityAccess',
];

const OIC = 'Omni Interaction Configuration';
const SPRING_27_DATES =
  'Salesforce lists tentative Spring \'27 dates of 8 January 2027 for preview sandboxes, then 15 January, 5 February and 19 February 2027 by release group.';

const soqlString = (s: string): string => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
const settingList = SETTINGS.map(soqlString).join(', ');

interface Setting {
  name: string;
  value: string;
  location: string;
}

interface OicRecord {
  DeveloperName: string;
  Value: string | null;
}

interface PackageLicenseRecord {
  NamespacePrefix: string;
}

interface NetworkRecord {
  Id: string;
  Name: string;
}

const norm = (v: string): string => v.trim().toLowerCase();
const listOf = (v: string | undefined): string[] =>
  (v ?? '').split(',').map((s) => s.trim()).filter(Boolean);

export class OmniStudioSecurityEnforcementCheck implements SecurityCheck {
  readonly id = 'omnistudio-security-enforcement';
  readonly name = 'OmniStudio Security Enforcement';
  readonly category = 'Access Control';
  readonly description =
    "Reads the OmniStudio runtime security settings: the strict and enhanced checks Salesforce turns on in Spring '27, the guest query allowlist, and flags turned off";

  async run(ctx: AuditContext): Promise<CheckResult> {
    const findings: Finding[] = [];
    const settings: Setting[] = [];
    const unreadable: string[] = [];
    const customSettingsUrl = `${ctx.orgInfo.instanceUrl}/lightning/setup/CustomSettings/home`;

    // Standard runtime, and managed package on the standard data model.
    let standardRuntime = false;
    try {
      const rows = await ctx.soql.queryAll<OicRecord>(
        `SELECT DeveloperName, Value FROM OmniInteractionConfig WHERE DeveloperName IN (${settingList})`
      );
      for (const r of rows) settings.push({ name: r.DeveloperName, value: r.Value ?? '', location: OIC });
      standardRuntime = rows.length > 0;
    } catch (err) {
      if (!isMissingObjectError(err)) unreadable.push(`${OIC}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!standardRuntime) standardRuntime = await this.hasStandardComponents(ctx, unreadable);

    // Managed package namespaces, each with its own General Settings custom setting.
    const namespaces: string[] = [];
    try {
      const rows = await ctx.soql.queryAll<PackageLicenseRecord>(
        `SELECT NamespacePrefix FROM PackageLicense WHERE NamespacePrefix IN (${MANAGED_NAMESPACES.map(soqlString).join(', ')})`
      );
      for (const r of rows) if (!namespaces.includes(r.NamespacePrefix)) namespaces.push(r.NamespacePrefix);
    } catch (err) {
      unreadable.push(`PackageLicense: ${err instanceof Error ? err.message : String(err)}`);
    }
    for (const ns of namespaces) {
      const object = `${ns}__GeneralSettings__c`;
      const valueField = `${ns}__Value__c`;
      try {
        const rows = await ctx.soql.queryAll<Record<string, string | null>>(
          `SELECT Name, ${valueField} FROM ${object} WHERE Name IN (${settingList})`
        );
        for (const r of rows) {
          settings.push({ name: r.Name ?? '', value: r[valueField] ?? '', location: `${object} (General Settings)` });
        }
      } catch (err) {
        if (!isMissingObjectError(err)) unreadable.push(`${object}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (unreadable.length > 0) {
      findings.push({
        id: 'omnistudio-security-settings-unreadable',
        category: this.category,
        riskLevel: 'INFO',
        inconclusive: true,
        title: 'Some OmniStudio security settings could not be read',
        detail:
          'The findings below cover only the locations that could be read. ' + unreadable.join(' '),
        remediation: 'Give the audit user read access to these objects, or check the settings in Setup.',
      });
    }

    if (!standardRuntime && namespaces.length === 0) {
      if (unreadable.length === 0) {
        findings.push({
          id: 'omnistudio-not-in-use',
          category: this.category,
          riskLevel: 'LOW',
          passed: true,
          title: 'No OmniStudio components or OmniStudio managed package found',
          detail:
            `No ${OIC} security settings, Omniscripts, Integration Procedures or Flexcards on the standard objects, and no ${MANAGED_NAMESPACES.join(', ')} package licence were found.`,
          remediation: 'No action required unless OmniStudio is added to this org.',
        });
      }
      return { findings };
    }

    const byName = (name: string): Setting[] => settings.filter((s) => s.name.toLowerCase() === name.toLowerCase());
    const isTrue = (name: string): boolean => byName(name).some((s) => norm(s.value) === 'true');
    const setFalse = (name: string): Setting[] => byName(name).filter((s) => norm(s.value) === 'false');
    const item = (s: Setting): AffectedItem => ({
      label: `${s.name} = ${s.value || '(empty)'}`,
      note: s.location,
      ...(s.location === OIC ? {} : { url: customSettingsUrl }),
    });
    const assessment = this.assessmentCommands(namespaces);

    const cardOff = setFalse(CARD_DATASOURCE);
    if (cardOff.length > 0) {
      findings.push({
        id: 'omnistudio-card-datasource-security-off',
        category: this.category,
        riskLevel: 'HIGH',
        title: `${CARD_DATASOURCE} is set to false`,
        detail:
          'This turns off the check that limits the Flexcard data source SOQL and SOSL queries of guest and community users to the objects on the OmniStudio guest allowlist. ' +
          'Salesforce\'s guidance is not to turn it off, because doing so makes setup objects accessible to external users.',
        remediation:
          `Set ${CARD_DATASOURCE} to true, or delete the record (enforcement is on when the setting is absent), then add the objects your site components query to ${GUEST_ALLOWLIST}.`,
        affectedItems: cardOff.map(item),
      });
    }

    const guestEntries = byName(GUEST_ALLOWLIST).flatMap((s) => listOf(s.value));
    if (namespaces.length > 0 && cardOff.length === 0 && guestEntries.length === 0) {
      const sites = await this.liveSites(ctx);
      if (sites && sites.length > 0) {
        findings.push({
          id: 'omnistudio-guest-allowlist-empty',
          category: this.category,
          riskLevel: 'LOW',
          title: `${GUEST_ALLOWLIST} is empty while ${sites.length} Experience Cloud site(s) are live`,
          detail:
            'With card data source enforcement on and no objects on the allowlist, guest and authenticated community or portal users cannot query any object through the OmniStudio HandleData() and HandleDataCards() methods. ' +
            'Flexcards, Vlocity Cards, custom components and Industries features on Experience Cloud Aura sites that load data this way show no records to those users. Data Mappers, Integration Procedures, Apex Remote actions and REST data sources are not affected. This is an availability issue, not an exposure.',
          remediation:
            `Add the API name of every object the site components query to ${GUEST_ALLOWLIST}, comma-separated, including objects reached through relationship fields, child subqueries and SOSL RETURNING clauses. ` +
            'Allowed queries run in user mode, so also grant the guest and community profiles Read access to those objects and fields.',
          affectedItems: sites.map((s) => ({ label: s.Name, url: `${ctx.orgInfo.instanceUrl}/lightning/setup/SetupNetworks/home` })),
        });
      }
    }

    const blocked = guestEntries.filter((e) => ALWAYS_BLOCKED.some((b) => b.toLowerCase() === e.toLowerCase()));
    if (blocked.length > 0) {
      findings.push({
        id: 'omnistudio-guest-allowlist-blocked-entry',
        category: this.category,
        riskLevel: 'INFO',
        title: `${GUEST_ALLOWLIST} lists ${blocked.length} object(s) that are always blocked`,
        detail:
          'OmniStudio blocks these security and code objects for external users even when they are on the allowlist, so these entries have no effect.',
        remediation: 'Remove the entries, and load that data another way if a site component depends on it.',
        affectedItems: blocked.map((b) => ({ label: b })),
      });
    }

    if (!isTrue(STRICT)) {
      const off = setFalse(STRICT);
      findings.push({
        id: 'omnistudio-strict-security-off',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: off.length > 0 ? `${STRICT} is set to false` : `${STRICT} is not turned on`,
        detail:
          'The strict checks apply object access, field-level security, record sharing and required-permission checks across Omniscripts, Flexcards, Integration Procedures and Data Mappers, and restrict callouts to approved hosts and Named Credentials. ' +
          `Until your Spring '27 upgrade it stays off; from Spring '27 Salesforce turns it on by default. ${SPRING_27_DATES} ` +
          'Components that rely on the current behaviour can stop working when it turns on.',
        remediation:
          `In a sandbox, set ${STRICT} to true, run the OmniStudio Component Assessment tool (${assessment}) with sf apex run --file <file>.apex, fix what the emailed report lists, test as internal, Experience Cloud and guest users, then turn it on in production. ` +
          'The tool does not scan custom Apex, Lightning web components or Visualforce that call OmniStudio, so review those separately.',
        affectedItems: off.map(item),
      });
    }

    if (!isTrue(ENHANCED)) {
      const off = setFalse(ENHANCED);
      findings.push({
        id: 'omnistudio-enhanced-security-off',
        category: this.category,
        riskLevel: 'LOW',
        title: off.length > 0 ? `${ENHANCED} is set to false` : `${ENHANCED} is not turned on`,
        detail:
          'The enhanced checks validate the queries and input OmniStudio components use, check access when components read OmniStudio definitions, and tighten callouts and where session tokens and browser messages go. ' +
          `Salesforce turns them on by default in Spring '27 and describes them as unlikely to change how correctly configured components behave.`,
        remediation: `Set ${ENHANCED} to true in a sandbox, run a quick test of your components, then turn it on in production.`,
        affectedItems: off.map(item),
      });
    }

    const disabled = FEB_2026_FLAGS.flatMap((f) => setFalse(f));
    if (disabled.length > 0) {
      findings.push({
        id: 'omnistudio-security-flag-disabled',
        category: this.category,
        riskLevel: 'MEDIUM',
        title: `${disabled.length} OmniStudio security setting(s) are set to false`,
        detail:
          'Salesforce turned these checks on by default in February 2026: Apex class access for remote actions, object and field-level security in Data Mappers and Flexcard queries, and the advanced access check. A false value turns the check off.',
        remediation: 'Give users the object, field and Apex class access the components need, then set each setting to true or delete the record.',
        affectedItems: disabled.map(item),
      });
    }

    if (settings.length > 0) {
      const ncList = byName(NAMED_CREDENTIAL_ALLOWLIST).flatMap((s) => listOf(s.value));
      const webList = byName(WEB_ENDPOINT_ALLOWLIST).flatMap((s) => listOf(s.value));
      findings.push({
        id: 'omnistudio-security-settings-inventory',
        category: this.category,
        riskLevel: 'INFO',
        title: `${settings.length} OmniStudio security setting(s) found`,
        detail:
          `Named Credential callout allowlist: ${ncList.length > 0 ? ncList.join(', ') : 'none'}. ` +
          `Web endpoint allowlist: ${webList.length > 0 ? webList.join(', ') : 'none'}. ` +
          `Guest allowed objects: ${guestEntries.length > 0 ? guestEntries.join(', ') : 'none'}.`,
        remediation: 'Review the allowlists against the Named Credentials, hosts and objects your components actually use.',
        affectedItems: settings.map(item),
      });
    }

    const issues = findings.some((f) => !f.passed && !f.inconclusive && f.riskLevel !== 'INFO');
    if (!issues) {
      findings.push({
        id: 'omnistudio-security-enforcement-ok',
        category: this.category,
        riskLevel: 'LOW',
        passed: true,
        title: 'OmniStudio strict and enhanced security checks are on',
        detail: 'RuntimeStrictSecurity and RuntimeEnhancedSecurity are set to true, and no OmniStudio security setting is set to false.',
        remediation: 'Keep the settings on, and rerun the Component Assessment tool after changing components.',
      });
    }

    return { findings };
  }

  /** True when Omniscripts, Integration Procedures or Flexcards exist on the standard objects. */
  private async hasStandardComponents(ctx: AuditContext, unreadable: string[]): Promise<boolean> {
    for (const object of ['OmniProcess', 'OmniUiCard']) {
      try {
        const rows = await ctx.soql.query<{ Id: string }>(`SELECT Id FROM ${object} LIMIT 1`);
        if (rows.records.length > 0) return true;
      } catch (err) {
        if (!isMissingObjectError(err)) unreadable.push(`${object}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return false;
  }

  /** Live Experience Cloud sites, or null when Network cannot be read. */
  private async liveSites(ctx: AuditContext): Promise<NetworkRecord[] | null> {
    try {
      return await ctx.soql.queryAll<NetworkRecord>("SELECT Id, Name FROM Network WHERE Status = 'Live'");
    } catch (err) {
      return isMissingObjectError(err) ? [] : null;
    }
  }

  /** The Component Assessment call for each runtime: managed package when a namespace is licensed. */
  private assessmentCommands(namespaces: string[]): string {
    if (namespaces.length === 0) {
      return "omnistudiocore.OmniStudioAccessGapReportController.generateReport('ALL', null);";
    }
    const custom = namespaces.map((ns) => `generateReport('${ns}', true, 'ALL', null)`).join(' or ');
    return `omnistudiocore.PkgAccessGapReportController.${custom} on the custom data model, or generateReport(null, false, 'ALL', null) on the standard data model`;
  }
}
