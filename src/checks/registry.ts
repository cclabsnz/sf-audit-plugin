import type { SecurityCheck } from './SecurityCheck.js';
import { HealthCheckCheck } from './impl/HealthCheckCheck.js';
import { UsersAndAdminsCheck } from './impl/UsersAndAdminsCheck.js';
import { PermissionsCheck } from './impl/PermissionsCheck.js';
import { LoginSessionCheck } from './impl/LoginSessionCheck.js';
import { ConnectedAppsCheck } from './impl/ConnectedAppsCheck.js';
import { SharingModelCheck } from './impl/SharingModelCheck.js';
import { ApiLimitsCheck } from './impl/ApiLimitsCheck.js';
import { AuditTrailCheck } from './impl/AuditTrailCheck.js';
import { InactiveUsersCheck } from './impl/InactiveUsersCheck.js';
import { PasswordSessionPolicyCheck } from './impl/PasswordSessionPolicyCheck.js';
import { IpRestrictionsCheck } from './impl/IpRestrictionsCheck.js';
import { GuestUserAccessCheck } from './impl/GuestUserAccessCheck.js';
import { RemoteSitesCheck } from './impl/RemoteSitesCheck.js';
import { CspTrustedSitesCheck } from './impl/CspTrustedSitesCheck.js';
import { NamedCredentialsCheck } from './impl/NamedCredentialsCheck.js';
import { HardcodedCredentialsCheck } from './impl/HardcodedCredentialsCheck.js';
import { ApexSharingCheck } from './impl/ApexSharingCheck.js';
import { FlowsWithoutSharingCheck } from './impl/FlowsWithoutSharingCheck.js';
import { PublicGroupSharingCheck } from './impl/PublicGroupSharingCheck.js';
import { FieldLevelSecurityCheck } from './impl/FieldLevelSecurityCheck.js';
import { ScheduledApexCheck } from './impl/ScheduledApexCheck.js';
import { CodeSecurityCheck } from './impl/CodeSecurityCheck.js';
import { CustomSettingsCheck } from './impl/CustomSettingsCheck.js';
// Net-new SBS checks
import { StandardProfilesCheck } from './impl/StandardProfilesCheck.js';
import { SsoEnforcementCheck } from './impl/SsoEnforcementCheck.js';
import { MfaEnforcementCheck } from './impl/MfaEnforcementCheck.js';
import { ApiClientPermissionCheck } from './impl/ApiClientPermissionCheck.js';
import { SoapLoginApiAuthCheck } from './impl/SoapLoginApiAuthCheck.js';
import { IntegrationUsersCheck } from './impl/IntegrationUsersCheck.js';
import { IntegrationLeastPrivilegeCheck } from './impl/IntegrationLeastPrivilegeCheck.js';
import { ContentLinksCheck } from './impl/ContentLinksCheck.js';
import { FieldHistoryTrackingCheck } from './impl/FieldHistoryTrackingCheck.js';
import { DataClassificationCheck } from './impl/DataClassificationCheck.js';
import { DeploymentIdentityCheck } from './impl/DeploymentIdentityCheck.js';
import { ApexLoggingCheck } from './impl/ApexLoggingCheck.js';
import { EventMonitoringCheck } from './impl/EventMonitoringCheck.js';
import { SiemIntegrationCheck } from './impl/SiemIntegrationCheck.js';
// Additional security checks + recent Salesforce security improvements
import { ApexCrudFLSCheck } from './impl/ApexCrudFLSCheck.js';
import { ApexRestEndpointCheck } from './impl/ApexRestEndpointCheck.js';
import { VisualforceXssCheck } from './impl/VisualforceXssCheck.js';
import { LightningMessageChannelCheck } from './impl/LightningMessageChannelCheck.js';
import { CertificateExpiryCheck } from './impl/CertificateExpiryCheck.js';
import { InstalledPackagesCheck } from './impl/InstalledPackagesCheck.js';
import { TrustedIPRangesCheck } from './impl/TrustedIPRangesCheck.js';
import { AnonymousApexAuditCheck } from './impl/AnonymousApexAuditCheck.js';
import { DebugLogAccessCheck } from './impl/DebugLogAccessCheck.js';
import { ConnectedAppInactivityCheck } from './impl/ConnectedAppInactivityCheck.js';
import { OauthRetiringFlowUsageCheck } from './impl/OauthRetiringFlowUsageCheck.js';
import { SharedUserEmailCheck } from './impl/SharedUserEmailCheck.js';
import { OauthTokenInventoryCheck } from './impl/OauthTokenInventoryCheck.js';
import { MyDomainLoginPolicyCheck } from './impl/MyDomainLoginPolicyCheck.js';
import { InternalUserMfaCheck } from './impl/InternalUserMfaCheck.js';
import { MfaRegistrationCheck } from './impl/MfaRegistrationCheck.js';
import { MfaMethodStrengthCheck } from './impl/MfaMethodStrengthCheck.js';
import { HighAssuranceSessionCheck } from './impl/HighAssuranceSessionCheck.js';
import { EnhancedDomainsCheck } from './impl/EnhancedDomainsCheck.js';
import { ReleaseUpdatesCheck } from './impl/ReleaseUpdatesCheck.js';
import { LegacyApiVersionCheck } from './impl/LegacyApiVersionCheck.js';
import { ConnectedAppScopeCheck } from './impl/ConnectedAppScopeCheck.js';
import { TransactionSecurityPolicyCheck } from './impl/TransactionSecurityPolicyCheck.js';
import { FailedLoginCheck } from './impl/FailedLoginCheck.js';
import { ExperienceCloudSiteCheck } from './impl/ExperienceCloudSiteCheck.js';
import { OmniStudioSecurityEnforcementCheck } from './impl/OmniStudioSecurityEnforcementCheck.js';
import { CustomLabelsCredentialCheck } from './impl/CustomLabelsCredentialCheck.js';
import { ReportFolderAccessCheck } from './impl/ReportFolderAccessCheck.js';
// Attack-chain ingredient checks
import { EscalationPermsCheck } from './impl/EscalationPermsCheck.js';
import { CorsAllowlistCheck } from './impl/CorsAllowlistCheck.js';
import { GuestExecutableApexCheck } from './impl/GuestExecutableApexCheck.js';
// External-surface checks (no cache deps)
import { EmailSecurityCheck } from './impl/EmailSecurityCheck.js';
import { OutboundMessagesCheck } from './impl/OutboundMessagesCheck.js';
import { PublicContentExposureCheck } from './impl/PublicContentExposureCheck.js';
import { GuestObjectExposureCheck } from './impl/GuestObjectExposureCheck.js';
import { GuestSiteOptionsCheck } from './impl/GuestSiteOptionsCheck.js';
import { GuestRecordAccessPolicyCheck } from './impl/GuestRecordAccessPolicyCheck.js';
import { GuestTrafficAnomalyCheck } from './impl/GuestTrafficAnomalyCheck.js';
import { ThreatDetectionCheck } from './impl/ThreatDetectionCheck.js';
// Org-surface hardening checks (no cache deps)
import { LoginAccessPolicyCheck } from './impl/LoginAccessPolicyCheck.js';
import { DataExportAccessCheck } from './impl/DataExportAccessCheck.js';
import { ClassicSitesCheck } from './impl/ClassicSitesCheck.js';
import { AuthProvidersCheck } from './impl/AuthProvidersCheck.js';
import { GuestApiAccessCheck } from './impl/GuestApiAccessCheck.js';
import { GuestUserVisibilityCheck } from './impl/GuestUserVisibilityCheck.js';
import { ExternalCredentialsCheck } from './impl/ExternalCredentialsCheck.js';
import { LoginAnomalyCheck } from './impl/LoginAnomalyCheck.js';
import { SessionHardeningCheck } from './impl/SessionHardeningCheck.js';
import { EncryptionCoverageCheck } from './impl/EncryptionCoverageCheck.js';
import { ExperienceCspCheck } from './impl/ExperienceCspCheck.js';
import { SandboxDataMaskingCheck } from './impl/SandboxDataMaskingCheck.js';
// Access-control depth: effective-permission resolution + combination analysis
import { PrivilegedAccessCheck } from './impl/PrivilegedAccessCheck.js';
import { SeparationOfDutiesCheck } from './impl/SeparationOfDutiesCheck.js';
// AI & Agents — Agentforce / GenAI checks (v1.5). AgentInventoryCheck is the single point
// of agent queries; the dependent checks (Phase 2) read the cache keys it populates.
import { AgentInventoryCheck } from './impl/AgentInventoryCheck.js';
import { AgentUserPrivilegeCheck } from './impl/AgentUserPrivilegeCheck.js';
import { AgentActionSurfaceCheck } from './impl/AgentActionSurfaceCheck.js';
import { AgentChannelExposureCheck } from './impl/AgentChannelExposureCheck.js';
import { AgentMonitoringCoverageCheck } from './impl/AgentMonitoringCoverageCheck.js';
import { AgentQueryReachCheck } from './impl/AgentQueryReachCheck.js';
import { AgentOutboundActionsCheck } from './impl/AgentOutboundActionsCheck.js';
import { TrustedUrlHygieneCheck } from './impl/TrustedUrlHygieneCheck.js';
// 14 New Checks & Attack Chains
import { GenAiPromptTemplateGroundingCheck } from './impl/GenAiPromptTemplateGroundingCheck.js';
import { DataCloudDataSpaceIsolationCheck } from './impl/DataCloudDataSpaceIsolationCheck.js';
import { PlatformEventSubscriberContextCheck } from './impl/PlatformEventSubscriberContextCheck.js';
import { FlowHttpCalloutCredentialBypassCheck } from './impl/FlowHttpCalloutCredentialBypassCheck.js';
import { OauthDeviceAndAssetTokenFlowsCheck } from './impl/OauthDeviceAndAssetTokenFlowsCheck.js';
import { DelegatedAuthenticationExposureCheck } from './impl/DelegatedAuthenticationExposureCheck.js';
import { DelegatedAdministrationGroupsCheck } from './impl/DelegatedAdministrationGroupsCheck.js';
import { AuthProviderRegistrationHandlerCheck } from './impl/AuthProviderRegistrationHandlerCheck.js';
import { InboundEmailHandlerExposureCheck } from './impl/InboundEmailHandlerExposureCheck.js';
import { OrgWideEmailSpoofingCheck } from './impl/OrgWideEmailSpoofingCheck.js';
import { ExternalAccountHierarchyExposureCheck } from './impl/ExternalAccountHierarchyExposureCheck.js';
import { RestrictionRulesIntegrityCheck } from './impl/RestrictionRulesIntegrityCheck.js';
import { PackagePostInstallSupplyChainCheck } from './impl/PackagePostInstallSupplyChainCheck.js';
import { ShieldTenantSecretLifecycleCheck } from './impl/ShieldTenantSecretLifecycleCheck.js';

// Order matters: a check's dependsOnCache must be satisfied by a preceding check's populatesCache.
// CheckEngine.validateCacheOrdering() enforces this at startup.
export const CHECKS: SecurityCheck[] = [
  new HealthCheckCheck(),          // writes: healthCheckRisks, healthCloudInstalled
  new UsersAndAdminsCheck(),       // no cache deps
  new PermissionsCheck(),          // no cache deps
  new LoginSessionCheck(),         // no cache deps
  new ConnectedAppsCheck(),        // writes: connectedAppNames
  new SharingModelCheck(),         // no deps
  new ApiLimitsCheck(),            // no deps
  new AuditTrailCheck(),           // no deps
  new InactiveUsersCheck(),        // no deps
  new SharedUserEmailCheck(),      // no deps; SOQL: User
  new PasswordSessionPolicyCheck(), // reads: healthCheckRisks
  new IpRestrictionsCheck(),       // no deps
  new GuestUserAccessCheck(),      // reads: healthCloudInstalled
  new RemoteSitesCheck(),          // writes: remoteSiteUrls
  new CspTrustedSitesCheck(),      // no deps
  new NamedCredentialsCheck(),     // writes: namedCredentialEndpoints
  new HardcodedCredentialsCheck(), // reads: namedCredentialEndpoints, remoteSiteUrls; writes: apexBodies
  new ApexSharingCheck(),          // reads: apexBodies
  new FlowsWithoutSharingCheck(),  // no deps
  new PublicGroupSharingCheck(),   // reads: healthCloudInstalled
  new FieldLevelSecurityCheck(),   // no deps
  new ScheduledApexCheck(),        // writes: scheduledApexClassNames
  new CodeSecurityCheck(),         // reads: apexBodies
  new CustomSettingsCheck(),       // no deps
  // SBS gap checks — no cache deps
  new StandardProfilesCheck(),     // SBS-ACS-005
  new SsoEnforcementCheck(),       // SBS-AUTH-001/002
  new MfaEnforcementCheck(),       // SBS-AUTH-004 (portal users)
  new ApiClientPermissionCheck(),  // SBS-ACS-006
  new SoapLoginApiAuthCheck(),   // Winter '27 SOAP login() readiness; distinct from Use Any API Client above
  new IntegrationUsersCheck(),     // SBS-ACS-007/008/009
  new IntegrationLeastPrivilegeCheck(),   // permissions integration accounts hold and do not use
  new ContentLinksCheck(),         // SBS-FILE-001/002/003
  new FieldHistoryTrackingCheck(), // SBS-DATA-004
  new DataClassificationCheck(),   // SBS-DATA-001/002/003
  // Additional security checks — no cache deps
  new CertificateExpiryCheck(),    // cert store expiry
  new InstalledPackagesCheck(),    // managed/unmanaged package inventory
  new TrustedIPRangesCheck(),      // MFA-bypass IP ranges
  new AnonymousApexAuditCheck(),   // anonymous Apex in production
  new DebugLogAccessCheck(),       // active debug traces
  new MyDomainLoginPolicyCheck(),  // My Domain + AuthConfig SSO enforcement
  new HighAssuranceSessionCheck(), // connected app session timeout policies
  new EnhancedDomainsCheck(),      // Enhanced Domains URL isolation
  new InternalUserMfaCheck(),      // MFA for all internal standard users
  new ReleaseUpdatesCheck(),              // pending Salesforce release updates
  new LegacyApiVersionCheck(),            // old Apex API versions + SOAP remote sites
  new ConnectedAppScopeCheck(),           // OAuth scopes + refresh token policy
  new TransactionSecurityPolicyCheck(),   // automated threat detection policies
  new FailedLoginCheck(),                 // brute-force / credential stuffing detection
  new ExperienceCloudSiteCheck(),         // self-registration + guest access on live sites
  new OmniStudioSecurityEnforcementCheck(), // no deps; OmniInteractionConfig, <ns>__GeneralSettings__c
  new CustomLabelsCredentialCheck(),      // credentials stored in globally-readable labels
  new ReportFolderAccessCheck(),          // public report folders — mass data exfiltration risk
  new EscalationPermsCheck(),             // priv-esc permission cluster (chain ingredient)
  new CorsAllowlistCheck(),               // wildcard/broad CORS origins
  new EmailSecurityCheck(),               // inbound email services + send-as spoofing
  new OutboundMessagesCheck(),            // outbound message session-id leak + cleartext endpoints
  new PublicContentExposureCheck(),       // externally available Documents + public static resources
  new GuestObjectExposureCheck(),         // auto-discovered guest bulk-read surface (UI API) + ownership-defeats-OWD
  new GuestSiteOptionsCheck(),            // guest file access + guest member visibility on Experience sites
  new GuestRecordAccessPolicyCheck(),     // "Secure guest user record access": platform-enforced since API 50.0
  new ThreatDetectionCheck(),             // Guest User Anomaly / Threat Detection event storage enabled
  new LoginAccessPolicyCheck(),           // delegated admin + login-as impersonation paths
  new DataExportAccessCheck(),            // Weekly Export / API+ViewAll bulk-exfil capability
  new ClassicSitesCheck(),                // classic Visualforce Force.com Sites (unauth surface)
  new AuthProvidersCheck(),               // external Auth Providers / SAML IdP federation review
  new GuestApiAccessCheck(),              // guest users with API Enabled / Bulk API Hard Delete
  new GuestUserVisibilityCheck(),         // guests seeing other User records — View All Users / User external OWD / Read on User
  new ExternalCredentialsCheck(),         // External Credential weak/no authentication
  new LoginAnomalyCheck(),                // successful logins from many distinct IPs
  new SessionHardeningCheck(),            // reads healthCheckRisks — clickjack/CSRF/session-lock/XSS
  new EncryptionCoverageCheck(),          // classified sensitive fields not encrypted at rest
  new ExperienceCspCheck(),               // Experience Cloud CSP / Lightning Web Security advisory
  new SandboxDataMaskingCheck(),          // sandbox with populated (likely unmasked) PII
  new PrivilegedAccessCheck(),            // writes: effectivePermissions; shadow-admin detection
  // 14 New Checks across 5 Salesforce surfaces
  new GenAiPromptTemplateGroundingCheck(), // Tooling: GenAiPromptTemplate (AI & Agents)
  new DataCloudDataSpaceIsolationCheck(),   // SOQL: DataSpace, DataShareTarget (Data Access & Sharing)
  new PlatformEventSubscriberContextCheck(), // Tooling: PlatformEventSubscriberConfig (Apex & Code Security)
  new FlowHttpCalloutCredentialBypassCheck(), // Tooling: Flow, ExternalServiceRegistration (Apex & Code Security)
  new OauthDeviceAndAssetTokenFlowsCheck(), // Metadata: OauthOidcSettings (Identity & Authentication)
  new DelegatedAuthenticationExposureCheck(), // Metadata: SecuritySettings (Identity & Authentication)
  new DelegatedAdministrationGroupsCheck(), // SOQL: DelegateGroup (Users, Permissions & Privilege)
  new AuthProviderRegistrationHandlerCheck(), // SOQL: AuthProvider, ApexClass (Identity & Authentication)
  new InboundEmailHandlerExposureCheck(),   // SOQL: EmailServicesFunction (Integrations)
  new OrgWideEmailSpoofingCheck(),          // SOQL: OrgWideEmailAddress, DkimKey (Integrations)
  new ExternalAccountHierarchyExposureCheck(), // SOQL: User.IsPrmSuperUser (Guest & External-Facing Access)
  new RestrictionRulesIntegrityCheck(),     // Tooling: RestrictionRule (Data Access & Sharing)
  new PackagePostInstallSupplyChainCheck(), // Tooling: InstalledSubscriberPackage (Integrations)
  new ShieldTenantSecretLifecycleCheck(),   // SOQL: TenantSecret (Data Access & Sharing)
  // AI & Agents block (v1.5) — Agentforce / GenAI. AgentInventoryCheck writes agentInventory,
  // agentUsers, agentAccess; the Phase 2 dependent checks are registered after it.
  new AgentInventoryCheck(),              // writes: agentInventory, agentUsers, agentAccess
  // Cache-dependent checks — must come after their producers
  new DeploymentIdentityCheck(),   // reads connectedAppNames
  new ApexLoggingCheck(),          // reads apexBodies + scheduledApexClassNames
  new ConnectedAppInactivityCheck(), // reads connectedAppNames
  new OauthRetiringFlowUsageCheck(), // reads connectedAppNames; LoginHistory by LoginSubType
  new OauthTokenInventoryCheck(),    // reads connectedAppNames; standing tokens LoginHistory cannot see
  new ApexCrudFLSCheck(),          // reads apexBodies
  new GuestExecutableApexCheck(),  // reads apexBodies — guest-reachable Apex sharing
  new ApexRestEndpointCheck(),     // reads apexBodies
  new VisualforceXssCheck(),       // writes vfPageBodies
  new LightningMessageChannelCheck(), // no deps
  new EventMonitoringCheck(),      // writes eventLogSummary
  new GuestTrafficAnomalyCheck(),  // reads eventLogSummary — anonymizer IPs, bursts, GraphQL recon in guest logs
  new MfaRegistrationCheck(),      // writes mfaRegistrations
  new SiemIntegrationCheck(),      // reads namedCredentialEndpoints, remoteSiteUrls,
                                   //   connectedAppNames, scheduledApexClassNames, eventLogSummary
  new MfaMethodStrengthCheck(),    // reads mfaRegistrations
  new SeparationOfDutiesCheck(),   // reads effectivePermissions — toxic permission combinations
  // AI & Agents dependent checks (v1.5) — registered after all their cache producers:
  // AgentInventoryCheck (agentInventory/agentUsers/agentAccess) above, EventMonitoringCheck
  // (eventLogSummary) and CspTrustedSitesCheck (cspTrustedSites) earlier in the list.
  new AgentUserPrivilegeCheck(),      // reads agentUsers, agentAccess
  new AgentActionSurfaceCheck(),      // reads agentInventory, agentAccess
  new AgentChannelExposureCheck(),    // reads agentInventory, agentAccess
  new AgentMonitoringCoverageCheck(), // reads agentInventory, agentAccess, eventLogSummary
  new AgentQueryReachCheck(),         // reads agentInventory, agentAccess
  new AgentOutboundActionsCheck(),    // reads agentInventory, agentAccess
  new TrustedUrlHygieneCheck(),       // reads cspTrustedSites (runs even without Agentforce)
];
