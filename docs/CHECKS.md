# What it checks

The audit runs **112 read-only checks**. The [README](../README.md#what-it-checks) summarises them by domain; this is the full inventory. Every finding is risk-rated (CRITICAL → INFO) and mapped to controls across the compliance frameworks (see [Compliance frameworks](#compliance-frameworks)). The checks are grouped into ten domains below.

## Org Health & Configuration
| Check | What it looks for |
|-------|------------------|
| Security Health Check | Salesforce Health Check score and individual high-risk settings |
| Enhanced Domains | Enhanced Domains enabled: prevents cross-org cookie leakage and enforces URL isolation |
| Pending Release Updates | Salesforce release updates pending activation, especially those past auto-activation |
| Legacy API Versions | Apex compiled on old API versions and SOAP-based remote site integrations |
| API & Resource Limits | API request consumption against daily and concurrent limits |

## Identity & Authentication
| Check | What it looks for |
|-------|------------------|
| SSO Enforcement | Username-password logins indicating SSO is not org-wide enforced |
| Shared and Placeholder User Emails | Active internal users who share an email address, so one mailbox receives every password reset; placeholder addresses outside sandboxes |
| My Domain Login Policy | My Domain configured and login from login.salesforce.com blocked (stops SSO bypass) |
| Internal User MFA | MFA enforcement for active internal standard users |
| MFA for External Users | MFA enforced for external/portal users with data access |
| MFA Method Registration | Active standard users with no registered MFA method |
| MFA Method Strength | Registered MFA methods classified by strength (phishing-resistant / TOTP / weak) |
| High Assurance Sessions | Admin-capable connected apps requiring short timeouts or high-assurance MFA sessions |
| Trusted IP Ranges | Trusted IP ranges that bypass MFA, including overly broad ranges |
| Login IP Restrictions | Admin profiles missing IP ranges; connected apps with relaxed IP policy |
| Password & Session Policy | Password complexity, session timeout, and MFA gaps (from Health Check) |
| Certificate Expiry | Installed certificates nearing expiry (30 / 90 / 180-day thresholds) |
| Auth Providers & External IdPs | External Auth Providers and SAML SSO configs; flags social/JIT providers that can federate in or auto-provision users |
| Session & Clickjack Hardening | Clickjack, CSRF, XSS, and content-sniffing settings read authoritatively from SecuritySettings (Health Check cache fallback) with per-setting remediation |
| OAuth Username-Password Flow | OAuth 2.0 Username-Password Flow not blocked in OAuth and OpenID Connect Settings, with an advisory when the setting cannot be read; an SSO/MFA bypass path. Device Flow is set per connected app and cannot be read |
| Delegated Authentication Exposure | Delegated Authentication enabled over unencrypted/non-mTLS endpoints or assigned to System Administrator profiles |
| Auth.Provider Registration Handler Security | Auth.Provider RegistrationHandler running as System Administrator with email-based user account linking vulnerable to pre-auth takeover |

## Users, Permissions & Privilege
| Check | What it looks for |
|-------|------------------|
| Users & Admins | Users with system-wide permissions (ModifyAllData, ViewAllData, AuthorApex, CustomizeApplication) |
| Permissions | Unassigned permission sets and high profile counts that widen the attack surface |
| Standard Profile Usage | Active users assigned to out-of-the-box standard profiles |
| Use Any API Client | Users with the permission that bypasses API Access Control |
| SOAP login() Use Any API Auth | Accounts authenticating via SOAP `login()` without the permission Winter '27 requires, and holders that no longer need it (a different permission from Use Any API Client) |
| Privilege Escalation Permissions | Users holding lateral-movement / persistence permission clusters |
| Privileged Access & Shadow Admins | Effective high-risk permissions per user (profile + permission sets + groups); admin-equivalent users not on the System Administrator profile |
| Separation of Duties | Toxic permission combinations a single user holds (e.g. Manage Users + Assign Permission Sets, Author Apex + Modify All Data) |
| Integration / Service Accounts | Non-human identity inventory and excess privilege |
| Integration Account Least Privilege | Permissions an integration or service account holds and is not using — escalation-grade permissions (Author Apex, Customize Application, Manage Users), bulk-data permissions, dormant accounts, and object write grants with no record ever written. Read grants are not observable from SOQL and the finding says so |
| Inactive Users | Active licensed users with no login in 90+ days |
| Login-As & Delegated Administration | Delegated-admin groups (SOQL) and the "log in as any user" policy read from SecuritySettings — user-impersonation and scoped-escalation paths |
| Delegated Administration Groups | Delegated administration groups granting shadow-admin capabilities (user management, login-as, permission set assignment) invisible to standard permission set queries |
| Mass Data Export Access | Profiles/permission sets with Weekly Data Export, or API access combined with View/Modify All Data (bulk-exfil capability) |

## Data Access & Sharing
| Check | What it looks for |
|-------|------------------|
| OWD Sharing Model | Org-wide defaults for Account, Contact, Opportunity, Case, Lead (internal + external) |
| Field-Level Security | Sensitive fields (SSN, credit card, tax ID) exposed to broad permission sets |
| Public Group Sharing | Sharing rules that grant access to All Internal Users |
| Report Folder Public Access | Report folders any authenticated user can view |
| Field History Tracking | History tracking enabled on sensitive standard objects |
| Data Classification & Encryption | Field data classification usage and Shield Platform Encryption |
| Encryption Coverage for Sensitive Fields | Fields classified PII/PHI (ComplianceGroup) that are NOT encrypted at rest with Shield |
| Sandbox Data Masking | In sandboxes, populated PII fields (likely unmasked production data); advises running Data Mask |
| Flows Without Sharing | Active autolaunched and screen flows set to run in system context without sharing (Default Mode is not flagged: a screen flow then runs as the user, and an autolaunched flow started by a user runs as that user, inheriting the caller's context from Apex or automation; record-, schedule- and platform-event-triggered flows always run without sharing, have no setting to change, and are out of scope) |
| Content Distribution Links | Public file links missing expiry or passwords, and stale records |
| Public Static Resources & Documents | Documents marked externally available (anonymous URL access) and static resources cached publicly |
| Data Cloud Data Space Isolation | Default Data Space over-sharing to external integrations, partner users, or agent users, and unconstrained Data Share Targets |
| Restriction Rules Integrity & Conflict Detection | Inactive Restriction Rules silently exposing records, and multiple conflicting active rules on the same entity |
| Shield Platform Encryption Tenant Secret Lifecycle | Shield TenantSecret rotation frequency exceeding 365 days and unrotated key lifecycle compliance |

## Guest & External-Facing Access
| Check | What it looks for |
|-------|------------------|
| Guest User Access | Object permissions and sharing rules granted to unauthenticated guests |
| Guest Object Exposure (Bulk Read via UI API) | Auto-discovers guest-readable objects (incl. records exposed by guest ownership despite a Private OWD), then grades them by actual reach: UI-API-modelled objects whose records the guest owns are CRITICAL (GraphQL-pullable form submissions); records shared with guests, whatever the OWD (guest sharing rules, and manual, Apex or group shares left from before Winter '21, read from the object's share table, or a guest read `UserRecordAccess` confirms on up to 200 sampled records), are HIGH, since a guest rule is how a site publishes records on purpose; a public external OWD without a confirmed read is MEDIUM, since secure guest record access (enforced since Winter '21) means the OWD alone gives guests nothing; objects readable only in the sharing model but not UI-API-modelled (Calendar, AuthSession, etc.) are MEDIUM |
| Guest-Executable Apex | Apex that guest profiles can run: CRITICAL when it, or a helper it calls, runs without sharing; HIGH when it switches off CRUD/FLS with SYSTEM_MODE. A class with no sharing keyword counts as running without sharing unless it (and any keyword-less parent) is saved at API 67.0 or later, or can be entered only through `@AuraEnabled` methods |
| Experience Cloud Sites | Live sites with self-registration enabled and guest user presence |
| OmniStudio Security Enforcement | OmniStudio strict and enhanced runtime checks not yet on (Salesforce turns them on in Spring '27), card data source enforcement turned off, an empty guest query allowlist with live sites, and security settings set to false |
| Experience Cloud Guest Site Options | Guest file access and guest member visibility on live Experience Cloud sites; either setting on a site that is not live is reported apart, at LOW |
| Secure Guest User Record Access | Confirms the platform enforces "Secure guest user record access" for orgs with guest users (always on since Winter '21 / API 50.0); guest-owned and guest-shared records are reported by Guest Object Exposure and Guest User Access |
| Guest API & Bulk Access | Guest users granted API Enabled or Bulk API Hard Delete — programmatic bulk read/delete for unauthenticated visitors |
| Guest Visibility of Other Users | Whether unauthenticated guests can enumerate other User records through "View All Users" on a guest permission grant, and whether a public external org-wide default on `User` shows every user to logged-in portal and community users (MEDIUM, only when external users or a site exist; it does not reach guests, whose OWD is Private on every object). There is no object-permission leg: User takes no object permissions. The internal OWD is reported but not graded (Public Read Only is the platform default), and the Sharing Settings user-visibility checkboxes are not API-readable, so a clean result carries a manual-verification note |
| Classic Force.com Sites | Active classic (Visualforce) Sites and their guest users — an unauthenticated surface separate from Experience Cloud |
| Experience Cloud CSP & Lightning Web Security | Advises verifying Strict CSP and Lightning Web Security on live sites (not reliably API-readable) |
| CORS Allowlist | Wildcard or overly broad CORS allowlist origins |
| CSP Trusted Sites | Content Security Policy trusted sites with insecure HTTP (mixed-content) endpoints |
| External Account Hierarchy & Partner Super User Exposure | Partner Super User access (IsPrmSuperUser) and External Account Hierarchies that bypass external OWD and broaden portal record reach |

## Apex & Code Security
| Check | What it looks for |
|-------|------------------|
| Apex Sharing Declarations | Classes classified by the sharing keyword on their own declaration (with / without / inherited / omitted); @AuraEnabled, @RemoteAction and @RestResource classes without sharing are IDOR risks. A class with no keyword saved at API 67.0 or later runs with sharing and is counted apart; an Aura/LWC call into a keyword-less class always runs with sharing |
| Apex CRUD/FLS Enforcement | DML or SOQL performed without CRUD/FLS permission checks; SYSTEM_MODE is reported on its own and never counts as enforcement, USER_MODE does, and so does saving the class at API 67.0 or later, where user mode is the default |
| Apex REST Endpoints | `@RestResource` classes running `without sharing`, declared or inherited, or with no sharing keyword below API 67.0 (from 67.0 an omitted keyword means with sharing) |
| Visualforce XSS | `escape="false"` and unencoded merge fields in Visualforce markup |
| Lightning Message Channels | Channels with `isExposed=true`, readable and writable by components in any namespace |
| Hardcoded Credentials | Bearer tokens, Basic auth, API keys, and raw callout URLs in Apex |
| Code Security & Coverage | Org-wide Apex test coverage, class/trigger counts, and SOQL injection patterns |
| Scheduled & Batch Apex | Active scheduled and batch Apex jobs |
| Anonymous Apex Audit | Anonymous Apex executed in the last 90 days (via SetupAuditTrail) |
| Apex Logging Framework | Persistent logging usage and sensitive data exposed in Apex logs |
| Platform Event Subscriber Context & Privilege Escalation | Platform Event subscribers executing in system context or as Admin while low-trust or guest users hold Publish permissions |
| Flow HTTP Callout Credential Bypass | Declarative Flow HTTP callout actions or formulas containing embedded API tokens or bypassing modern Named Credentials |

## Integrations, Connected Apps & Deployments
| Check | What it looks for |
|-------|------------------|
| Connected Apps | Apps not restricted to admin-approved users; External Client Apps listed for manual policy review |
| Connected App OAuth Scopes | Full OAuth-scope grants and infinite refresh-token policies |
| Inactive Connected Apps | Apps with no OAuth logins in the past 90 days |
| Retiring OAuth Flows in Use | Apps that signed in through the username-password, user-agent or device flows in the last 90 days; device-flow logins on connected apps, which stop working from 30 November 2026 |
| Standing OAuth Token Inventory | Live OAuth tokens per app, including grants LoginHistory cannot see |
| Named Credentials | Named credential inventory; credentials not referenced in Apex |
| External Credential Authentication | External Credentials using no authentication or a custom (non-standard) scheme |
| Remote Site Settings | Remote sites with protocol security disabled |
| Outbound Messages | Workflow outbound messages that include a session ID or post to cleartext (http://) endpoints |
| Email Security & Spoofing | Inbound email services accepting mail from any sender / running Apex unauthenticated, and org-wide send-as addresses open to all profiles |
| Inbound Email Handler Unauthenticated Execution | Inbound email services accepting messages without sender filtering or executing Apex as an unauthenticated external foothold |
| Org-Wide Email Spoofing & DKIM Coverage | Org-Wide Email Addresses available to all profiles without SPF/DKIM verification alignment |
| Installed Packages | Managed/unmanaged package inventory; unmanaged or beta packages in production |
| Package Post-Install Supply Chain Risk | Packaged Apex implementing InstallHandler, which runs in system context on every install and push upgrade; managed namespaces whose source is hidden are listed as an advisory |
| Deployment Identity | Designated deployment identity and uncontrolled deployment activity |

## Secrets & Credential Storage
| Check | What it looks for |
|-------|------------------|
| Custom Settings & Credentials | Plain-text fields on custom settings and custom metadata types named for a password, secret, token or qualified key; MEDIUM for the org's own fields, LOW and reported apart for managed-package fields |
| Custom Labels Credential Exposure | API keys and tokens in globally-readable Custom Labels |

## Monitoring & Threat Detection
| Check | What it looks for |
|-------|------------------|
| Audit Trail | Permission changes and Login-As events in the setup audit trail |
| Login Session | Failed login trends, Login-As events, and access from diverse IPs |
| Failed Login Detection | Brute-force and credential-stuffing patterns (last 7 days) |
| Transaction Security Policies | Automated threat detection and response policies configured |
| Active Debug Log Traces | Active TraceFlag records capturing logs, including high-detail traces |
| Event Monitoring | Event Monitoring enabled with logs covering 30+ days |
| Threat Detection Event Storage | Guest User Anomaly / Threat Detection event storage enabled and retaining events |
| Guest Traffic Anomaly | Scans recent EventLogFile guest requests for anonymizer/hosting source IPs, single-IP bursts, and GraphQL `totalCount` reconnaissance sweeps |
| Anomalous Successful Logins | Accounts with successful logins from an unusually high number of distinct source IPs (credential-sharing / compromise signature) |
| SIEM Integration Signals | Evidence of SIEM or external monitoring integration |

## AI & Agents (Agentforce / GenAI)
| Check | What it looks for |
|-------|------------------|
| Agent Inventory | Every Agentforce agent, its active version, and its run-as user (inventory findings); flags an active agent whose run-as identity is inactive or frozen |
| Agent User Privilege | Agent / run-as users with Modify All Data or View All Data, broad object write access, or read access to objects classified as sensitive — the data a prompt injection inherits |
| Agent Action Surface | Write-capable agent actions (Apex/Flow that create, update, or delete) and agents with an unusually large action surface |
| Agentforce Channel Exposure | Correlates active agents with the channels that reach them (Experience Cloud sites, embedded deployments, messaging channels); flags guest-reachable exposure |
| Agentforce Monitoring Coverage | Active agents running with no Event Monitoring capture and no Transaction Security policy (the monitoring gap in the ForcedLeak pattern); points at `sf audit events pull` |
| Trusted URL Hygiene | Reviews the CSP trusted-sites allowlist for non-Salesforce domains that could be repurposed as exfiltration channels; with `--resolve-domains`, DNS-checks each for unresolvable or parked entries |
| Agent Query Reach | Agents carrying the standard General CRM topic or a Query Records action: open-ended querying an injected prompt can point at any object the run-as user can read (the SalesBleed read path) |
| Agent Outbound Actions | Agent actions that send data out of the org (Slack messages, email, external services, MCP tools) without user confirmation; standard Slack/email actions whose confirmation setting is not readable are reported separately |
| GenAI Prompt Template Grounding & Context | Active Prompt Templates grounded on system-mode flows or unshared Apex, or interpolating untrusted external fields alongside sensitive CRM data |

Three of the named [attack chains](#attack-chains) correlate these findings specifically: **Prompt injection blast radius** (guest-reachable channel + over-privileged agent user + write-capable actions), **ForcedLeak pattern** (active agents + a stale/unresolvable trusted URL + no event capture) and **SalesBleed pattern** (open-ended query reach + an unconfirmed outbound action).

The eight agent-specific checks stay silent in orgs where Agentforce is not enabled (the GenAI objects do not exist, so the inventory records `not-enabled` and the dependent checks return nothing). Trusted URL Hygiene runs everywhere, since the CSP allowlist is an org-wide exfiltration surface regardless of Agentforce.

## Known limitations (advisory-only checks)

A small number of checks emit an **advisory** rather than a pass/fail verdict because the underlying setting is not exposed to the read APIs this plugin uses (SOQL/Tooling/REST/Metadata read):

- **Experience Cloud CSP & Lightning Web Security** — the per-site LWR Content Security Policy level and the Lightning Web Security toggle live inside the site's `ExperienceBundle`, not in a `metadata.read`-able type. The check lists live Experience sites and asks for manual verification. A true detection would require retrieving and parsing the `ExperienceBundle` (retrieve → unzip → read `config/*.json`), which is a larger capability than the current read clients; it is tracked as a future enhancement.
- **"Administrators Can Log In as Any User"** is a true detection when SecuritySettings is readable; if the Metadata client is unavailable it degrades to a manual-verification advisory.

Advisory findings are surfaced as `INFO` and never inflate the health score.


The post-quantum checks run only under `sf audit pq scan` and are listed in [PQ.md](PQ.md).
