import type { SecurityCheck } from '../checks/SecurityCheck.js';
import { RemoteSitesCheck } from '../checks/impl/RemoteSitesCheck.js';
import { CspTrustedSitesCheck } from '../checks/impl/CspTrustedSitesCheck.js';
import { NamedCredentialsCheck } from '../checks/impl/NamedCredentialsCheck.js';
import { HardcodedCredentialsCheck } from '../checks/impl/HardcodedCredentialsCheck.js';
import { CertificateExpiryCheck } from '../checks/impl/CertificateExpiryCheck.js';
import { ShieldTenantSecretLifecycleCheck } from '../checks/impl/ShieldTenantSecretLifecycleCheck.js';
import { PqCertificateCheck } from './checks/PqCertificateCheck.js';
import { PqSamlCheck } from './checks/PqSamlCheck.js';
import { PqJwtAppsCheck } from './checks/PqJwtAppsCheck.js';
import { PqCredentialsCheck } from './checks/PqCredentialsCheck.js';
import { PqApexCryptoCheck } from './checks/PqApexCryptoCheck.js';
import { PqIntegrationInventoryCheck } from './checks/PqIntegrationInventoryCheck.js';

/**
 * The post-quantum checks. They run only under `sf audit pq scan`, never in `sf audit security`,
 * so they do not change the security score, grade or check count.
 */
export const PQ_CHECKS: SecurityCheck[] = [
  new PqCertificateCheck(),          // PQ-001, PQ-002
  new PqSamlCheck(),                 // PQ-004, PQ-005
  new PqJwtAppsCheck(),              // PQ-006
  new PqCredentialsCheck(),          // PQ-007 certificates
  new PqApexCryptoCheck(),           // PQ-009 … PQ-012; reads apexBodies
  new PqIntegrationInventoryCheck(), // PQ-014, http remote sites (PQ-008); reads endpoint caches
];

/**
 * Everything `sf audit pq scan` runs, in order. The existing checks come first: they fill the
 * caches the PQ checks read, and their findings for PQ-003, PQ-007 (http), PQ-008 and PQ-013 are
 * reused with a PQ tag (see tags.ts) rather than queried twice.
 */
export const PQ_SCAN: SecurityCheck[] = [
  new RemoteSitesCheck(),                 // writes: remoteSiteUrls
  new CspTrustedSitesCheck(),             // writes: cspTrustedSites
  new NamedCredentialsCheck(),            // writes: namedCredentialEndpoints
  new HardcodedCredentialsCheck(),        // reads: namedCredentialEndpoints, remoteSiteUrls; writes: apexBodies
  new CertificateExpiryCheck(),           // PQ-003
  new ShieldTenantSecretLifecycleCheck(), // PQ-013
  ...PQ_CHECKS,
];
