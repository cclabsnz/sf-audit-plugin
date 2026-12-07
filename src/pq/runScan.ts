import type { AuditContext, OrgInfo } from '@cclabsnz/sf-core';
import { CheckEngine } from '../checks/CheckEngine.js';
import type { AuditResult } from '../findings/AuditResult.js';
import { packageInfo } from '../lib/packageInfo.js';
import type { PqConfig } from './config.js';
import { PQ_SCAN } from './registry.js';
import { buildScanResult, type PqScanResult } from './scanResult.js';
import { toPqFindings } from './tags.js';

/**
 * Runs the PQ scan: read-only, through the same engine as `sf audit security`, so permission errors
 * degrade to inconclusive findings and a failing check never stops the others.
 */
export async function runPqScan(
  ctx: AuditContext,
  orgInfo: OrgInfo,
  config: PqConfig,
  onProgress?: (current: number, total: number, name: string) => void,
): Promise<{ scan: PqScanResult; audit: AuditResult }> {
  const result = await new CheckEngine(PQ_SCAN, ctx).run(onProgress);
  const findings = toPqFindings(result.findings);
  const scan = buildScanResult(orgInfo, findings, config, packageInfo(), new Date());
  return { scan, audit: { ...result, findings } };
}
