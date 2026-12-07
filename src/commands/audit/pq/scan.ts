import * as path from 'node:path';
import { SfCommand, Flags } from '@salesforce/sf-plugins-core';
import { secureFs } from '@cclabsnz/sf-core';
import { buildAuditContext, resolveOrgInfo } from '../../../lib/wire.js';
import { SarifRenderer } from '../../../renderers/SarifRenderer.js';
import { loadPqConfig } from '../../../pq/config.js';
import { runPqScan } from '../../../pq/runScan.js';
import { renderScanMarkdown, type PqScanResult } from '../../../pq/scanResult.js';
import { PQ_CLASSES } from '../../../pq/types.js';
import { buildExpiryWatch } from '../../../pq/expiryWatch.js';

const FORMATS = ['md', 'json', 'sarif', 'expiry-watch'];

export default class PqScanCommand extends SfCommand<PqScanResult> {
  public static summary = 'Inventory the cryptography an org controls and score its post-quantum readiness';
  public static description =
    'Read-only. Lists certificates, SAML signing, JWT apps, credentials, Apex crypto calls and integrations, and classes each finding as CLASSICAL_WEAK (weak today), QUANTUM_VULNERABLE (exposed to harvest-now-decrypt-later) or HYGIENE. Platform TLS and Shield encryption are Salesforce\'s and are not assessed.';

  public static examples = [
    '<%= config.bin %> <%= command.id %> --target-org myOrg',
    '<%= config.bin %> <%= command.id %> --target-org myOrg --format json --output ./reports --pq-config ./pq-config.json',
    '<%= config.bin %> <%= command.id %> --target-org myOrg --format expiry-watch --output ./reports',
  ];

  public static flags = {
    'target-org': Flags.requiredOrg(),
    format: Flags.string({ summary: 'Output format(s), comma-separated: md, json, sarif, expiry-watch (certificate expiry list for a monitor such as OrgPulse).', default: 'md,json' }),
    output: Flags.string({ summary: 'Directory to write the reports to.', default: '.' }),
    'pq-config': Flags.string({ summary: 'Path to a PQ config JSON: class weights, shelf-life per integration, Mosca assumptions.' }),
  };

  public async run(): Promise<PqScanResult> {
    const { flags } = await this.parse(PqScanCommand);
    const formats = flags.format.split(',').map((f) => f.trim()).filter(Boolean);
    const bad = formats.filter((f) => !FORMATS.includes(f));
    if (bad.length > 0 || formats.length === 0) {
      this.error(bad.length > 0 ? `Unknown output format(s): ${bad.join(', ')}` : 'No output format specified.', {
        suggestions: [`Valid formats: ${FORMATS.join(', ')}`],
      });
    }
    let config;
    try {
      config = loadPqConfig(flags['pq-config']);
    } catch (err) {
      this.error(err instanceof Error ? err.message : String(err), { exit: 2 });
    }

    const conn = flags['target-org'].getConnection() as any;
    const orgInfo = await resolveOrgInfo(conn);
    const ctx = buildAuditContext(conn, orgInfo);
    this.log(`Post-quantum scan of ${orgInfo.name} (${orgInfo.id})`);
    const { scan, audit } = await runPqScan(ctx, orgInfo, config, (current, total, name) => {
      this.log(`[${String(current).padStart(2)}/${total}] ${name}`);
    });

    secureFs.mkdirSync(flags.output, { recursive: true });
    const stem = path.join(flags.output, `sf-audit-pq-${orgInfo.id}-${Date.now()}`);
    for (const format of formats) {
      const [ext, body] =
        format === 'json' ? ['.json', JSON.stringify(scan, null, 2)]
        : format === 'expiry-watch' ? ['.expiry-watch.json', JSON.stringify(buildExpiryWatch(scan), null, 2)]
        : format === 'sarif' ? ['.sarif', new SarifRenderer().render(audit)]
        : ['.md', renderScanMarkdown(scan)];
      secureFs.writeFileSync(`${stem}${ext}`, body, 'utf-8');
      this.log(`Report written: ${stem}${ext}`);
    }

    this.log('');
    this.log(`PQ Readiness Score: ${scan.score.score}/100`);
    for (const c of PQ_CLASSES) {
      this.log(`  ${c.padEnd(19)} ${String(scan.score.byClass[c].findings).padStart(3)} finding(s), ${scan.score.byClass[c].items} item(s)`);
    }
    if (formats.includes('json')) this.log(`\nNext: sf audit pq playbook --from-scan ${stem}.json`);
    return scan;
  }
}
