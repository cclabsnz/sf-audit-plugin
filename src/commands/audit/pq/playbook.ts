import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { SfCommand, Flags } from '@salesforce/sf-plugins-core';
import { secureFs } from '@cclabsnz/sf-core';
import { buildAuditContext, resolveOrgInfo } from '../../../lib/wire.js';
import { loadPqConfig } from '../../../pq/config.js';
import { renderPlaybook } from '../../../pq/playbook/render.js';
import { runPqScan } from '../../../pq/runScan.js';
import { parseScanResult, type PqScanResult } from '../../../pq/scanResult.js';
import { pqScore } from '../../../pq/score.js';

export const PLAYBOOK_FILE = 'PQ-MIGRATION-PLAYBOOK.md';

export default class PqPlaybookCommand extends SfCommand<{ playbook: string; scan: string }> {
  public static summary = 'Write an org-specific post-quantum migration playbook';
  public static description =
    'Builds PQ-MIGRATION-PLAYBOOK.md from a scan JSON (--from-scan), or runs a read-only scan first and keeps its JSON beside the playbook as evidence.';

  public static examples = [
    '<%= config.bin %> <%= command.id %> --from-scan ./sf-audit-pq-00D...json --output ./pq',
    '<%= config.bin %> <%= command.id %> --target-org myOrg --pq-config ./pq-config.json --output ./pq',
  ];

  public static flags = {
    'target-org': Flags.optionalOrg(),
    'from-scan': Flags.file({ summary: 'A JSON file written by sf audit pq scan.', exists: true }),
    output: Flags.string({ summary: 'Directory to write the playbook to.', default: '.' }),
    'pq-config': Flags.string({ summary: 'Path to a PQ config JSON. With --from-scan, re-scores the scan with it.' }),
  };

  public async run(): Promise<{ playbook: string; scan: string }> {
    const { flags } = await this.parse(PqPlaybookCommand);
    let config;
    try {
      config = flags['pq-config'] ? loadPqConfig(flags['pq-config']) : undefined;
    } catch (err) {
      this.error(err instanceof Error ? err.message : String(err), { exit: 2 });
    }
    secureFs.mkdirSync(flags.output, { recursive: true });

    let scan: PqScanResult;
    let scanPath: string;
    let bytes: Buffer;
    let fileScore: number | undefined;
    if (flags['from-scan']) {
      scanPath = flags['from-scan'];
      bytes = fs.readFileSync(scanPath);
      try {
        scan = parseScanResult(JSON.parse(bytes.toString('utf-8')));
      } catch (err) {
        this.error(`${scanPath}: ${err instanceof Error ? err.message : String(err)}`, { exit: 2 });
      }
      if (config) {
        fileScore = scan.score.score;
        scan = { ...scan, config, score: pqScore(scan.findings, config) };
      }
    } else {
      if (!flags['target-org']) {
        this.error('Pass --from-scan <scan.json>, or --target-org to scan first.', { exit: 2 });
      }
      const conn = flags['target-org'].getConnection() as any;
      const orgInfo = await resolveOrgInfo(conn);
      this.log(`No --from-scan given: scanning ${orgInfo.name} (${orgInfo.id}) first`);
      ({ scan } = await runPqScan(buildAuditContext(conn, orgInfo), orgInfo, config ?? loadPqConfig(undefined)));
      scanPath = path.join(flags.output, `sf-audit-pq-${orgInfo.id}-${Date.now()}.json`);
      bytes = Buffer.from(JSON.stringify(scan, null, 2), 'utf-8');
      secureFs.writeFileSync(scanPath, bytes);
      this.log(`Scan written: ${scanPath}`);
    }

    const sha = createHash('sha256').update(bytes).digest('hex');
    const playbookPath = path.join(flags.output, PLAYBOOK_FILE);
    secureFs.writeFileSync(playbookPath, renderPlaybook(scan, { scanFile: path.basename(scanPath), scanSha256: sha, fileScore }), 'utf-8');
    this.log(`Playbook written: ${playbookPath}`);
    return { playbook: playbookPath, scan: scanPath };
  }
}
