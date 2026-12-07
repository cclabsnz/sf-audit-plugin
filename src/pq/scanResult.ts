import type { OrgInfo } from '@cclabsnz/sf-core';
import type { Finding } from '../findings/Finding.js';
import type { PqConfig } from './config.js';
import { isActivePq, pqScore, type PqScore } from './score.js';
import { PQ_CLASSES, type PqClass } from './types.js';

/** What `sf audit pq scan --format json` writes and `sf audit pq playbook --from-scan` reads. */
export interface PqScanResult {
  kind: 'sf-audit-pq-scan';
  schemaVersion: 1;
  generatedAt: string;
  tool: { name: string; version: string };
  org: Pick<OrgInfo, 'id' | 'name' | 'type' | 'isSandbox' | 'instanceUrl'>;
  score: PqScore;
  /** The config the score and triage used, so a reader can reproduce them. */
  config: PqConfig;
  findings: Finding[];
}

export function buildScanResult(
  org: OrgInfo,
  findings: Finding[],
  config: PqConfig,
  tool: { name: string; version: string },
  now: Date,
): PqScanResult {
  return {
    kind: 'sf-audit-pq-scan',
    schemaVersion: 1,
    generatedAt: now.toISOString(),
    tool,
    org: { id: org.id, name: org.name, type: org.type, isSandbox: org.isSandbox, instanceUrl: org.instanceUrl },
    score: pqScore(findings, config),
    config,
    findings,
  };
}

/** Reads a scan file back, refusing anything that is not one. */
export function parseScanResult(raw: unknown): PqScanResult {
  const r = raw as Partial<PqScanResult> | null;
  if (!r || r.kind !== 'sf-audit-pq-scan' || r.schemaVersion !== 1 || !Array.isArray(r.findings) || !r.org || !r.score || !r.config) {
    throw new Error('Not an sf audit pq scan JSON file (expected kind "sf-audit-pq-scan", schemaVersion 1).');
  }
  return r as PqScanResult;
}

const CLASS_TITLES: Record<PqClass, string> = {
  CLASSICAL_WEAK: 'Weak today (CLASSICAL_WEAK): fix now',
  QUANTUM_VULNERABLE: 'Quantum-vulnerable (QUANTUM_VULNERABLE): plan the migration',
  HYGIENE: 'Key and certificate hygiene (HYGIENE)',
};

/** Unassessed areas, and Apex calls whose algorithm only a person can determine. */
export function needsReview(f: Finding): boolean {
  return Boolean(f.inconclusive || f.notAssessed || f.id === 'pq-apex-dynamic-algorithm');
}

const RISK_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

/** Markdown cells cannot hold pipes or line breaks; backslashes are escaped first so none is lost. */
export function cell(text: string | undefined): string {
  return (text ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function findingBlock(f: Finding): string[] {
  const lines = [
    `### [${f.riskLevel}] ${f.title}`,
    '',
    `\`${f.id}\`${f.pq ? ` · ${f.pq.ref} · fix tier ${f.pq.fixTier}` : ''}`,
    '',
    f.detail,
    '',
    `**What to do:** ${f.remediation}`,
  ];
  const items = f.affectedItems ?? [];
  if (items.length > 0) {
    lines.push('', '| Item | Detail |', '|---|---|');
    for (const i of items) lines.push(`| ${cell(i.label)} | ${cell(i.note)} |`);
  }
  if (f.pq && f.pq.references.length > 0) lines.push('', `References: ${f.pq.references.join('; ')}`);
  lines.push('');
  return lines;
}

/** The scan as Markdown: score, class breakdown, then findings grouped by class. */
export function renderScanMarkdown(scan: PqScanResult): string {
  const sorted = (fs: Finding[]) => [...fs].sort((a, b) => RISK_ORDER.indexOf(a.riskLevel) - RISK_ORDER.indexOf(b.riskLevel));
  const out = [
    `# Post-quantum readiness scan: ${scan.org.name}`,
    '',
    `Org ${scan.org.id}${scan.org.isSandbox ? ' (sandbox)' : ''} · ${scan.generatedAt} · ${scan.tool.name} ${scan.tool.version}`,
    '',
    `## PQ Readiness Score: ${scan.score.score}/100`,
    '',
    '| Class | Findings | Items | Points |',
    '|---|---|---|---|',
    ...PQ_CLASSES.map((c) => `| ${c} | ${scan.score.byClass[c].findings} | ${scan.score.byClass[c].items} | ${scan.score.byClass[c].points} |`),
    '',
    `Formula: ${scan.score.formula}`,
    '',
    'CLASSICAL_WEAK findings are weak today, whatever happens with quantum computing. QUANTUM_VULNERABLE findings are sound today but use RSA or elliptic-curve keys that a large quantum computer could break, so data recorded now could be read later. Moving to a longer RSA key or to SHA-256 fixes a classical weakness; it is not a post-quantum fix. Salesforce runs platform TLS and Shield Platform Encryption, and neither is assessed here.',
    '',
    'Fix tiers: AUTO, a reviewable metadata change can be prepared; ASSISTED, a person makes the change (a patch, a rotation, a vendor); PLAYBOOK, an architecture decision. sf-audit never deploys any of them.',
    '',
  ];
  for (const c of PQ_CLASSES) {
    const fs = scan.findings.filter((f) => f.pq?.class === c && isActivePq(f));
    out.push(`## ${CLASS_TITLES[c]}`, '');
    if (fs.length === 0) out.push('None found.', '');
    for (const f of sorted(fs)) out.push(...findingBlock(f));
  }
  const review = scan.findings.filter((f) => needsReview(f));
  if (review.length > 0) {
    out.push('## Not assessed or needs manual review', '');
    for (const f of sorted(review)) out.push(...findingBlock(f));
  }
  const notes = scan.findings.filter((f) => !f.pq && !needsReview(f));
  if (notes.length > 0) {
    out.push('## Notes', '');
    for (const f of notes) out.push(`- ${f.title}. ${f.detail}`);
    out.push('');
  }
  return out.join('\n');
}
