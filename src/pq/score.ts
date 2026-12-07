import type { RiskLevel } from '@cclabsnz/sf-core';
import type { Finding } from '../findings/Finding.js';
import { DEFAULT_SCORING_CONFIG } from '../findings/ScoringConfig.js';
import { PQ_CLASSES, type PqClass } from './types.js';
import { shelfLifeOf, type PqConfig } from './config.js';

/** Items counted per finding: one finding listing hundreds of call sites cannot zero the score alone. */
export const MAX_ITEMS_SCORED = 10;

export interface PqClassTotals {
  findings: number;
  items: number;
  points: number;
}

export interface PqScore {
  /** 0–100. Higher is readier. */
  score: number;
  byClass: Record<PqClass, PqClassTotals>;
  formula: string;
}

/** A finding that counts: tagged, active, and with evidence. */
export function isActivePq(f: Finding): boolean {
  return f.pq !== undefined && !f.passed && !f.inconclusive && !f.notAssessed && !f.waived;
}

/**
 * PQ Readiness Score = max(0, 100 − Σ points), rounded.
 *
 * Each active PQ finding scores, for each affected item (at most MAX_ITEMS_SCORED; a finding with
 * no items counts once):
 *   classWeight[class] × riskScore[riskLevel] × shelfLifeMultiplier
 * where riskScore is the security score's (CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0), and the
 * shelf-life multiplier applies to QUANTUM_VULNERABLE items only (1 for the other classes), using
 * the item's configured shelf-life. Weights and multipliers come from --pq-config.
 */
export function pqScore(findings: readonly Finding[], config: PqConfig): PqScore {
  const risk = DEFAULT_SCORING_CONFIG.riskScores as Record<RiskLevel, number>;
  const byClass = Object.fromEntries(PQ_CLASSES.map((c) => [c, { findings: 0, items: 0, points: 0 }])) as Record<PqClass, PqClassTotals>;
  for (const f of findings) {
    if (!isActivePq(f)) continue;
    const cls = f.pq!.class;
    const items = f.affectedItems ?? [];
    const scored = items.length > 0 ? items.slice(0, MAX_ITEMS_SCORED) : [undefined];
    let points = 0;
    for (const item of scored) {
      const mult = cls === 'QUANTUM_VULNERABLE' && item
        ? config.shelfLifeMultipliers[shelfLifeOf(config, item.label, item.note)]
        : cls === 'QUANTUM_VULNERABLE' ? config.shelfLifeMultipliers[config.defaultShelfLife] : 1;
      points += config.classWeights[cls] * risk[f.riskLevel] * mult;
    }
    byClass[cls].findings++;
    byClass[cls].items += items.length;
    byClass[cls].points += points;
  }
  const total = PQ_CLASSES.reduce((sum, c) => sum + byClass[c].points, 0);
  for (const c of PQ_CLASSES) byClass[c].points = Math.round(byClass[c].points * 10) / 10;
  return {
    score: Math.max(0, Math.round(100 - total)),
    byClass,
    formula:
      `100 − Σ classWeight × riskScore × shelfLifeMultiplier, per affected item (up to ${MAX_ITEMS_SCORED} per finding). ` +
      `Weights: CLASSICAL_WEAK ${config.classWeights.CLASSICAL_WEAK}, QUANTUM_VULNERABLE ${config.classWeights.QUANTUM_VULNERABLE}, HYGIENE ${config.classWeights.HYGIENE}. ` +
      `Shelf-life multipliers (QUANTUM_VULNERABLE only): short ${config.shelfLifeMultipliers.short}, medium ${config.shelfLifeMultipliers.medium}, long ${config.shelfLifeMultipliers.long}.`,
  };
}
