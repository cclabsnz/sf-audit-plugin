import * as fs from 'node:fs';
import { z } from 'zod';

export type ShelfLife = 'short' | 'medium' | 'long';

const shelfLife = z.enum(['short', 'medium', 'long']);
const positive = z.number().positive();

export const pqConfigSchema = z.object({
  /** Points per risk point, by class. */
  classWeights: z.object({ CLASSICAL_WEAK: positive, QUANTUM_VULNERABLE: positive, HYGIENE: positive }).partial().optional(),
  /** Multiplier on QUANTUM_VULNERABLE points by the data's shelf-life. */
  shelfLifeMultipliers: z.object({ short: positive, medium: positive, long: positive }).partial().optional(),
  /** Years each shelf-life stands for in the Mosca triage (x). */
  shelfLifeYears: z.object({ short: positive, medium: positive, long: positive }).partial().optional(),
  /** Integration, credential, certificate or host name → shelf-life. Matched case-insensitively. */
  shelfLife: z.record(z.string(), shelfLife).optional(),
  /** Shelf-life for anything not named above. */
  defaultShelfLife: shelfLife.optional(),
  /** Years a migration would take (Mosca's y). */
  migrationYears: positive.optional(),
  /** Years until a cryptographically relevant quantum computer, as your own planning assumption (Mosca's z). */
  quantumThreatYears: positive.optional(),
}).strict();

export interface PqConfig {
  classWeights: { CLASSICAL_WEAK: number; QUANTUM_VULNERABLE: number; HYGIENE: number };
  shelfLifeMultipliers: Record<ShelfLife, number>;
  shelfLifeYears: Record<ShelfLife, number>;
  shelfLife: Record<string, ShelfLife>;
  defaultShelfLife: ShelfLife;
  migrationYears: number;
  quantumThreatYears: number;
}

/**
 * Defaults. The quantum threat horizon is a planning assumption, not a forecast: published expert
 * estimates range widely, so the playbook prints it beside every result and it should be set to
 * what your risk owner signs off.
 */
export const DEFAULT_PQ_CONFIG: PqConfig = {
  classWeights: { CLASSICAL_WEAK: 1, QUANTUM_VULNERABLE: 0.5, HYGIENE: 0.25 },
  shelfLifeMultipliers: { short: 0.5, medium: 1, long: 2 },
  shelfLifeYears: { short: 1, medium: 5, long: 20 },
  shelfLife: {},
  defaultShelfLife: 'medium',
  migrationYears: 3,
  quantumThreatYears: 10,
};

export function parsePqConfig(raw: unknown): PqConfig {
  const v = pqConfigSchema.parse(raw);
  return {
    classWeights: { ...DEFAULT_PQ_CONFIG.classWeights, ...v.classWeights },
    shelfLifeMultipliers: { ...DEFAULT_PQ_CONFIG.shelfLifeMultipliers, ...v.shelfLifeMultipliers },
    shelfLifeYears: { ...DEFAULT_PQ_CONFIG.shelfLifeYears, ...v.shelfLifeYears },
    shelfLife: Object.fromEntries(Object.entries(v.shelfLife ?? {}).map(([k, s]) => [k.toLowerCase(), s])),
    defaultShelfLife: v.defaultShelfLife ?? DEFAULT_PQ_CONFIG.defaultShelfLife,
    migrationYears: v.migrationYears ?? DEFAULT_PQ_CONFIG.migrationYears,
    quantumThreatYears: v.quantumThreatYears ?? DEFAULT_PQ_CONFIG.quantumThreatYears,
  };
}

export function loadPqConfig(filePath: string | undefined): PqConfig {
  if (!filePath) return DEFAULT_PQ_CONFIG;
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch (err) {
    throw new Error(`Cannot read --pq-config '${filePath}': ${err instanceof Error ? err.message : String(err)}`);
  }
  try {
    return parsePqConfig(raw);
  } catch (err) {
    if (err instanceof z.ZodError) {
      const details = err.issues.map((i) => `  - ${i.path.join('.') || 'root'}: ${i.message}`).join('\n');
      throw new Error(`Invalid --pq-config in '${filePath}':\n${details}`);
    }
    throw err;
  }
}

/** The shelf-life of a named thing: an exact name match, else a configured name inside the text, else the default. */
export function shelfLifeOf(config: PqConfig, label: string, note?: string): ShelfLife {
  const l = label.toLowerCase();
  if (config.shelfLife[l]) return config.shelfLife[l];
  const text = `${l} ${(note ?? '').toLowerCase()}`;
  const order: ShelfLife[] = ['long', 'medium', 'short'];
  for (const level of order) {
    for (const [name, s] of Object.entries(config.shelfLife)) if (s === level && text.includes(name)) return s;
  }
  return config.defaultShelfLife;
}
