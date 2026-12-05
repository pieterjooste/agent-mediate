/**
 * Seeded generators for mechanism property & TS↔Python parity tests (`RULES_VERSION 1.5.0`).
 */
import { isOnGrid, snap, type Issue, type Mandate, type Package, type PrivateInputs } from "../src/index.ts";

export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export type R = () => number;
export const ri = (r: R, lo: number, hi: number): number => lo + Math.floor(r() * (hi - lo + 1));
export const pick = <T>(r: R, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;

const IDS = ["refundUsd", "creditUsd", "daysLate", "ratePct", "unitsQty"] as const;

export function randIssue(r: R, idx: number, kind: "small" | "mixed" | "large"): Issue {
  let min: number;
  let step: number;
  let n: number;
  if (kind === "small") {
    step = pick(r, [1, 5, 10, 25]);
    min = pick(r, [0, 0, 10, -50]);
    n = ri(r, 2, 40);
  } else if (kind === "large") {
    step = pick(r, [1e9, 2.5e9, 7e9, 3e10]);
    min = pick(r, [0, 1e9]);
    n = ri(r, 2, 30);
  } else {
    const t = ri(r, 0, 5);
    if (t === 0) {
      step = pick(r, [1, 10, 100]);
      min = 0;
      n = ri(r, 2, 2000);
    } else if (t === 1) {
      step = 0.01;
      min = pick(r, [0, 0.5, 12.34]);
      n = ri(r, 2, 5000);
    } else if (t === 2) {
      step = pick(r, [0.5, 0.25, 0.1]);
      min = pick(r, [0, -10]);
      n = ri(r, 2, 400);
    } else if (t === 3) {
      step = 0.000001;
      min = 0;
      n = ri(r, 2, 1_000_000);
    } else if (t === 4) {
      step = pick(r, [1000, 5000]);
      min = 0;
      n = ri(r, 2, 3000);
    } else {
      step = 3;
      min = 7;
      n = ri(r, 2, 50);
    }
  }
  const max = Number.isInteger(min) && Number.isInteger(step) ? min + n * step : Math.round((min + n * step) * 1e6) / 1e6;
  return {
    id: IDS[idx]!,
    label: `Issue ${idx}`,
    unit: "u",
    min,
    max,
    step,
    claimantPrefers: r() < 0.5 ? "higher" : "lower",
    obligor: r() < 0.7 ? "respondent" : "claimant",
  };
}

export function randGridValue(r: R, issue: Issue, lo = issue.min, hi = issue.max): number {
  const a = snap(issue, lo, "ceil");
  const b = snap(issue, hi, "floor");
  const kLo = Math.round((a - issue.min) / issue.step);
  const kHi = Math.round((b - issue.min) / issue.step);
  const k = kLo + Math.floor(r() * (kHi - kLo + 1));
  return snap(issue, issue.min + k * issue.step, "nearest");
}

export function randWeights(r: R, issues: Issue[]): Record<string, number> {
  if (issues.length === 1) return { [issues[0]!.id]: 1 };
  const raw: number[] = issues.map(() => (r() < 0.1 ? 0 : r()));
  if (!raw.some((x) => x > 0)) raw[0] = 1;
  const s = raw.reduce((a, b) => a + b, 0);
  const w: Record<string, number> = {};
  let acc = 0;
  issues.forEach((iss, j) => {
    if (j === issues.length - 1) w[iss.id] = Math.round((1 - acc) * 1e6) / 1e6;
    else {
      const v = Math.round((raw[j]! / s) * 1e4) / 1e4;
      w[iss.id] = v;
      acc += v;
    }
  });
  for (const k of Object.keys(w)) if (w[k]! < 0) w[k] = 0;
  return w;
}

function randIntervalAround(r: R, issue: Issue, v: number, offGrid: boolean): { min: number; max: number } {
  if (offGrid && issue.step >= 1e9 && r() < 0.4) {
    // Crafted DEFER-2 offset within k < step * 1e-9 around grid multiples
    const k = ri(r, 1, Math.max(2, Math.floor(issue.step * 8e-10)));
    const lo = v > issue.min ? Math.min(v, snap(issue, Math.max(issue.min, v - issue.step), "nearest") + k) : issue.min;
    const hi = v < issue.max ? Math.max(v, snap(issue, Math.min(issue.max, v + issue.step), "nearest") - k) : issue.max;
    return { min: lo, max: hi };
  }
  const span = issue.max - issue.min;
  let lo = Math.max(issue.min, v - r() * span * 0.6);
  let hi = Math.min(issue.max, v + r() * span * 0.6);
  if (!offGrid) {
    lo = snap(issue, lo, "floor");
    hi = snap(issue, hi, "ceil");
    if (lo > v) lo = v;
    if (hi < v) hi = v;
  } else {
    lo = Math.min(v, Math.round(lo * 1e6) / 1e6);
    hi = Math.max(v, Math.round(hi * 1e6) / 1e6);
  }
  return { min: lo, max: hi };
}

export function randPrivate(r: R, issues: Issue[], withLimits: boolean, offGrid: boolean): PrivateInputs {
  const walkaway: Package = {};
  for (const i of issues) walkaway[i.id] = randGridValue(r, i);
  const p: PrivateInputs = { weights: randWeights(r, issues), walkaway };
  if (withLimits) {
    const limits: Record<string, { min: number; max: number }> = {};
    for (const i of issues) if (r() < 0.7) limits[i.id] = randIntervalAround(r, i, walkaway[i.id]!, offGrid);
    p.limits = limits;
  }
  return p;
}

export function randBounds(r: R, issues: Issue[], priv: PrivateInputs, offGrid: boolean): Mandate["bounds"] {
  const b: Mandate["bounds"] = {};
  for (const i of issues) {
    const lim = priv.limits?.[i.id];
    const base = randIntervalAround(r, i, priv.walkaway[i.id]!, offGrid);
    b[i.id] = { min: Math.min(base.min, lim?.min ?? Infinity), max: Math.max(base.max, lim?.max ?? -Infinity) };
    if (r() < 0.25) b[i.id] = { min: i.min, max: i.max };
  }
  return b;
}

export function randOfferIn(r: R, issues: Issue[], bounds: Mandate["bounds"]): Package {
  const o: Package = {};
  for (const i of issues) {
    let lo = snap(i, Math.max(i.min, bounds[i.id]!.min), "ceil");
    let hi = snap(i, Math.min(i.max, bounds[i.id]!.max), "floor");
    if (lo < bounds[i.id]!.min - 1e-9 && lo < i.max) lo = snap(i, lo + i.step, "nearest");
    if (hi > bounds[i.id]!.max + 1e-9 && hi > i.min) hi = snap(i, hi - i.step, "nearest");
    o[i.id] = randGridValue(r, i, lo, hi);
  }
  return o;
}

export function onGrid(issues: Issue[], p: Package): boolean {
  return issues.every((i) => typeof p[i.id] === "number" && isOnGrid(i, p[i.id]!));
}

export function inBox(
  issues: Issue[],
  box: Record<string, { min: number; max: number }> | undefined,
  p: Package,
  optional: boolean,
): boolean {
  if (!box) return true;
  return issues.every((i) => {
    const b = box[i.id];
    if (!b) return optional;
    return p[i.id]! >= b.min - 1e-9 && p[i.id]! <= b.max + 1e-9;
  });
}
