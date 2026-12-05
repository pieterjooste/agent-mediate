/**
 * RULES_VERSION 1.5.0 mechanism property & cross-language parity suite (MPC-01..04, N1..N6).
 *
 * Runs fast CI defaults during `npm test` (~2,500 function trials + 250 full state-machine disputes + 200 TS↔Python
 * parity openings); set `AM_FULL_PROPERTY_SWEEP=1` to run the full 64,000-trial sweep (seeds 1, 2, 3 × 20k +
 * 20261204 × 4k), 3,000 state-machine disputes, and 1,500 TS↔Python parity openings.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  apply,
  canonicalJson,
  clampedCrossingTerms,
  compactViewFor,
  computeDeclaredInputCommitment,
  computeProposalKeyCommitment,
  createDispute,
  crossingTerms,
  declaredReferenceTerms,
  derivePartyInputSalt,
  deriveProposalSalt,
  determinationReferenceTerms,
  findLeaks,
  isOnGrid,
  issuesHash,
  nashProposal,
  paretoImproveTerms,
  presentProposal,
  publicAuditEntry,
  requireMandateCovers,
  sha256Hex,
  snap,
  utility,
  validateIssues,
  validatePrivate,
  verifyAuditChain,
  verifyProposalOpening,
  verifyPublicAuditChain,
  viewFor,
  withinDeterminationMandate,
  withinMandate,
  type Command,
  type DisputeState,
  type DomainEvent,
  type Issue,
  type Mandate,
  type Package,
  type Party,
  type PrivateInputs,
} from "../src/index.ts";
import { CREDIT, Harness, REFUND, single } from "./helpers.ts";
import { inBox, onGrid, randBounds, randIssue, randOfferIn, randPrivate, ri, rng } from "./prop-gen.ts";

const FULL_SWEEP = process.env.AM_FULL_PROPERTY_SWEEP === "1";

describe("RULES_VERSION 1.5.0 mechanism upgrades & property invariants (MPC-01..04, N1..N6)", () => {
  it("MPC-02 (defer2): exact integer snapping & inward bound clamp prevent >1e9 step limit/mandate breaches", () => {
    const I: Issue = {
      id: "refundUsd",
      label: "Refund",
      unit: "USD",
      min: 0,
      max: 3e11,
      step: 3e10,
      claimantPrefers: "higher",
      obligor: "respondent",
    };
    validateIssues([I]);
    assert.equal(snap(I, 6e10 - 10, "floor"), 3e10);
    assert.equal(snap(I, 3e10 + 10, "ceil"), 6e10);
    for (const step of [1e6, 1e9, 3e10, 1e12]) {
      const iss = { ...I, step, max: step * 10 };
      assert.equal(snap(iss, 2 * step - 1, "floor"), step, `step=${step} floor(2*step - 1) must not jump to 2*step`);
      assert.equal(snap(iss, step + 1, "ceil"), 2 * step, `step=${step} ceil(step + 1) must not drop to step`);
    }

    const mk = (agent: string, bounds: Mandate["bounds"]): Mandate => ({
      id: "m",
      principalId: "p",
      agentId: agent,
      bounds,
      expiresAt: 9e12,
      issuedAt: 1,
    });
    const mc = mk("c", { refundUsd: { min: 0, max: 6e10 - 10 } });
    const mr = mk("r", { refundUsd: { min: 0, max: 3e11 } });
    requireMandateCovers(mc, [I]);
    requireMandateCovers(mr, [I]);
    const privates = {
      claimant: { weights: { refundUsd: 1 }, walkaway: { refundUsd: 3e10 } },
      respondent: { weights: { refundUsd: 1 }, walkaway: { refundUsd: 2.7e11 } },
    };
    const crossed = clampedCrossingTerms(
      [I],
      { claimant: { refundUsd: 3e10 }, respondent: { refundUsd: 2.7e11 } },
      privates,
      { claimant: mc, respondent: mr },
    );
    assert.deepEqual(crossed, { refundUsd: 3e10 });
    assert.equal(withinMandate([I], mc, crossed!), true);

    const J: Issue = { id: "creditUsd", label: "Credit", unit: "USD", min: 0, max: 100, step: 1, claimantPrefers: "higher", obligor: "respondent" };
    const IJ = [I, J];
    const priv2 = {
      claimant: { weights: { refundUsd: 0.9, creditUsd: 0.1 }, walkaway: { refundUsd: 0, creditUsd: 0 } },
      respondent: {
        weights: { refundUsd: 0.1, creditUsd: 0.9 },
        walkaway: { refundUsd: 3e10, creditUsd: 50 },
        limits: { refundUsd: { min: 0, max: 6e10 - 10 } },
      },
    };
    validatePrivate(IJ, priv2.claimant);
    validatePrivate(IJ, priv2.respondent);
    for (const split of [0.3, 0.5, 0.7]) {
      const n = nashProposal(IJ, priv2, split);
      assert.ok(n !== null);
      assert.equal(n!.refundUsd! > 6e10 - 10, false, `split=${split} must not exceed respondent limit 6e10 - 10`);
    }
  });

  it("MPC-03 (strat-ref): walkaway shading has zero slope on determinationReferenceTerms under option (c)", () => {
    const I: Issue = { id: "refundUsd", label: "R", unit: "USD", min: 0, max: 1000, step: 10, claimantPrefers: "higher", obligor: "respondent" };
    const mandates = {
      claimant: { id: "mc", principalId: "pc", agentId: "ac", bounds: { refundUsd: { min: 200, max: 1000 } }, expiresAt: 9e12 },
      respondent: { id: "mr", principalId: "pr", agentId: "ar", bounds: { refundUsd: { min: 0, max: 800 } }, expiresAt: 9e12 },
    };
    for (const [wc, wr] of [
      [300, 700],
      [600, 400],
    ] as const) {
      const baseRef = determinationReferenceTerms(
        [I],
        { claimant: { weights: { refundUsd: 1 }, walkaway: { refundUsd: wc } }, respondent: { weights: { refundUsd: 1 }, walkaway: { refundUsd: wr } } },
        mandates,
      );
      assert.deepEqual(baseRef, { refundUsd: 500 });
      for (const lie of [100, 200, 400]) {
        const liedRef = determinationReferenceTerms(
          [I],
          {
            claimant: { weights: { refundUsd: 1 }, walkaway: { refundUsd: Math.min(1000, wc + lie) } },
            respondent: { weights: { refundUsd: 1 }, walkaway: { refundUsd: wr } },
          },
          mandates,
        );
        assert.deepEqual(liedRef, baseRef, `walkaway lie +${lie} must have 0 slope on R*`);
      }
    }
  });

  it("MPC-04 & N4: recovers zero-surplus identical walkaways and awards eligible runner-up when closer offer exceeds counterparty determinationBounds", () => {
    // MPC-04 zero-surplus identical walkaways from prop-fn seed 3
    const zeroIssues: Issue[] = [
      { id: "refundUsd", label: "Refund", unit: "USD", min: 0, max: 75, step: 25, claimantPrefers: "higher", obligor: "respondent" },
      { id: "creditUsd", label: "Credit", unit: "USD", min: -50, max: 0, step: 10, claimantPrefers: "higher", obligor: "respondent" },
    ];
    const zeroPrivs: Record<Party, PrivateInputs> = {
      claimant: { weights: { refundUsd: 0.6, creditUsd: 0.4 }, walkaway: { refundUsd: 75, creditUsd: -20 } },
      respondent: { weights: { refundUsd: 0.4, creditUsd: 0.6 }, walkaway: { refundUsd: 75, creditUsd: -20 } },
    };
    assert.deepEqual(nashProposal(zeroIssues, zeroPrivs, 0.5), { refundUsd: 75, creditUsd: -20 });

    // N4: 2-issue determination where Claimant's final offer is closer to R* in mean-weight L1 distance
    // but exceeds Respondent's determinationBounds on serviceCreditUsd, while Respondent's final offer is eligible in D_C ∩ D_R.
    const h = new Harness({
      issues: [REFUND, CREDIT],
      config: { maxRounds: 3, stallThreshold: 0 },
      determination: { claimant: true, respondent: true },
      claimantBounds: { refundUsd: { min: 400, max: 1000 }, serviceCreditUsd: { min: 0, max: 500 } },
      claimantDeterminationBounds: { refundUsd: { min: 300, max: 1000 }, serviceCreditUsd: { min: 0, max: 500 } },
      respondentBounds: { refundUsd: { min: 0, max: 500 }, serviceCreditUsd: { min: 0, max: 200 } },
      respondentDeterminationBounds: { refundUsd: { min: 0, max: 700 }, serviceCreditUsd: { min: 0, max: 200 } },
    }).toBargaining();

    const cPriv: PrivateInputs = { weights: { refundUsd: 0.8, serviceCreditUsd: 0.2 }, walkaway: { refundUsd: 600, serviceCreditUsd: 100 } };
    const rPriv: PrivateInputs = { weights: { refundUsd: 0.8, serviceCreditUsd: 0.2 }, walkaway: { refundUsd: 400, serviceCreditUsd: 100 } };
    h.round({ offer: { refundUsd: 900, serviceCreditUsd: 400 }, private: cPriv }, { offer: { refundUsd: 100, serviceCreditUsd: 0 }, private: rPriv });
    h.round({ offer: { refundUsd: 850, serviceCreditUsd: 350 }, response: "reject" }, { offer: { refundUsd: 200, serviceCreditUsd: 50 }, response: "reject" });
    h.round({ offer: { refundUsd: 800, serviceCreditUsd: 300 }, response: "reject" }, { offer: { refundUsd: 250, serviceCreditUsd: 50 }, response: "reject" });
    assert.equal(h.state.status, "DETERMINATION");
    // D = [300..700] x [0..200] -> R* = { refundUsd: 500, serviceCreditUsd: 100 }
    assert.deepEqual(h.state.determination?.reference, { refundUsd: 500, serviceCreditUsd: 100 });
    // Claimant offers { refundUsd: 500, serviceCreditUsd: 300 }: mean-weight dist = 0.8*0 + 0.2*(200/500) = 0.08 (closer!),
    // but serviceCreditUsd=300 exceeds Respondent's determinationBounds.max=200!
    // Respondent offers { refundUsd: 350, serviceCreditUsd: 100 }: mean-weight dist = 0.8*(150/1000) + 0 = 0.12, AND lies inside D!
    h.send({ type: "SUBMIT_FINAL_OFFER", actor: "claimant", offer: { refundUsd: 500, serviceCreditUsd: 300 } });
    h.send({ type: "SUBMIT_FINAL_OFFER", actor: "respondent", offer: { refundUsd: 350, serviceCreditUsd: 100 } });
    assert.equal(h.state.status, "EXECUTION_PENDING");
    assert.deepEqual(h.state.outcome?.kind === "SETTLED" && h.state.outcome.terms, { refundUsd: 350, serviceCreditUsd: 100 });
  });

  it("function-level property sweep: 0 P3_crossing_below_own_offer, 0 D125_miss, 0 snap/limit/mandate breaches", () => {
    const runs: Array<[number, number]> = FULL_SWEEP
      ? [
          [1, 20_000],
          [2, 20_000],
          [3, 20_000],
          [20261204, 4_000],
        ]
      : [
          [1, 800],
          [2, 800],
          [3, 800],
          [20261204, 400],
        ];

    const violations: Record<string, unknown> = {};
    const recordViolation = (k: string, detail: unknown) => {
      violations[k] ??= detail;
    };
    const mk = (agent: string, bounds: Mandate["bounds"]): Mandate => ({
      id: "m",
      principalId: "p",
      agentId: agent,
      bounds,
      expiresAt: 9e12,
      issuedAt: 1,
    });

    for (const [seed, count] of runs) {
      const r = rng(seed);
      for (let t = 0; t < count; t++) {
        const kind = t % 10 === 9 ? "large" : t % 3 === 0 ? "small" : "mixed";
        const m = ri(r, 1, 5);
        const issues: Issue[] = Array.from({ length: m }, (_, j) => randIssue(r, j, kind));
        try {
          validateIssues(issues);
        } catch {
          continue;
        }
        const offGrid = r() < 0.5;
        const pc = randPrivate(r, issues, r() < 0.6, offGrid);
        const pr = randPrivate(r, issues, r() < 0.6, offGrid);
        try {
          validatePrivate(issues, pc);
          validatePrivate(issues, pr);
        } catch {
          continue;
        }
        const privates = { claimant: pc, respondent: pr };
        const split = 0.3 + 0.4 * r();
        const rc = utility(issues, pc.weights, pc.walkaway, "claimant");
        const rr = utility(issues, pr.weights, pr.walkaway, "respondent");

        const nash = nashProposal(issues, privates, split);
        if (nash) {
          if (!onGrid(issues, nash)) recordViolation("P1_nash_offgrid", { seed, t, issues, nash });
          if (!inBox(issues, pc.limits, nash, true) || !inBox(issues, pr.limits, nash, true)) {
            recordViolation("P1_nash_outside_limits", { seed, t, issues, privates, nash });
          }
          if (utility(issues, pc.weights, nash, "claimant") < rc - 1e-9 || utility(issues, pr.weights, nash, "respondent") < rr - 1e-9) {
            recordViolation("P1_nash_below_walkaway", { seed, t, issues, privates, nash });
          }
        }

        const pp = presentProposal(issues, privates, split);
        if (pp.settles !== (nash !== null)) recordViolation("P2_settles_mismatch", { seed, t });
        if (!pp.settles) {
          for (const p of ["claimant", "respondent"] as Party[]) {
            const v = pp.views[p];
            const pv = privates[p];
            if (!onGrid(issues, v)) recordViolation("P2_standin_offgrid", { seed, t, p });
            if (!inBox(issues, pv.limits, v, true)) recordViolation("P2_standin_outside_own_limits", { seed, t, p });
            if (utility(issues, pv.weights, v, p) < utility(issues, pv.weights, pv.walkaway, p) - 1e-9) {
              recordViolation("P2_standin_below_own_walkaway", { seed, t, p });
            }
          }
        }

        const ref = declaredReferenceTerms(issues, privates);
        if (!onGrid(issues, ref)) recordViolation("P6_reference_offgrid", { seed, t });
        const pp2 = presentProposal(structuredClone(issues), structuredClone(privates), split);
        if (canonicalJson(pp) !== canonicalJson(pp2)) recordViolation("P7_nondeterministic", { seed, t });

        // Exhaustive D125 miss check on small grids
        if (kind === "small") {
          let total = 1;
          for (const i of issues) total *= Math.round((i.max - i.min) / i.step) + 1;
          if (total <= 60_000) {
            const idx = issues.map(() => 0);
            let found = false;
            const sizes = issues.map((i) => Math.round((i.max - i.min) / i.step) + 1);
            outer: for (;;) {
              const pkg: Package = {};
              issues.forEach((i, j) => (pkg[i.id] = i.min + idx[j]! * i.step));
              if (
                inBox(issues, pc.limits, pkg, true) &&
                inBox(issues, pr.limits, pkg, true) &&
                utility(issues, pc.weights, pkg, "claimant") >= rc - 1e-9 &&
                utility(issues, pr.weights, pkg, "respondent") >= rr - 1e-9
              ) {
                found = true;
                break;
              }
              for (let j = 0; ; j++) {
                if (j === issues.length) break outer;
                idx[j]!++;
                if (idx[j]! < sizes[j]!) break;
                idx[j] = 0;
              }
            }
            if (found && !nash) recordViolation("D125_miss", { seed, t, issues, privates });
            if (!found && nash) recordViolation("P1_nash_found_but_no_zone", { seed, t, issues, privates, nash });
          }
        }

        const bc = randBounds(r, issues, pc, offGrid);
        const br = randBounds(r, issues, pr, offGrid);
        try {
          requireMandateCovers(mk("c", bc), issues);
          requireMandateCovers(mk("r", br), issues);
        } catch {
          continue;
        }
        const mandates = { claimant: mk("c", bc), respondent: mk("r", br) };
        for (let k = 0; k < 4; k++) {
          const oc = randOfferIn(r, issues, bc);
          const or = randOfferIn(r, issues, br);
          const offers = { claimant: oc, respondent: or };
          const mid = crossingTerms(issues, offers, privates);
          const res = clampedCrossingTerms(issues, offers, privates, mandates);
          if (res) {
            if (!mid) recordViolation("P3_settled_without_crossing", { seed, t });
            if (!onGrid(issues, res)) recordViolation("P3_crossing_offgrid", { seed, t });
            if (!withinMandate(issues, mandates.claimant, res) || !withinMandate(issues, mandates.respondent, res)) {
              recordViolation("P3_crossing_outside_mandate", { seed, t, issues, mandates, offers, res });
            }
            const ucOwn = utility(issues, pc.weights, oc, "claimant");
            const urOwn = utility(issues, pr.weights, or, "respondent");
            const uc = utility(issues, pc.weights, res, "claimant");
            const ur = utility(issues, pr.weights, res, "respondent");
            if (uc < ucOwn - 1e-9 || ur < urOwn - 1e-9) {
              recordViolation("P3_crossing_below_own_offer", { seed, t, issues, privates, offers, res, uc, ucOwn, ur, urOwn });
            }
          }

          const base = res ?? oc;
          const imp = paretoImproveTerms(issues, base, privates, mandates, split);
          if (imp) {
            if (!onGrid(issues, imp)) recordViolation("P4_improve_offgrid", { seed, t });
            if (
              utility(issues, pc.weights, imp, "claimant") < utility(issues, pc.weights, base, "claimant") - 1e-9 ||
              utility(issues, pr.weights, imp, "respondent") < utility(issues, pr.weights, base, "respondent") - 1e-9
            ) {
              recordViolation("P4_improve_not_weak_pareto", { seed, t });
            }
            if (
              !withinMandate(issues, mandates.claimant, imp) ||
              !withinMandate(issues, mandates.respondent, imp) ||
              !inBox(issues, pc.limits, imp, true) ||
              !inBox(issues, pr.limits, imp, true)
            ) {
              recordViolation("P4_improve_outside", { seed, t });
            }
          }
        }

        for (const i of issues) {
          for (let k = 0; k < 4; k++) {
            const v = i.min + r() * (i.max - i.min);
            const f = snap(i, v, "floor");
            const c = snap(i, v, "ceil");
            const n = snap(i, v, "nearest");
            const tol = 1e-9 * Math.max(1, Math.abs(v));
            if (!isOnGrid(i, f) || !isOnGrid(i, c) || !isOnGrid(i, n)) recordViolation("P5_snap_offgrid", { seed, t, i, v });
            if (f > v + tol) recordViolation("P5_snap_floor_above_v", { seed, t, i, v, f });
            if (c < v - tol) recordViolation("P5_snap_ceil_below_v", { seed, t, i, v, c });
            if (Math.abs(n - v) > i.step / 2 + tol) recordViolation("P5_snap_nearest_far", { seed, t, i, v, n });
          }
        }
      }
    }

    assert.deepEqual(violations, {});
  });

  it("machine-level property sweep: audit chains, replay determinism, secret non-interference, and 0 own-offer midpoint shortfalls", () => {
    const N = FULL_SWEEP ? 3_000 : 250;
    const r = rng(11);
    const MIN = 60_000;
    const DAY = 86_400_000;
    const T0 = Date.UTC(2026, 10, 1, 8);
    const PARTIES: Party[] = ["claimant", "respondent"];
    const ids: Record<Party, string> = { claimant: "agent:c.example", respondent: "agent:r.example" };
    const META =
      /\.(round|roundsCompleted|proposalCount|createdAt|at|deadline|roundDeadline|wallClockDeadline|nextDeadline|executionDeadline|evidenceDeadline|proposalNumber|seq|maxRounds|stallWindow|stallThreshold|proposalFromRound|[A-Za-z]*TimeoutMs|[A-Za-z]*WallClockMs|issuedAt|expiresAt|mandateUpdates)$/;
    const violations: Record<string, unknown> = {};
    const recordViolation = (k: string, detail: unknown) => {
      violations[k] ??= detail;
    };

    const mk = (
      p: Party,
      bounds: Mandate["bounds"],
      det: boolean,
      detBounds: Mandate["bounds"] | undefined,
      issuedAt: number,
      expiresAt = T0 + 30 * DAY,
    ): Mandate => ({
      id: `m-${p}-${issuedAt}`,
      principalId: `principal:${p}`,
      agentId: ids[p],
      bounds,
      expiresAt,
      issuedAt,
      ...(det ? { determinationConsent: true } : {}),
      ...(detBounds ? { determinationBounds: detBounds } : {}),
    });

    const scanLeaks = (obj: unknown, state: DisputeState, p: Party, path = "$"): string[] => {
      if (obj === null || obj === undefined) return [];
      if (Array.isArray(obj)) return obj.flatMap((v) => scanLeaks(v, state, p, `${path}[]`));
      if (typeof obj === "object") {
        return Object.entries(obj).flatMap(([k, v]) =>
          path === "$" && k === "rules" ? [] : path.endsWith(".proofCounts") ? [] : scanLeaks(v, state, p, `${path}.${k}`),
        );
      }
      if (META.test(path) || typeof obj !== "number") return [];
      return findLeaks(String(obj), state, p).map((l) => `${path}=${obj} ~ ${l.source}`);
    };

    const effBounds = (issue: Issue, m: Mandate, bothDet: boolean): [number, number] => {
      let lo = Math.max(issue.min, m.bounds[issue.id]!.min);
      let hi = Math.min(issue.max, m.bounds[issue.id]!.max);
      if (bothDet) {
        const d = m.determinationBounds?.[issue.id] ?? m.bounds[issue.id]!;
        lo = Math.max(lo, d.min);
        hi = Math.min(hi, d.max);
      }
      let gLo = snap(issue, lo, "ceil");
      let gHi = snap(issue, hi, "floor");
      if (gLo < lo - 1e-9 && gLo < issue.max) gLo = snap(issue, gLo + issue.step, "nearest");
      if (gHi > hi + 1e-9 && gHi > issue.min) gHi = snap(issue, gHi - issue.step, "nearest");
      return [gLo, gHi];
    };

    for (let t = 0; t < N; t++) {
      const m = ri(r, 1, 5);
      const issues: Issue[] = Array.from({ length: m }, (_, j) => randIssue(r, j, t % 2 ? "small" : "mixed"));
      try {
        validateIssues(issues);
      } catch {
        continue;
      }
      const offGrid = r() < 0.4;
      const priv: Record<Party, PrivateInputs> = {
        claimant: randPrivate(r, issues, r() < 0.5, offGrid),
        respondent: randPrivate(r, issues, r() < 0.5, offGrid),
      };
      try {
        validatePrivate(issues, priv.claimant);
        validatePrivate(issues, priv.respondent);
      } catch {
        continue;
      }
      const det = { claimant: r() < 0.6, respondent: r() < 0.6 };
      const bounds = {
        claimant: randBounds(r, issues, priv.claimant, offGrid),
        respondent: randBounds(r, issues, priv.respondent, offGrid),
      };
      const detB: Record<Party, Mandate["bounds"] | undefined> = { claimant: undefined, respondent: undefined };
      for (const p of PARTIES) {
        if (det[p] && r() < 0.6) {
          detB[p] = Object.fromEntries(issues.map((i) => [i.id, r() < 0.7 ? { min: i.min, max: i.max } : bounds[p][i.id]!]));
        }
      }
      const mand: Record<Party, Mandate> = {
        claimant: mk("claimant", bounds.claimant, det.claimant, detB.claimant, T0 - MIN),
        respondent: mk("respondent", bounds.respondent, det.respondent, detB.respondent, T0 - MIN),
      };
      try {
        requireMandateCovers(mand.claimant, issues);
        requireMandateCovers(mand.respondent, issues);
      } catch {
        continue;
      }
      const keyed = r() < 0.5;
      const salt = `salt-11-${t}-`.padEnd(48, "s");
      const cfg = {
        maxRounds: ri(r, 3, 8),
        stallThreshold: r() < 0.5 ? 0.05 : 0.02,
        roundTimeoutMs: 2 * MIN,
        bargainingWallClockMs: 30 * MIN,
      };
      const createInput = {
        id: `dsp_11_${t}`,
        auditSalt: salt,
        claimantId: ids.claimant,
        claimantMandate: mand.claimant,
        respondentId: ids.respondent,
        contractHash: "c".repeat(64),
        claim: { summary: "s", requestedRemedy: "r" },
        feePaid: true,
        discloseGapOnFailure: r() < 0.5,
        config: cfg,
        ...(keyed ? { proposalKey: "k".repeat(64) } : {}),
      };
      let now = T0;
      const cr = createDispute(createInput, now);
      if (!cr.ok) {
        recordViolation("create_failed", cr.error);
        continue;
      }
      let s: DisputeState = cr.state;
      const curStatus = (): DisputeState["status"] => s.status;
      const events: DomainEvent[] = [...cr.events];
      const log: Array<{ cmd: Command; now: number }> = [];
      const send = (cmd: Command): boolean => {
        const res = apply(s, cmd, now);
        if (!res.ok) return false;
        s = res.state;
        events.push(...res.events);
        log.push({ cmd: structuredClone(cmd), now });
        return true;
      };
      send({ type: "JOIN", actor: "respondent", respondentId: ids.respondent, mandate: mand.respondent, feePaid: true, discloseGapOnFailure: r() < 0.5 });
      send({ type: "CLOSE_EVIDENCE", actor: "claimant" });
      send({ type: "CLOSE_EVIDENCE", actor: "respondent" });
      send({ type: "PROPOSE_ISSUES", actor: "system", issues });
      const h = issuesHash(issues);
      send({ type: "CONFIRM_ISSUES", actor: "claimant", issuesHash: h });
      send({ type: "CONFIRM_ISSUES", actor: "respondent", issuesHash: h });
      if (s.status !== "BARGAINING") {
        recordViolation("did_not_reach_bargaining", { status: s.status });
        continue;
      }
      const bothDet = det.claimant && det.respondent;
      const conc = { claimant: 0.1 + 0.5 * r(), respondent: 0.1 + 0.5 * r() };
      const accProb = { claimant: r(), respondent: r() };
      const frac: Record<Party, number> = { claimant: 0, respondent: 0 };
      let guard = 0;
      while (s.status === "BARGAINING" && guard++ < 40) {
        const roundNo = s.bargaining!.round;
        for (const p of PARTIES) {
          if (s.status !== "BARGAINING" || s.bargaining!.round !== roundNo) break;
          if (r() < 0.05) continue;
          if (r() < 0.08 && (s.parties[p]!.mandateUpdates ?? 0) < 3) {
            const prev = s.parties[p]!.mandate;
            const nb = Object.fromEntries(
              issues.map((i) => [i.id, { min: Math.min(prev.bounds[i.id]!.min, i.min), max: Math.max(prev.bounds[i.id]!.max, i.max) }]),
            );
            const nd = prev.determinationConsent ? Object.fromEntries(issues.map((i) => [i.id, { min: i.min, max: i.max }])) : undefined;
            const next = mk(p, nb, prev.determinationConsent === true, nd, Math.max(now, (prev.issuedAt ?? 0) + 1), prev.expiresAt);
            if (send({ type: "UPDATE_MANDATE", actor: p, mandate: next })) mand[p] = next;
          }
          const pm = s.parties[p]!.mandate;
          frac[p] = Math.min(1, frac[p] + conc[p] * r());
          const offer: Package = {};
          const last = s.bargaining!.lastOffer[p];
          for (const i of issues) {
            const [lo, hi] = effBounds(i, pm, bothDet);
            if (lo > hi + 1e-9) continue;
            const meHigh = (p === "claimant") === (i.claimantPrefers === "higher");
            const start = meHigh ? hi : lo;
            const target = meHigh ? lo : hi;
            let v = snap(i, start + (target - start) * frac[p], "nearest");
            v = Math.min(hi, Math.max(lo, v));
            if (last) v = meHigh ? Math.min(v, last[i.id]!) : Math.max(v, last[i.id]!);
            offer[i.id] = v;
          }
          if (Object.keys(offer).length !== issues.length) continue;
          const prop = s.bargaining!.proposal;
          let response: "accept" | "reject" | undefined;
          if (prop) {
            const terms = prop.views ? prop.views[p] : prop.terms!;
            response = withinMandate(issues, pm, terms) && r() < accProb[p] ? "accept" : "reject";
          }
          const cmd: Command = {
            type: "SUBMIT_ROUND",
            actor: p,
            round: roundNo,
            offer,
            ...(s.bargaining!.private[p] === null ? { private: priv[p] } : {}),
            ...(response ? { proposalResponse: response } : {}),
          };
          // I8: error-code differential vs counterparty-secret-perturbed twin state
          const twin = structuredClone(s);
          const cp: Party = p === "claimant" ? "respondent" : "claimant";
          if (twin.bargaining!.private[cp]) {
            const alt = randPrivate(rng(t * 31 + roundNo), issues, true, false);
            try {
              validatePrivate(issues, alt);
              twin.bargaining!.private[cp] = alt;
            } catch {
              // ignore invalid perturbed sample
            }
          }
          const r1 = apply(s, cmd, now);
          const r2 = apply(twin, cmd, now);
          const sameErr = r1.ok === r2.ok && (r1.ok || (!r2.ok && r1.error.code === r2.error.code && r1.error.message === r2.error.message));
          if (!sameErr) recordViolation("I8_error_depends_on_counterparty_secret", { t, roundNo });
          if (!send(cmd) && last) send({ ...cmd, offer: last });
        }
        if (s.status === "BARGAINING" && s.bargaining!.round === roundNo) {
          now = Math.max(now, s.bargaining!.roundDeadline);
          send({ type: "TICK", actor: "system" });
        } else {
          now += 10_000;
        }
      }
      if (curStatus() === "BARGAINING") recordViolation("I4_no_termination", { t });
      if (curStatus() === "DETERMINATION") {
        // Core-computed R* (N3) is already present!
        if (s.bargaining!.private.claimant && s.bargaining!.private.respondent && s.determination!.reference === null) {
          recordViolation("N3_missing_core_determination_reference", { t });
        }
        for (const p of PARTIES) {
          if (curStatus() !== "DETERMINATION" || r() < 0.2) continue;
          const last = s.bargaining!.lastOffer[p];
          if (!last) continue;
          const pm = s.parties[p]!.mandate;
          const off: Package = {};
          for (const i of issues) {
            const [lo, hi] = effBounds(i, pm, true);
            const meHigh = (p === "claimant") === (i.claimantPrefers === "higher");
            let v = snap(i, last[i.id]! + (meHigh ? -1 : 1) * r() * 0.3 * (i.max - i.min), "nearest");
            v = Math.min(hi, Math.max(lo, v));
            v = meHigh ? Math.min(v, last[i.id]!) : Math.max(v, last[i.id]!);
            off[i.id] = v;
          }
          send({ type: "SUBMIT_FINAL_OFFER", actor: p, offer: off });
        }
        if (curStatus() === "DETERMINATION") {
          now = Math.max(now, s.determination!.deadline);
          send({ type: "TICK", actor: "system" });
        }
      }
      if (curStatus() === "EXECUTION_PENDING" && s.execution!.improvement?.status === "OPEN") {
        for (const p of PARTIES) send({ type: "RESPOND_IMPROVEMENT", actor: p, response: r() < 0.8 ? "accept" : "decline" });
      }
      if (curStatus() === "EXECUTION_PENDING") {
        now = Math.max(now, s.execution!.deadline);
        send({ type: "TICK", actor: "system" });
      }

      const o = s.outcome;
      if (o?.kind === "SETTLED") {
        const terms = o.terms;
        if (!onGrid(issues, terms)) recordViolation("I1_terms_offgrid", { t, terms });
        const mc = s.parties.claimant.mandate;
        const mr = s.parties.respondent!.mandate;
        if (o.method === "FINAL_OFFER_DETERMINATION") {
          if (!withinDeterminationMandate(issues, mc, terms) || !withinDeterminationMandate(issues, mr, terms)) {
            recordViolation("I2_det_outside_det_mandate", { t, terms });
          }
        } else if (!withinMandate(issues, mc, terms) || !withinMandate(issues, mr, terms)) {
          recordViolation(`I2_${o.method}_outside_mandate`, { t, terms });
        }
        const settledEv = [...events].reverse().find((e) => e.type === "SETTLED");
        const method = (settledEv?.data as { method?: string })?.method;
        if (method === "OVERLAP_MIDPOINT") {
          const t0 = (settledEv!.data as { terms: Package }).terms;
          const lastSubs = [...events].reverse().filter((e) => e.type === "ROUND_SUBMISSION");
          for (const p of PARTIES) {
            const own = (lastSubs.find((e) => (e.data as { party: string }).party === p)?.data as { offer: Package })?.offer;
            if (own && utility(issues, priv[p].weights, t0, p) < utility(issues, priv[p].weights, own, p) - 1e-9) {
              recordViolation("MPC01_midpoint_worse_than_own_offer", { t, p });
            }
          }
        }
      }

      const ac = verifyAuditChain(events, salt);
      if (!ac.ok || ac.head !== s.audit.head) recordViolation("I6_audit_chain", { t, ac });
      for (const p of PARTIES) {
        const pub = verifyPublicAuditChain(events.map((e) => publicAuditEntry(e, p)));
        if (!pub.ok || pub.head !== s.audit.head) recordViolation("I6_public_chain", { t, p });
        const leaks = [...scanLeaks(viewFor(s, p), s, p), ...scanLeaks(compactViewFor(s, p), s, p)];
        for (const e of events) {
          if ((e.visibility === "both" || e.visibility === p) && !["SETTLED", "SETTLEMENT_IMPROVED", "IMPROVEMENT_OFFERED"].includes(e.type)) {
            leaks.push(...scanLeaks(e.data, s, p, `$.event.${e.type}`));
          }
        }
        if (leaks.length > 0) recordViolation("I7_secret_leak", { t, p, sample: leaks.slice(0, 3) });
      }

      // Replay determinism
      const cr2 = createDispute(structuredClone(createInput), T0);
      assert.equal(cr2.ok, true);
      let s2 = cr2.state;
      for (const { cmd, now: n } of log) {
        const rr = apply(s2, cmd, n);
        if (!rr.ok) {
          recordViolation("I5_replay_rejected", { t, err: rr.error });
          break;
        }
        s2 = rr.state;
      }
      if (canonicalJson(s) !== canonicalJson(s2)) recordViolation("I5_replay_state_diverged", { t });
    }

    assert.deepEqual(violations, {});
  });

  it("TS↔Python verify_proposal_opening parity across small, mixed, and ultra-large-step grids with mandates", () => {
    const N = FULL_SWEEP ? 1_500 : 200;
    const r = rng(99);
    const openings: Array<{ opening: unknown; ts: ReturnType<typeof verifyProposalOpening>; kind: string }> = [];
    for (let t = 0; t < N; t++) {
      const m = ri(r, 1, 5);
      const kind = t % 7 === 6 ? "large" : t % 2 ? "small" : "mixed";
      const issues: Issue[] = Array.from({ length: m }, (_, j) => randIssue(r, j, kind));
      try {
        validateIssues(issues);
      } catch {
        continue;
      }
      const offGrid = r() < 0.5;
      const pc = randPrivate(r, issues, r() < 0.6, offGrid);
      const pr = randPrivate(r, issues, r() < 0.6, offGrid);
      try {
        validatePrivate(issues, pc);
        validatePrivate(issues, pr);
      } catch {
        continue;
      }
      const disputeId = `dsp_par_99_${t}`;
      const salt = `audit-salt-${t}`.padEnd(40, "z");
      const mode = r() < 0.5 ? "salted" : "keyed";
      const keyOrSalt = mode === "salted" ? deriveProposalSalt(salt, disputeId) : sha256Hex(`pk${t}`);
      const declared = {
        claimant: {
          private: pc,
          partySalt: derivePartyInputSalt(salt, disputeId, "claimant"),
          commitment: computeDeclaredInputCommitment(disputeId, "claimant", derivePartyInputSalt(salt, disputeId, "claimant"), pc),
        },
        respondent: {
          private: pr,
          partySalt: derivePartyInputSalt(salt, disputeId, "respondent"),
          commitment: computeDeclaredInputCommitment(disputeId, "respondent", derivePartyInputSalt(salt, disputeId, "respondent"), pr),
        },
      };
      const withMandates = r() < 0.6;
      let mandates: Record<Party, Mandate> | undefined;
      let observedDeterminationReference: Package | null | undefined;
      if (withMandates) {
        const bc = randBounds(r, issues, pc, offGrid);
        const br = randBounds(r, issues, pr, offGrid);
        const mc: Mandate = { id: "mc", principalId: "pc", agentId: "ac", bounds: bc, expiresAt: 9e12 };
        const mr: Mandate = { id: "mr", principalId: "pr", agentId: "ar", bounds: br, expiresAt: 9e12 };
        try {
          requireMandateCovers(mc, issues);
          requireMandateCovers(mr, issues);
          mandates = { claimant: mc, respondent: mr };
          const ref = determinationReferenceTerms(issues, { claimant: pc, respondent: pr }, mandates);
          if (ref !== null && r() < 0.7) observedDeterminationReference = ref;
        } catch {
          mandates = undefined;
        }
      }
      const opening = {
        disputeId,
        issues,
        expectedIssuesHash: issuesHash(issues),
        mode: mode as "keyed" | "salted",
        proposalKeyOrSalt: keyOrSalt,
        proposalKeyCommitment: computeProposalKeyCommitment(disputeId, keyOrSalt, mode as "keyed" | "salted"),
        declared,
        ...(mandates ? { mandates } : {}),
        ...(observedDeterminationReference ? { observedDeterminationReference } : {}),
      };
      const ts = verifyProposalOpening(opening);
      openings.push({ opening, ts, kind });
    }

    const pySrcDir = fileURLToPath(new URL("../../python/src", import.meta.url));
    const pyScript = [
      "import json, sys",
      `sys.path.insert(0, ${JSON.stringify(pySrcDir)})`,
      "from agent_mediate.jcs import canonical_json",
      "from agent_mediate.protocol import verify_proposal_opening",
      "items = json.loads(sys.stdin.read())",
      "mismatches = []",
      "for idx, e in enumerate(items):",
      "    py = verify_proposal_opening(e['opening'])",
      "    ts = e['ts']",
      "    if ts['ok'] != py['ok']:",
      "        mismatches.append({'idx': idx, 'kind': e['kind'], 'ts': ts, 'py': py}); continue",
      "    if not ts['ok']: continue",
      "    same = (ts['alpha'] == py['alpha'] and canonical_json(ts['expectedProposal']) == canonical_json(py['expectedProposal']) and canonical_json(ts['expectedDeterminationReference']) == canonical_json(py['expectedDeterminationReference']))",
      "    if not same:",
      "        mismatches.append({'idx': idx, 'kind': e['kind'], 'tsProp': ts['expectedProposal'], 'pyProp': py['expectedProposal'], 'tsRef': ts['expectedDeterminationReference'], 'pyRef': py['expectedDeterminationReference']})",
      "print(json.dumps({'checked': len(items), 'mismatches': mismatches[:3]}))",
    ].join("\n");

    const proc = spawnSync("python3", ["-c", pyScript], {
      input: JSON.stringify(openings),
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
    assert.equal(proc.status, 0, proc.stderr);
    const parsed = JSON.parse(proc.stdout) as { checked: number; mismatches: unknown[] };
    assert.ok(parsed.checked > 0);
    assert.deepEqual(parsed.mismatches, []);
  });
});
