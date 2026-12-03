import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  apply,
  canonicalJson,
  compactViewFor,
  extendDeadlines,
  issuesHash,
  MAX_CANONICAL_JSON_DEPTH,
  RULES_HASH,
  RULES_VERSION,
  validateIssues,
  verifyAuditChain,
  viewFor,
} from "../src/index.ts";
import { CLAIMANT, CONTRACT, DAY, expectError, Harness, mandate, MIN, REFUND, RESPONDENT, single, T0 } from "./helpers.ts";

describe("CR3 core state-machine & audit-chain invariants", () => {
  it("preserves frozen RULES_VERSION and RULES_HASH invariants", () => {
    assert.equal(RULES_VERSION, "1.4.0");
    assert.equal(RULES_HASH, "10b48aa0d8a4a71808f5550f951ad128aa0af44b775b2c88c73ddb1dd1cee173");
  });

  it("CR3-SVC-M1: UPDATE_MANDATE emits zero audit events, CONFIRM_ISSUES always emits MANDATE_REGISTERED, and ROUND_SUBMISSION / FINAL_OFFER fold mandate + mandateUpdates", () => {
    const h = new Harness({
      claimantBounds: { refundUsd: { min: 400, max: 1000 } },
      respondentBounds: { refundUsd: { min: 0, max: 600 } },
      determination: { claimant: true, respondent: true },
      config: { maxRounds: 3 },
    });

    h.toIssueConfirmation().send({ type: "PROPOSE_ISSUES", actor: "system", issues: [REFUND] });
    const hash = issuesHash([REFUND]);

    // Claimant replaces mandate at CONFIRM_ISSUES; respondent reuses existing mandate without replacement.
    // BOTH emit MANDATE_REGISTERED so event count is identical regardless of replacement!
    const preConfirmIdx = h.events.length;
    h.send({
      type: "CONFIRM_ISSUES",
      actor: "claimant",
      issuesHash: hash,
      mandate: mandate(CLAIMANT, { refundUsd: { min: 300, max: 1000 } }, T0 + 30 * DAY, T0 + 1_000, {
        determinationConsent: true,
        scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
      }),
    });
    h.send({ type: "CONFIRM_ISSUES", actor: "respondent", issuesHash: hash });
    assert.equal(h.state.status, "BARGAINING");

    const confirmRegistrations = h.events
      .slice(preConfirmIdx)
      .filter((e) => e.type === "MANDATE_REGISTERED")
      .map((e) => e.data as { party: string; replaced?: boolean });
    assert.equal(confirmRegistrations.length, 2, "CONFIRM_ISSUES always emits MANDATE_REGISTERED for both parties");
    assert.equal(confirmRegistrations.find((x) => x.party === "claimant")?.replaced, true);
    assert.equal(confirmRegistrations.find((x) => x.party === "respondent")?.replaced, false);

    // Respondent widens mandate DURING BARGAINING -> 0 events emitted, counterparty view & audit seq unchanged.
    const claimantViewBefore = viewFor(h.state, "claimant");
    const seqBefore = h.state.audit.seq;
    const eventsBefore = h.events.length;
    h.advance(5_000);
    const updatedRespMandate = mandate(RESPONDENT, { refundUsd: { min: 0, max: 750 } }, T0 + 30 * DAY, T0 + 2_000, {
      determinationConsent: true,
      scope: { contractHash: CONTRACT, counterpartyId: CLAIMANT },
    });
    const rUpdate1 = apply(h.state, { type: "UPDATE_MANDATE", actor: "respondent", mandate: updatedRespMandate }, h.now);
    assert.equal(rUpdate1.ok, true);
    assert.equal(rUpdate1.events.length, 0, "UPDATE_MANDATE must emit zero audit events");
    h.state = rUpdate1.state;
    assert.equal(h.state.audit.seq, seqBefore, "audit.seq must stay invariant across UPDATE_MANDATE");
    assert.equal(h.events.length, eventsBefore);
    assert.deepEqual(viewFor(h.state, "claimant"), claimantViewBefore, "counterparty view must not reveal UPDATE_MANDATE");
    assert.equal(h.state.parties.respondent!.mandateUpdates, 1);

    // Exhaust 3 rounds without settlement -> advances to DETERMINATION.
    h.round({ offer: { refundUsd: 900 }, private: single(500) }, { offer: { refundUsd: 100 }, private: single(700) });
    h.round({ offer: { refundUsd: 850 }, response: "reject" }, { offer: { refundUsd: 150 }, response: "reject" });
    h.round({ offer: { refundUsd: 800 }, response: "reject" }, { offer: { refundUsd: 200 }, response: "reject" });
    assert.equal(h.state.status, "DETERMINATION");

    const respRoundSub = h.events.find(
      (e) => e.type === "ROUND_SUBMISSION" && (e.data as { party?: string }).party === "respondent",
    )!;
    const roundData = respRoundSub.data as {
      mandate: { issuedAt: number };
      mandateUpdates: number;
    };
    assert.equal(roundData.mandate.issuedAt, T0 + 2_000);
    assert.equal(roundData.mandateUpdates, 1);

    // Respondent widens mandate again in DETERMINATION -> 0 events emitted, folded into FINAL_OFFER.
    h.advance(5_000);
    const rUpdate2 = apply(
      h.state,
      {
        type: "UPDATE_MANDATE",
        actor: "respondent",
        mandate: mandate(RESPONDENT, { refundUsd: { min: 0, max: 850 } }, T0 + 30 * DAY, T0 + 3_000, {
          determinationConsent: true,
          scope: { contractHash: CONTRACT, counterpartyId: CLAIMANT },
        }),
      },
      h.now,
    );
    assert.equal(rUpdate2.ok, true);
    assert.equal(rUpdate2.events.length, 0);
    h.state = rUpdate2.state;

    h.send({ type: "SET_DETERMINATION_REFERENCE", actor: "system", terms: { refundUsd: 600 } });
    h.send({ type: "SUBMIT_FINAL_OFFER", actor: "claimant", offer: { refundUsd: 650 } });
    h.send({ type: "SUBMIT_FINAL_OFFER", actor: "respondent", offer: { refundUsd: 550 } });
    assert.equal(h.state.status, "EXECUTION_PENDING");

    const respFinal = h.events.find(
      (e) => e.type === "FINAL_OFFER" && (e.data as { party?: string }).party === "respondent",
    )!;
    const finalData = respFinal.data as {
      mandate: { issuedAt: number };
      mandateUpdates: number;
    };
    assert.equal(finalData.mandate.issuedAt, T0 + 3_000);
    assert.equal(finalData.mandateUpdates, 2);
    assert.equal(verifyAuditChain(h.events).ok, true);
  });

  it("CR3-CORE-L1: pre-bargaining extendDeadlines never over-subtracts from BARGAINING or DETERMINATION UPDATE_MANDATE horizons", () => {
    const h = new Harness({
      determination: { claimant: true, respondent: true },
      claimantMandateExpiry: T0 + 180 * MIN,
      config: {
        maxRounds: 3,
        stageTimeoutMs: 20 * MIN,
        roundTimeoutMs: 10 * MIN,
        bargainingWallClockMs: 60 * MIN,
        determinationTimeoutMs: 30 * MIN,
      },
    });
    h.toIssueConfirmation().send({ type: "PROPOSE_ISSUES", actor: "system", issues: [REFUND] });
    const hash = issuesHash([REFUND]);

    // 1. Claimant confirms FIRST at T0 (stageDeadline = T0 + 20m -> needs > T0 + 110m; T0 + 180m passes).
    h.send({ type: "CONFIRM_ISSUES", actor: "claimant", issuesHash: hash });

    // 2. While awaiting respondent confirmation, a 120m outage shifts ISSUE_CONFIRMATION deadline (outageExtensionMs = 120m).
    const ext = extendDeadlines(h.state, { fromMs: h.now, byMs: 120 * MIN, reason: "maintenance" }, h.now + 120 * MIN);
    assert.equal(ext.ok, true);
    if (!ext.ok) throw new Error("unexpected");
    h.state = ext.state;
    h.events.push(...ext.events);
    h.now += 130 * MIN; // T0 + 130m (within shifted stageDeadline = T0 + 140m)

    // 3. Respondent confirms at T0 + 130m. Under M-10 (v1.4.0), Claimant's mandate (T0 + 180m) no longer covers
    //    requiredBargainingHorizon (T0 + 220m), so CONFIRM_ISSUES resets confirmed.claimant = false instead of entering
    //    BARGAINING with an under-horizon mandate. Claimant then re-confirms with a valid mandate -> BARGAINING starts.
    h.send({ type: "CONFIRM_ISSUES", actor: "respondent", issuesHash: hash });
    assert.equal(h.state.status, "ISSUE_CONFIRMATION");
    assert.equal(h.state.issueNegotiation.confirmed.claimant, false);
    assert.equal(h.state.issueNegotiation.confirmed.respondent, true);
    h.send({
      type: "CONFIRM_ISSUES",
      actor: "claimant",
      issuesHash: hash,
      mandate: mandate(CLAIMANT, { refundUsd: { min: 0, max: 1000 } }, T0 + 221 * MIN, T0 + 500, {
        determinationConsent: true,
        scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
      }),
    });
    assert.equal(h.state.status, "BARGAINING");

    const startedAt = h.state.bargaining!.startedAt; // T0 + 130m
    const requiredBargainingHorizon = startedAt + 60 * MIN + 30 * MIN; // T0 + 220m

    // Simulate a legacy pre-1.4.0 BARGAINING state with expiresAt = T0 + 180m and verify CR3-CORE-L1 still rejects
    // UPDATE_MANDATE with expiresAt = T0 + 200m (<= required T0 + 220m, despite outageExtensionMs = 120m).
    h.state.parties.claimant.mandate.expiresAt = T0 + 180 * MIN;
    expectError(
      h.attempt({
        type: "UPDATE_MANDATE",
        actor: "claimant",
        mandate: mandate(CLAIMANT, { refundUsd: { min: 0, max: 1000 } }, T0 + 200 * MIN, T0 + 1_000, {
          determinationConsent: true,
          scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
        }),
      }),
      "MANDATE_EXPIRED",
    );

    // Expiring at requiredBargainingHorizon + 1ms (T0 + 220m + 1) succeeds.
    h.send({
      type: "UPDATE_MANDATE",
      actor: "claimant",
      mandate: mandate(CLAIMANT, { refundUsd: { min: 0, max: 1000 } }, T0 + 231 * MIN, T0 + 2_000, {
        determinationConsent: true,
        scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
      }),
    });

    // 4. Extend BARGAINING deadlines by another 50m outage so bargaining ends at T0 + 200m -> detHorizon = T0 + 230m!
    const ext2 = extendDeadlines(h.state, { fromMs: h.now, byMs: 50 * MIN, reason: "maintenance-2" }, h.now + 50 * MIN);
    assert.equal(ext2.ok, true);
    if (!ext2.ok) throw new Error("unexpected");
    h.state = ext2.state;
    h.events.push(...ext2.events);
    h.now += 50 * MIN; // T0 + 180m

    h.advance(5 * MIN); // T0 + 185m (within shifted Round 1 deadline T0 + 190m)
    h.round({ offer: { refundUsd: 900 }, private: single(500) }, { offer: { refundUsd: 100 }, private: single(700) });
    h.advance(8 * MIN); // T0 + 193m
    h.round({ offer: { refundUsd: 850 }, response: "reject" }, { offer: { refundUsd: 150 }, response: "reject" });
    h.advance(7 * MIN); // T0 + 200m
    h.round({ offer: { refundUsd: 800 }, response: "reject" }, { offer: { refundUsd: 200 }, response: "reject" });
    assert.equal(h.state.status, "DETERMINATION");

    // Simulate a pre-CR3 state entering DETERMINATION with expiresAt = T0 + 225m (despite outageExtensionMs = 170m)
    // and verify DETERMINATION's startedAt-based horizon rejects <= detHorizon (T0 + 230m) and accepts detHorizon + 1.
    const detHorizon = h.state.determination!.startedAt! + 30 * MIN; // T0 + 230m
    h.state.parties.claimant.mandate.expiresAt = T0 + 225 * MIN;
    expectError(
      h.attempt({
        type: "UPDATE_MANDATE",
        actor: "claimant",
        mandate: mandate(CLAIMANT, { refundUsd: { min: 0, max: 1000 } }, detHorizon, T0 + 3_000, {
          determinationConsent: true,
          scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
        }),
      }),
      "MANDATE_EXPIRED",
    );
    h.send({
      type: "UPDATE_MANDATE",
      actor: "claimant",
      mandate: mandate(CLAIMANT, { refundUsd: { min: 0, max: 1000 } }, detHorizon + 1, T0 + 4_000, {
        determinationConsent: true,
        scope: { contractHash: CONTRACT, counterpartyId: RESPONDENT },
      }),
    });
  });

  it("CR4-04, CR4-19 & CR4-20: nextActions proofReplaced/1D mandate escalation, post-bargaining view cleanliness, 6-decimal issue.max, and canonicalJson depth limit", () => {
    // 1. CR4-04: 1-issue disjoint mandates surface update_mandate from Round 2+; post-bargaining views clear openProposal/yourCurrentSubmission
    const h = new Harness({
      claimantBounds: { refundUsd: { min: 700, max: 1000 } },
      respondentBounds: { refundUsd: { min: 0, max: 300 } },
    });
    h.toBargaining();
    h.round({ offer: { refundUsd: 800 }, private: single(750) }, { offer: { refundUsd: 200 }, private: single(250) });
    const r2ClaimantView = viewFor(h.state, "claimant");
    assert.equal(r2ClaimantView.status, "BARGAINING");
    assert.ok(r2ClaimantView.nextActions.includes("update_mandate"), "Round 2+ 1D disjoint claimant should see update_mandate");

    // Widen both mandates, cross offers to settle, and verify EXECUTION_PENDING view & proofReplaced loop/re-contest
    h.send({
      type: "UPDATE_MANDATE",
      actor: "claimant",
      mandate: mandate(CLAIMANT, { refundUsd: { min: 400, max: 1000 } }, T0 + 30 * DAY, T0 + 10_000),
    });
    h.send({
      type: "UPDATE_MANDATE",
      actor: "respondent",
      mandate: mandate(RESPONDENT, { refundUsd: { min: 0, max: 600 } }, T0 + 30 * DAY, T0 + 10_000),
    });
    h.round({ offer: { refundUsd: 500 }, response: "reject" }, { offer: { refundUsd: 500 }, response: "reject" });
    assert.equal(h.state.status, "EXECUTION_PENDING");

    // CR4-19: settled view clears bargaining openProposal/yourCurrentSubmission/proposalWithinYourMandate
    const cExecView = viewFor(h.state, "claimant");
    assert.equal(cExecView.bargaining?.openProposal, null);
    assert.equal(cExecView.bargaining?.yourCurrentSubmission, null);
    assert.equal(cExecView.proposalWithinYourMandate, null);
    const cCompact = compactViewFor(h.state, "claimant");
    assert.equal(cCompact.bargaining, undefined);

    // CR4-04: obligee awaiting initial proof gets wait_for_change first (no waitForTurn busy-spin)
    assert.equal(cExecView.nextActions[0], "wait_for_change");

    // Respondent submits proof -> claimant contests -> respondent replaces proof -> proofReplaced stops loop & allows re-contest
    h.send({ type: "SUBMIT_EXECUTION_PROOF", actor: "respondent", reference: "tx-1" });
    h.send({ type: "CONTEST_EXECUTION", actor: "claimant", reason: "wrong amount" });
    assert.ok(viewFor(h.state, "respondent").nextActions.includes("submit_execution_proof"));
    h.send({ type: "SUBMIT_EXECUTION_PROOF", actor: "respondent", reference: "tx-2" });
    assert.equal(h.state.execution?.contested?.respondent?.proofReplaced, true);
    assert.equal(
      viewFor(h.state, "respondent").nextActions.includes("submit_execution_proof"),
      false,
      "replaced contested proof must not loop submit_execution_proof",
    );
    // Claimant can re-contest the replacement proof
    h.send({ type: "CONTEST_EXECUTION", actor: "claimant", reason: "still short" });
    assert.notEqual(h.state.execution?.contested?.respondent?.proofReplaced, true);

    // 2. CR4-19: issue.max precision > 6 decimals rejected
    assert.throws(
      () => validateIssues([{ ...REFUND, min: 0, max: 100.0000001, step: 0.000001 }]),
      /decimal|precision|INVALID_INPUT/i,
    );

    // 3. CR4-20: canonicalJson enforces MAX_CANONICAL_JSON_DEPTH
    let deep: unknown = 1;
    for (let i = 0; i <= MAX_CANONICAL_JSON_DEPTH + 2; i++) deep = { a: deep };
    assert.throws(() => canonicalJson(deep), /depth/i);
  });
});
