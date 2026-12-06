// Pure-logic tests for the playback reducer in web/state.js.
import test from "node:test";
import assert from "node:assert/strict";
import PipelineState from "../../web/state.js";

const { nextState, initialState, STAGES } = PipelineState;

function deepFreeze(o) {
  Object.values(o).forEach((v) => typeof v === "object" && v !== null && deepFreeze(v));
  return Object.freeze(o);
}
const S = (stage, playing = false, scenario = "clean_catch") => deepFreeze({ scenario, stage, playing });

test("STAGES lists the six pipeline stages", () => {
  assert.equal(STAGES.length, 6);
});

test("initialState starts at stage 1, paused", () => {
  assert.deepEqual(initialState("adl_near_miss"), { scenario: "adl_near_miss", stage: 1, playing: false });
});

test("PLAY and PAUSE toggle playing only", () => {
  assert.deepEqual(nextState(S(3), { type: "PLAY" }), { scenario: "clean_catch", stage: 3, playing: true });
  assert.deepEqual(nextState(S(3, true), { type: "PAUSE" }), { scenario: "clean_catch", stage: 3, playing: false });
});

test("NEXT_STAGE advances and keeps playing", () => {
  assert.deepEqual(nextState(S(2, true), { type: "NEXT_STAGE" }), { scenario: "clean_catch", stage: 3, playing: true });
  assert.equal(nextState(S(2), { type: "NEXT_STAGE" }).playing, false);
});

test("NEXT_STAGE clamps at 6; playback ends if it was playing", () => {
  assert.deepEqual(nextState(S(6, true), { type: "NEXT_STAGE" }), { scenario: "clean_catch", stage: 6, playing: false });
  assert.deepEqual(nextState(S(6), { type: "NEXT_STAGE" }), { scenario: "clean_catch", stage: 6, playing: false });
});

test("PREV_STAGE goes back and clamps at 1", () => {
  assert.equal(nextState(S(4, true), { type: "PREV_STAGE" }).stage, 3);
  assert.equal(nextState(S(4, true), { type: "PREV_STAGE" }).playing, true);
  assert.equal(nextState(S(1), { type: "PREV_STAGE" }).stage, 1);
});

test("SCRUB clamps to 1..6 and rounds", () => {
  assert.equal(nextState(S(1), { type: "SCRUB", stage: 4 }).stage, 4);
  assert.equal(nextState(S(3), { type: "SCRUB", stage: 0 }).stage, 1);
  assert.equal(nextState(S(3), { type: "SCRUB", stage: -5 }).stage, 1);
  assert.equal(nextState(S(3), { type: "SCRUB", stage: 99 }).stage, 6);
  assert.equal(nextState(S(3), { type: "SCRUB", stage: 2.6 }).stage, 3);
  assert.equal(nextState(S(3), { type: "SCRUB", stage: 2.4 }).stage, 2);
  assert.equal(nextState(S(3, true), { type: "SCRUB", stage: 5 }).playing, true);
});

test("SCRUB ignores NaN and non-numbers", () => {
  const s = S(3);
  for (const bad of [NaN, "4", null, undefined, {}, Infinity]) {
    assert.equal(nextState(s, { type: "SCRUB", stage: bad }), s);
  }
  assert.equal(nextState(s, { type: "SCRUB" }), s);
});

test("SWITCH_SCENARIO resets to stage 1, paused", () => {
  assert.deepEqual(nextState(S(5, true), { type: "SWITCH_SCENARIO", name: "audit_tamper" }), {
    scenario: "audit_tamper", stage: 1, playing: false,
  });
});

test("SWITCH_SCENARIO ignores a missing or non-string or empty name", () => {
  const s = S(5, true);
  for (const bad of ["", 7, null, undefined, {}]) {
    assert.equal(nextState(s, { type: "SWITCH_SCENARIO", name: bad }), s);
  }
  assert.equal(nextState(s, { type: "SWITCH_SCENARIO" }), s);
});

test("unknown or malformed actions return the same state", () => {
  const s = S(2);
  assert.equal(nextState(s, { type: "EXPLODE" }), s);
  assert.equal(nextState(s, {}), s);
  assert.equal(nextState(s, null), s);
  assert.equal(nextState(s, undefined), s);
  assert.equal(nextState(s, "PLAY"), s);
});

test("reducer is pure: frozen input is never mutated and results are new objects", () => {
  const s = S(3, true);
  for (const a of [{ type: "PLAY" }, { type: "PAUSE" }, { type: "NEXT_STAGE" }, { type: "PREV_STAGE" },
    { type: "SCRUB", stage: 5 }, { type: "SWITCH_SCENARIO", name: "x" }]) {
    const out = nextState(s, a);
    assert.notEqual(out, s);
  }
  assert.deepEqual(s, { scenario: "clean_catch", stage: 3, playing: true });
});
