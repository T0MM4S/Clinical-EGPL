// Playback state for the pipeline demo: a pure reducer over { scenario, stage, playing }.
// Classic script (loaded with a script tag over file://), UMD so Node tests can import it too.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.PipelineState = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var STAGES = ["extract", "classify", "evaluate", "audit", "detect", "report"];
  var LAST = STAGES.length;

  function initialState(scenario) {
    return { scenario: scenario, stage: 1, playing: false };
  }

  function clampStage(n) {
    return Math.min(LAST, Math.max(1, n));
  }

  // Never mutates `state`. Known actions return a new object; unknown or invalid actions
  // return the very same state object so callers can cheaply detect "nothing happened".
  function nextState(state, action) {
    if (!action || typeof action !== "object") return state;
    switch (action.type) {
      case "PLAY":
        return { scenario: state.scenario, stage: state.stage, playing: true };
      case "PAUSE":
        return { scenario: state.scenario, stage: state.stage, playing: false };
      case "NEXT_STAGE":
        // At the last stage the stage is clamped; if playback was running it ends here
        // (playing becomes false). Otherwise playing is left unchanged.
        return {
          scenario: state.scenario,
          stage: clampStage(state.stage + 1),
          playing: state.stage >= LAST ? false : state.playing,
        };
      case "PREV_STAGE":
        return { scenario: state.scenario, stage: clampStage(state.stage - 1), playing: state.playing };
      case "SCRUB":
        if (typeof action.stage !== "number" || !isFinite(action.stage)) return state;
        return { scenario: state.scenario, stage: clampStage(Math.round(action.stage)), playing: state.playing };
      case "SWITCH_SCENARIO":
        if (typeof action.name !== "string" || action.name === "") return state;
        return initialState(action.name);
      default:
        return state;
    }
  }

  return { nextState: nextState, initialState: initialState, STAGES: STAGES };
});
