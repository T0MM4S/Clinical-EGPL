/* Wires the pure modules (state, skeleton, chain, alerts) to the page. All data comes from the
   bundle embedded in this page; nothing is requested over the network. */
(function () {
  "use strict";

  var PS = window.PipelineState, Sk = window.Skeleton, Chain = window.Chain, Alerts = window.Alerts;
  var bundle = JSON.parse(document.getElementById("bundle-data").textContent);

  var STAGE_MS = 12000;                       // six stages, 72 s end to end
  var STAGE_NAMES = ["Extract", "Classify", "Evaluate", "Audit", "Detect", "Report"];
  var FORGED_ACTOR = "u-forged-00";
  var TRUNCATE_COUNT = 8;
  var CANVAS_W = 880, CANVAS_H = 495;

  function $(id) { return document.getElementById(id); }
  var mqReduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  function reduced() { return mqReduce.matches; }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; });
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function clamp(v, a, b) { return Math.min(b, Math.max(a, v)); }
  function num(v, digits) { return v === null || v === undefined ? "n/a" : Number(v).toFixed(digits === undefined ? 2 : digits); }

  var ui = {
    rail: $("rail"), tabs: $("scenarios"), blurb: $("scenario-blurb"), canvas: $("room"), flash: $("stage-flash"),
    play: $("play"), playLabel: $("play-label"), playIcon: $("play-icon"), prev: $("prev"), next: $("next"),
    scrub: $("scrub"), ticks: $("ticks"), readout: $("readout"), caption: $("caption"),
    ledger: $("ledger"), wrap: $("ledger-wrap"), chip: $("chain-chip"), note: $("chain-note"), hint: $("crypto-hint"),
    tamper: $("tamper"), tamperMode: $("tamper-mode"), restore: $("restore"), tamperNote: $("tamper-note"), detail: $("detail"),
    security: document.querySelector(".security"), rules: $("rules"), incident: $("incident"), browserCheck: $("browser-check")
  };
  var ctx = ui.canvas.getContext("2d");
  ui.canvas.width = CANVAS_W; ui.canvas.height = CANVAS_H;

  var cryptoState = Chain.cryptoAvailable();
  // The PUBLIC verify key (INSECURE dev key, see keys/dev/INSECURE-DEV-KEYS.md), imported once through WebCrypto.
  var signerPromise = cryptoState.ok ? Chain.importSigner(bundle.signing).catch(function () { return null; }) : Promise.resolve(null);

  // ---- state ----
  var st = PS.initialState(bundle.scenario_order[0]);
  var p = 0;                                  // progress inside the current stage, 0..1
  var data, frames, clsByIdx, panel, real, records, tampered, selectedId, hoverId;
  var shown = 0, brokenAt = -1, verifyResult = null, anchorResult = null, tamperMode = "field", verifyToken = 0, detailToken = 0, timers = [];
  var dragging = false, flashed = false, lastTs = null, incidentShown = false;

  // ---- scenario setup ----
  function clearTimers() { timers.forEach(clearTimeout); timers = []; }

  function setScenario(name) {
    clearTimers();
    data = bundle.scenarios[name];
    frames = data["01_extract"].frames;
    clsByIdx = {};
    data["02_classify"].frames.forEach(function (f) { clsByIdx[f.frame_idx] = f; });
    panel = Alerts.formatIncidentPanel(data["05_detect"], data["06_report"], bundle.rule_catalog);
    real = data["04_audit"].events;
    records = real; tampered = false; selectedId = null; hoverId = null;
    shown = 0; brokenAt = -1; verifyResult = null; anchorResult = null; flashed = false; incidentShown = false;
    st = PS.initialState(name); p = 0;
    ui.blurb.textContent = data["06_report"].description;
    buildLedger(); buildRules(); buildIncident(); renderCaption(false); updateTabs(); showDetail(); runVerify(false);
    render();
  }

  function buildTabs() {
    bundle.scenario_order.forEach(function (name) {
      var b = el("button", "tab", bundle.scenarios[name]["06_report"].title);
      b.type = "button"; b.setAttribute("role", "tab"); b.dataset.name = name;
      b.addEventListener("click", function () { switchScenario(name); });
      ui.tabs.appendChild(b);
    });
  }
  function updateTabs() {
    Array.prototype.forEach.call(ui.tabs.children, function (b) { b.setAttribute("aria-selected", String(b.dataset.name === st.scenario)); });
  }
  function switchScenario(name) {
    if (name === st.scenario) return;
    st = PS.nextState(st, { type: "PAUSE" });
    if (reduced()) { setScenario(name); return; }
    document.body.classList.add("switching");
    setTimeout(function () {
      setScenario(name);
      requestAnimationFrame(function () { document.body.classList.remove("switching"); });
    }, 230);
  }

  // ---- stage rail and transport ----
  function buildRail() {
    STAGE_NAMES.forEach(function (name, i) {
      var li = el("li");
      var b = el("button", "node");
      b.type = "button"; b.setAttribute("aria-label", "Go to stage " + (i + 1) + ", " + name);
      b.appendChild(el("span", "n", String(i + 1)));
      b.appendChild(el("span", "label", name));
      b.addEventListener("click", function () { dispatch({ type: "SCRUB", stage: i + 1 }, true); });
      li.appendChild(b);
      if (i < STAGE_NAMES.length - 1) { var seg = el("span", "seg"); seg.appendChild(el("i")); li.appendChild(seg); }
      ui.rail.appendChild(li);
    });
    for (var i = 0; i <= 6; i++) { var t = el("b"); t.style.left = (i / 6 * 100) + "%"; ui.ticks.appendChild(t); }
  }

  // `manual` is a person jumping to a stage: stages with a finished result (3 to 6) show it settled,
  // stages that replay motion (1 and 2) start from the beginning. Playback advancing on its own always starts at 0.
  function dispatch(action, manual) {
    var before = st.stage;
    st = PS.nextState(st, action);
    if (st.stage !== before) { flashed = false; renderCaption(true); }
    if (manual && (st.stage !== before || action.type === "SCRUB")) p = st.stage >= 3 ? 1 : 0;
    else if (st.stage !== before) p = 0;
    render();
  }

  function togglePlay() {
    if (st.playing) { dispatch({ type: "PAUSE" }); return; }
    if (st.stage === 6 && p >= 1) { st = PS.nextState(st, { type: "SCRUB", stage: 1 }); p = 0; flashed = false; renderCaption(true); }
    else if (p >= 0.999) { p = 0; flashed = false; }       // replay the stage that is showing its settled result
    dispatch({ type: "PLAY" });
  }

  ui.play.addEventListener("click", togglePlay);
  ui.prev.addEventListener("click", function () { dispatch({ type: "PREV_STAGE" }, true); });
  ui.next.addEventListener("click", function () { dispatch({ type: "NEXT_STAGE" }, true); });
  ui.scrub.addEventListener("pointerdown", function () { dragging = true; });
  window.addEventListener("pointerup", function () { dragging = false; });
  ui.scrub.addEventListener("input", function () {
    var v = Number(ui.scrub.value);
    var stage = Math.min(6, Math.floor(v / 100) + 1);
    var inside = v >= 600 ? 1 : (v % 100) / 100;
    var before = st.stage;
    st = PS.nextState(st, { type: "SCRUB", stage: stage });
    if (st.stage !== before) { renderCaption(true); }
    p = inside; flashed = false;
    render();
  });
  document.addEventListener("keydown", function (e) {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === " " || e.code === "Space") { e.preventDefault(); togglePlay(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); dispatch({ type: "NEXT_STAGE" }, true); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); dispatch({ type: "PREV_STAGE" }, true); }
  });
  document.addEventListener("keyup", function (e) { if (e.key === " " || e.code === "Space") e.preventDefault(); });

  // ---- clinical view: the skeleton replay ----
  function holdIndex() {
    var f = data["02_classify"].first_fall_frame;
    if (f === null || f === undefined) return frames.length - 1;
    var i = frames.findIndex(function (fr) { return fr.frame_idx === f; });
    return i < 0 ? frames.length - 1 : i;
  }
  function currentFrame() {
    var n = frames.length;
    var f = st.stage <= 2 ? p * (n - 1) : holdIndex();
    var i0 = Math.floor(f), i1 = Math.min(n - 1, i0 + 1);
    var frame = Sk.lerpFrame(frames[i0], frames[i1], f - i0);
    var score = null;
    if (st.stage >= 2) { var c = clsByIdx[frames[i0].frame_idx]; score = c ? { score: c.score, is_fall: c.is_fall } : null; }
    return { frame: frame, i: i0, score: score };
  }
  function drawStage() {
    var cur = currentFrame();
    Sk.renderSkeleton(ctx, cur.frame, cur.score);
    if (st.stage >= 3) {
      var fall = data["02_classify"].decision === "fall";
      ctx.save();
      ctx.font = "12px 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#8FA3AD";
      ctx.fillText(fall ? "Held at the first frame flagged as a fall (frame " + frames[cur.i].frame_idx + ")"
                        : "No frame crossed the fall threshold. Held at the last frame.", 16, CANVAS_H - 16);
      ctx.restore();
    }
    var fallFrame = data["02_classify"].first_fall_frame;
    if (st.stage === 2 && !flashed && fallFrame !== null && frames[cur.i].frame_idx >= fallFrame && cur.score && cur.score.is_fall) {
      flashed = true; ui.flash.classList.remove("go"); void ui.flash.offsetWidth; ui.flash.classList.add("go");
    }
    return cur;
  }

  function renderCaption(animate) {
    var d = data, s = st.stage, h = "";
    if (s === 1) {
      var e = d["01_extract"];
      h = "<h2>Extract: keep the pose, drop the picture</h2>" +
        "<p>" + esc(e.privacy_note) + "</p>" +
        "<div class='facts'><div class='fact'><b>" + e.n_frames + "</b><span>frames at " + e.fps + " fps (" + num(e.duration_s, 1) + " s)</span></div>" +
        "<div class='fact good'><b>" + e.raw_frames_persisted + "</b><span>video frames kept</span></div>" +
        "<div class='fact'><b>" + num(e.mean_visibility) + "</b><span>mean landmark visibility</span></div></div>";
    } else if (s === 2) {
      var c = d["02_classify"], fell = c.decision === "fall";
      h = "<h2>Classify: " + (fell ? "a fall at " + num(c.first_fall_time_s, 1) + " s" : "no fall") + "</h2>" +
        "<p>Method: " + esc(c.method) + ". The score reaches 1.0 only when a fast hip drop is followed by a torso that stays near horizontal.</p>" +
        "<div class='facts'><div class='fact " + (fell ? "bad" : "good") + "'><b>" + esc(c.decision.replace("_", " ")) + "</b><span>decision</span></div>" +
        "<div class='fact'><b>" + num(c.peak_score) + "</b><span>peak score</span></div>" +
        "<div class='fact'><b>" + c.thresholds.drop_velocity + "</b><span>drop speed threshold (image heights per second)</span></div></div>";
    } else if (s === 3) {
      var v = d["03_evaluate"];
      h = "<h2>Evaluate: one clip scored against its label</h2>" +
        "<div class='facts'><div class='fact good'><b>" + v.tp + "</b><span>true positives</span></div><div class='fact bad'><b>" + v.fp + "</b><span>false positives</span></div>" +
        "<div class='fact good'><b>" + v.tn + "</b><span>true negatives</span></div><div class='fact bad'><b>" + v.fn + "</b><span>false negatives</span></div>" +
        "<div class='fact'><b>" + num(v.sensitivity) + "</b><span>sensitivity</span></div><div class='fact'><b>" + num(v.specificity) + "</b><span>specificity</span></div></div>" +
        "<p class='muted small'>" + esc(v.caveat) + "</p>";
    } else if (s === 4) {
      var a = d["04_audit"], hc = a.hash_chain;
      var acts = Object.keys(a.by_action).map(function (k) { return "<span class='chip'>" + esc(k) + " " + a.by_action[k] + "</span>"; }).join("");
      h = "<h2>Audit: every view of an alert or pose is logged</h2>" +
        "<p>Each record's hash covers the one before it, so the log can show it was edited. When this page was built, the Python check said the chain is " +
        (hc.valid ? "<b class='match-ok'>valid</b>" : "<b class='match-bad'>broken at event " + esc(hc.broken_at_event_id) + "</b>") + ".</p>" +
        "<div class='facts'><div class='fact'><b>" + a.n_events + "</b><span>access events</span></div><div class='fact'><b>" + a.n_actors + "</b><span>accounts</span></div>" +
        "<div class='fact good'><b>" + a.raw_video_resources + "</b><span>raw video resources</span></div></div><div class='chiprow'>" + acts + "</div>";
    } else if (s === 5) {
      var dt = d["05_detect"], by = Object.keys(dt.matches_by_rule);
      h = "<h2>Detect: " + (dt.verdict === "alert" ? "rules fired" : "nothing to flag") + "</h2>" +
        "<p>Sigma rules ran over the access log with " + esc(dt.engine) + ". " + (by.length ? "Matches: " + by.map(function (k) { return esc(k) + " (" + dt.matches_by_rule[k] + ")"; }).join(", ") + "." : "No rule matched.") + "</p>" +
        "<div class='facts'><div class='fact " + (dt.n_matches ? "bad" : "good") + "'><b>" + dt.n_matches + "</b><span>rule matches</span></div></div>";
    } else {
      var r = d["06_report"];
      h = "<h2>Report</h2><p class='headline'>" + esc(r.headline) + "</p>" +
        "<div class='facts'><div class='fact'><b>" + r.summary.access_events + "</b><span>access events</span></div>" +
        "<div class='fact " + (r.summary.security_matches ? "bad" : "good") + "'><b>" + r.summary.security_matches + "</b><span>security matches</span></div>" +
        "<div class='fact good'><b>" + r.summary.raw_frames_persisted + "</b><span>video frames kept</span></div></div>" +
        "<details><summary>What this does not show</summary><ul>" + r.caveats.map(function (c) { return "<li>" + esc(c) + "</li>"; }).join("") + "</ul></details>";
    }
    ui.caption.innerHTML = h;
    if (animate && !reduced()) { ui.caption.classList.remove("swap"); void ui.caption.offsetWidth; ui.caption.classList.add("swap"); }
  }

  // ---- security view: the ledger ----
  function buildLedger() {
    ui.ledger.textContent = "";
    records.forEach(function (r, i) {
      var li = el("li");
      var b = el("button", "block");
      b.type = "button"; b.dataset.i = i; b.setAttribute("aria-pressed", "false");
      b.setAttribute("aria-label", "Record " + (i + 1) + ", " + r.action + " in " + r.room_id);
      b.appendChild(el("span", "seq", String(i + 1)));
      b.appendChild(el("span", "hash", r.record_hash.slice(0, 8) + "…" + r.record_hash.slice(-4)));
      b.appendChild(el("span", "dot"));
      b.appendChild(el("span", "what", r.actor_id + " · " + r.action + " · " + r.room_id));
      b.addEventListener("click", function () { selectRecord(real[i].event_id); });
      b.addEventListener("mouseenter", function () { hoverId = real[i].event_id; showDetail(); });
      b.addEventListener("mouseleave", function () { hoverId = null; showDetail(); });
      b.addEventListener("focus", function () { hoverId = real[i].event_id; showDetail(); });
      b.addEventListener("blur", function () { hoverId = null; showDetail(); });
      li.appendChild(b); li.appendChild(el("div", "link"));
      ui.ledger.appendChild(li);
    });
  }
  function blockAt(i) { return ui.ledger.children[i]; }

  function selectRecord(id) {
    selectedId = selectedId === id ? null : id;
    Array.prototype.forEach.call(ui.ledger.querySelectorAll(".block"), function (b, i) {
      b.setAttribute("aria-pressed", String(real[i].event_id === selectedId));
    });
    showDetail(); updateTools();
  }

  function setBroken(i, on) {
    var li = blockAt(i);
    if (!li) return;
    li.classList.toggle("broken", on);
    li.classList.toggle("broken-first", on && i === brokenAt);
  }
  // Reveal or hide blocks so that exactly `target` are visible; blocks past the break appear already broken.
  function reveal(target) {
    if (target === shown) return;
    for (var i = Math.min(shown, target); i < Math.max(shown, target); i++) {
      var li = blockAt(i), on = i < target;
      li.classList.toggle("on", on);
      setBroken(i, on && brokenAt >= 0 && i >= brokenAt);
    }
    if (target > shown && st.playing) {
      var last = blockAt(target - 1);
      ui.wrap.scrollTop = Math.max(0, last.offsetTop - ui.wrap.clientHeight + last.offsetHeight + 24);
    }
    shown = target;
  }
  // The break spreads from the edited block to the end of the chain, one block at a time.
  function applyBroken(animate) {
    timers.forEach(clearTimeout); timers = [];
    var n = records.length;
    for (var i = 0; i < n; i++) if (brokenAt < 0 || i < brokenAt) setBroken(i, false);
    if (brokenAt < 0) return;
    var count = Math.max(1, n - brokenAt), step = animate && !reduced() ? clamp(1500 / count, 14, 80) : 0;
    for (var j = brokenAt; j < n; j++) {
      (function (k) {
        var visible = k < shown;
        if (!visible) return;
        if (step === 0) setBroken(k, true); else timers.push(setTimeout(function () { setBroken(k, true); }, (k - brokenAt) * step));
      })(j);
    }
    if (animate) {
      var first = blockAt(brokenAt);       // scroll the ledger only, never the whole page
      if (first) ui.wrap.scrollTo({ top: Math.max(0, first.offsetTop - ui.wrap.clientHeight / 2 + first.offsetHeight / 2), behavior: reduced() ? "auto" : "smooth" });
    }
  }

  // Block text follows the (possibly edited) records; hashes shown are the stored ones.
  function syncBlockText() {
    Array.prototype.forEach.call(ui.ledger.querySelectorAll(".what"), function (w, i) {
      var r = records[i], gone = !r;
      blockAt(i).classList.toggle("gone", gone);
      w.textContent = gone ? "deleted from this copy of the log" : r.actor_id + " \u00b7 " + r.action + " \u00b7 " + r.room_id;
    });
  }

  function runVerify(animate) {
    var token = ++verifyToken;
    syncBlockText();
    if (!cryptoState.ok) {
      ui.hint.hidden = false; ui.hint.textContent = cryptoState.hint;
      verifyResult = null; anchorResult = null; brokenAt = -1; updateChip(); updateTools(); return;
    }
    ui.hint.hidden = true;
    var recs = records, cp = data.chain_checkpoint;
    signerPromise.then(function (signer) {
      return Promise.all([Chain.verifyChain(recs, signer), Chain.verifyCheckpoint(recs, cp, signer)]);
    }).then(function (both) {
      if (token !== verifyToken) return;
      verifyResult = both[0]; anchorResult = both[1]; brokenAt = firstBadIndex(verifyResult);
      applyBroken(animate); updateChip(); updateTools(); updateBrowserCheck(); showDetail();
    });
  }

  // Index of the first record that fails any of the three checks (hash, sequence number, signature), or -1.
  function firstBadIndex(res) {
    if (res.valid) return -1;
    var at = [];
    if (res.brokenAtEventId !== null || res.verifiedCount < records.length) at.push(res.verifiedCount);
    if (res.firstBadSeq !== null) at.push(res.firstBadSeq - 1);
    if (res.firstBadSignatureEventId !== null) {
      var k = records.findIndex(function (r) { return r.event_id === res.firstBadSignatureEventId; });
      if (k >= 0) at.push(k);
    }
    return at.length ? Math.min.apply(null, at) : 0;
  }

  // One sentence on the anchor: the signed checkpoint kept outside the log.
  function anchorText(a) {
    if (!a) return "";
    if (a.anchored) return "matches the signed checkpoint";
    var why = {
      missing_checkpoint: "no checkpoint to compare with", malformed_checkpoint: "the checkpoint is unreadable",
      bad_signature: "the checkpoint signature is wrong", tail_truncated: "the end of the log is missing",
      seq_gap: "sequence numbers do not line up", merkle_mismatch: "the records differ from the checkpoint"
    }[a.reason] || a.reason;
    var h = a.missingHeartbeatSeqs && a.missingHeartbeatSeqs.length ? ", heartbeat " + a.missingHeartbeatSeqs.join(", ") + " missing" : "";
    return why + " (checkpoint ends at record " + a.expectedLastSeq + ", log ends at " + (a.actualLastSeq === null ? "none" : a.actualLastSeq) + h + ")";
  }

  function updateChip() {
    var chip = ui.chip, n = records.length;
    chip.className = "chip";
    if (!cryptoState.ok) { chip.textContent = "Needs a secure context"; return; }
    if (st.stage < 4 || !verifyResult) { chip.textContent = "Not checked yet"; return; }
    var a = anchorResult, anchored = !!(a && a.anchored);
    if (verifyResult.valid && anchored) {
      chip.classList.add("ok");
      chip.textContent = "Chain, signatures and anchor verified, " + verifyResult.verifiedCount + " of " + n + " records";
    } else if (verifyResult.valid) {
      chip.classList.add("bad");
      chip.textContent = "Chain intact, anchor broken: " + anchorText(a);
    } else {
      chip.classList.add("bad");
      var how = verifyResult.verifiedCount < n ? "Chain broken" : (verifyResult.seqOk ? "Signature invalid" : "Sequence broken");
      chip.textContent = how + " at record " + (brokenAt + 1) + " of " + n + (anchored ? ", anchor matches" : ", anchor broken");
    }
  }

  function updateTools() {
    var needsRecord = tamperMode === "field";
    ui.tamper.disabled = !(cryptoState.ok && (selectedId || !needsRecord) && st.stage >= 4);
    ui.tamper.textContent = needsRecord ? "Edit the selected record" : "Delete the last " + TRUNCATE_COUNT + " records";
    ui.restore.disabled = !tampered;
    ui.tamper.title = st.stage < 4 ? "Reach the audit stage first" : (needsRecord && !selectedId ? "Select a record first" : "");
    ui.tamperNote.textContent = tampered ? "Changed in memory only. Restore, reload or switch scenario to get the real data back."
      : (!data["04_audit"].hash_chain.valid ? "This log was edited before the page was built."
        : (data.chain_checkpoint && data["04_audit"].anchor && !data["04_audit"].anchor.anchored ? "This log lost its last records before the page was built."
          : (needsRecord ? "Select a record, then edit it to watch the break spread."
            : "Cut the end off the log. Hashes and signatures still pass; only the anchor notices.")));
  }
  function updateBrowserCheck() {
    if (!verifyResult) { ui.browserCheck.textContent = ""; return; }
    ui.browserCheck.textContent = "Checked in this browser just now: " +
      (verifyResult.valid ? "all " + verifyResult.verifiedCount + " records link up and their signatures check out." : "the log fails at record " + (brokenAt + 1) + ".") +
      " Anchor: " + anchorText(anchorResult) + "." +
      " Signed with an INSECURE dev key, so this shows the checks work, not who wrote the log." +
      (tampered ? " This is a simulated change. The rule matches above still come from the Python run." : "");
  }

  ui.tamper.addEventListener("click", function () {
    if (!cryptoState.ok || st.stage < 4) return;
    if (tamperMode === "field" && !selectedId) return;
    reveal(records.length);
    if (tamperMode === "truncate") records = Chain.simulateTamper(real, { mode: "truncate", count: TRUNCATE_COUNT });
    else records = Chain.simulateTamper(real, selectedId, "actor_id", FORGED_ACTOR);
    tampered = true;
    runVerify(true);
  });
  ui.tamperMode.addEventListener("change", function () { tamperMode = ui.tamperMode.value; updateTools(); });
  ui.restore.addEventListener("click", function () {
    records = real; tampered = false; runVerify(false);
  });

  function showDetail() {
    var id = hoverId || selectedId, token = ++detailToken;
    if (!id) { ui.detail.innerHTML = "<p class='muted'>Hover over or select a block to see the whole record and check its hash.</p>"; return; }
    var i = real.findIndex(function (r) { return r.event_id === id; });
    var r = records[i], prevRec = i > 0 ? records[i - 1] : null;
    if (!r) { ui.detail.innerHTML = "<p class='muted'>This record was deleted from the copy of the log being checked. Restore real data to see it again.</p>"; return; }
    var keys = ["event_id", "seq", "timestamp", "actor_id", "role", "assigned_ward", "room_id", "action", "resource", "incident_id", "key_id", "prev_hash", "record_hash", "signature"];
    var rows = keys.map(function (k) { return "<div class='row'><dt>" + k + "</dt><dd>" + esc(r[k] === null ? "null" : r[k]) + "</dd></div>"; }).join("");
    var link = i === 0 ? (r.prev_hash === Chain.GENESIS ? "starts the chain (all zeros)" : "does not start from zeros")
      : (r.prev_hash === prevRec.record_hash ? "matches the record before it" : "does not match the record before it");
    ui.detail.innerHTML = "<dl>" + rows + "<div class='row'><dt>link</dt><dd>" + esc(link) + "</dd></div><div class='row'><dt>recomputed</dt><dd id='recomputed'>checking…</dd></div></dl>";
    if (!cryptoState.ok) { var q = $("recomputed"); if (q) q.textContent = "needs a secure context"; return; }
    Chain.recordHash(r).then(function (h) {
      if (token !== detailToken) return;
      var out = $("recomputed");
      if (!out) return;
      var ok = h === r.record_hash;
      out.className = ok ? "match-ok" : "match-bad";
      out.textContent = ok ? "same as the stored hash" : h.slice(0, 16) + "… differs from the stored hash";
    });
  }

  // ---- security view: rules and incident ----
  function buildRules() {
    ui.rules.textContent = "";
    panel.ruleRows.forEach(function (row) {
      var li = el("li", "rule");
      li.appendChild(el("span", "t", row.title));
      li.appendChild(el("span", "m", row.mitreTechnique + " · " + row.level));
      li.appendChild(el("span", "s", "waiting"));
      ui.rules.appendChild(li);
    });
  }
  function buildIncident() {
    var box = ui.incident, inc = panel.incident;
    box.textContent = ""; box.className = "incident";
    if (!inc) { box.appendChild(el("div", "empty", "No rule matched, so no incident was opened.")); return; }
    var card = el("div", "card sev-" + inc.severity);
    var head = el("div", "head");
    head.appendChild(el("span", "sev", inc.severity));
    head.appendChild(el("span", "id", inc.id));
    head.appendChild(el("span", "muted small", inc.rules.map(function (r) { return r.mitre_id; }).join(", ")));
    card.appendChild(head);
    var ul = el("ul"); inc.rules.forEach(function (r) { ul.appendChild(el("li", "", r.title + " (" + r.n_matches + ")")); }); card.appendChild(ul);
    card.appendChild(el("h3", "", "Recommended action"));
    var acts = el("ul"); inc.recommendedActions.forEach(function (a) { acts.appendChild(el("li", "", a)); }); card.appendChild(acts);
    if (inc.affectedActors.length) card.appendChild(el("p", "muted small", "Accounts involved: " + inc.affectedActors.join(", ")));
    if (inc.chainStatus && inc.chainStatus.valid === false) card.appendChild(el("p", "muted small", "Chain broke at event " + inc.chainStatus.broken_at_event_id + " after " + inc.chainStatus.verified_count + " good records."));
    (inc.correlated || []).forEach(function (c) {
      var chain = el("div", "chain"); chain.setAttribute("aria-label", "Correlated attack chain");
      chain.appendChild(el("h3", "", "Correlated chain: " + c.severity + " (" + c.id + ")"));
      var ol = el("ol");
      c.stages.forEach(function (s) { ol.appendChild(el("li", "", s.timestamp.slice(11, 19) + "  " + s.plane + ": " + s.rule_title)); });
      chain.appendChild(ol); card.appendChild(chain);
    });
    var tl = el("div", "tl"); tl.setAttribute("aria-label", "Incident timeline");
    inc.timeline.forEach(function (t) {
      tl.appendChild(el("div", "", t.synthetic ? "synthetic event: chain integrity failure"
        : t.timestamp.slice(11, 19) + "  " + t.actor_id + "  " + t.action + "  " + t.room_id));
    });
    card.appendChild(tl);
    box.appendChild(card);
  }

  // ---- one frame of rendering ----
  function render() {
    var pos = (st.stage - 1) + p;
    Array.prototype.forEach.call(ui.rail.querySelectorAll(".node"), function (n, i) {
      n.classList.toggle("done", i + 1 < st.stage || (st.stage === 6 && p >= 1 && i === 5));
      n.classList.toggle("active", i + 1 === st.stage && !(st.stage === 6 && p >= 1));
      if (i + 1 === st.stage) n.setAttribute("aria-current", "step"); else n.removeAttribute("aria-current");
    });
    Array.prototype.forEach.call(ui.rail.querySelectorAll(".seg"), function (s, i) { s.style.setProperty("--fill", clamp(pos - i, 0, 1)); });

    var v = Math.round(pos * 100);
    if (!dragging) ui.scrub.value = v;
    ui.scrub.style.setProperty("--pct", (v / 6) + "%");
    ui.playLabel.textContent = st.playing ? "Pause" : (st.stage === 6 && p >= 1 ? "Replay" : "Play");
    ui.play.setAttribute("aria-label", ui.playLabel.textContent);
    ui.playIcon.innerHTML = st.playing ? "<path d='M5 4h4v12H5zM11 4h4v12h-4z' fill='currentColor'/>" : "<path d='M6 4l10 6-10 6V4Z' fill='currentColor'/>";
    ui.prev.disabled = st.stage === 1 && p === 0; ui.next.disabled = st.stage === 6;

    var cur = drawStage();
    ui.readout.textContent = "stage " + st.stage + " of 6, " + STAGE_NAMES[st.stage - 1].toLowerCase() +
      (st.stage <= 2 ? "  frame " + (cur.i + 1) + "/" + frames.length : "");

    // ledger fills during the audit stage, and stays whole afterwards
    var n = records.length, target = st.stage < 4 ? 0 : (st.stage > 4 ? n : Math.round(clamp(p / 0.85, 0, 1) * n));
    reveal(target);
    updateChip(); updateTools();

    // rules flash during the detect stage, in sync with the playhead
    Array.prototype.forEach.call(ui.rules.children, function (li, i) {
      var row = panel.ruleRows[i], hit = row.matched && pos >= 4.25;
      li.classList.toggle("hit", hit);
      li.querySelector(".s").textContent = pos < 4 ? "waiting" : (row.matched ? "matched ×" + row.matchCount : (pos >= 4.25 ? "no match" : "running"));
    });
    var showInc = pos >= 4.6;
    if (showInc && !incidentShown && st.playing && !reduced()) ui.security.scrollTo({ top: ui.incident.offsetTop - 140, behavior: "smooth" });
    incidentShown = showInc;
    ui.incident.classList.toggle("in", showInc);
    var empty = ui.incident.querySelector(".empty"); if (empty) empty.classList.toggle("in", pos >= 4.6);
  }

  function tick(ts) {
    if (lastTs === null) lastTs = ts;
    var dt = Math.min(100, ts - lastTs); lastTs = ts;
    if (st.playing) {
      p += dt / STAGE_MS;
      if (p >= 1) {
        if (st.stage < 6) dispatch({ type: "NEXT_STAGE" });
        else { p = 1; dispatch({ type: "PAUSE" }); }
      }
      render();
    }
    requestAnimationFrame(tick);
  }

  buildTabs(); buildRail();
  setScenario(st.scenario);
  requestAnimationFrame(tick);
})();
